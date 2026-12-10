package transport

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/probe"
	"github.com/sokach7c/shion-agent/internal/securechan"
	"github.com/sokach7c/shion-agent/internal/strictjson"
	"github.com/sokach7c/shion-agent/internal/systeminfo"
	"github.com/sokach7c/shion-agent/internal/version"
)

type ConnectionMode string

const (
	ModeWebSocket ConnectionMode = "websocket"
	ModeHTTP      ConnectionMode = "http"
	ModePull      ConnectionMode = "pull"
	ModeAuto      ConnectionMode = "auto"
)

// Client owns one transport loop. Configuration is immutable; changes take
// effect after restart. Each WS connection owns its own session and RPC tasks.
type Client struct {
	instanceID         string
	machineID          string
	tokenConflictUntil time.Time
	xraySync           func(context.Context)
	publicIPs          *systeminfo.PublicIPResolver
	probe              *probe.Manager
	probeMu            sync.Mutex
	probeSyncID        string
	probeSyncNeeded    bool
	wsMu               sync.RWMutex
	wsPeer             *peer
	httpMu             sync.Mutex
	config             *config.Config
	masterPubKey       ed25519.PublicKey
	httpClient         *http.Client
	httpSession        *securechan.Session
	startTime          time.Time
	rpc                http.Handler
	onWSConnected      func()
	onWSDisconnected   func()
	cancel             context.CancelFunc
	wg                 sync.WaitGroup
	wsManaged          atomic.Bool
	modeMu             sync.RWMutex
	currentMode        ConnectionMode
	connected          bool
	modeChanged        chan struct{}
}

// Options are the components the transport delivers controller traffic to.
type Options struct {
	// RPC serves controller requests arriving over WebSocket RPC.
	RPC   http.Handler
	Probe *probe.Manager
	// OnWebSocketUp and OnWebSocketDown follow the authenticated WebSocket session.
	OnWebSocketUp, OnWebSocketDown func()
}

func NewClient(cfg *config.Config, opts Options) *Client {
	c := newClient(cfg, cfg.Paths().InstanceID)
	c.rpc, c.probe = opts.RPC, opts.Probe
	c.onWSConnected, c.onWSDisconnected = opts.OnWebSocketUp, opts.OnWebSocketDown
	return c
}

// SetXraySync installs the Xray synchronization loop run for the client's lifetime.
// It must be called before Start; the loop usually needs the client's own exchange.
func (c *Client) SetXraySync(sync func(context.Context)) { c.xraySync = sync }

func newClient(cfg *config.Config, instancePath string) *Client {
	return newClientWithHost(cfg, instancePath, defaultMachineIDPaths, defaultDMIUUIDPath)
}

func newClientWithHost(cfg *config.Config, instancePath string, machinePaths []string, dmiUUIDPath string) *Client {
	key, _ := securechan.ParsePublicKey(cfg.MasterPublicKey) // Validate rejects malformed configured keys.
	// The controller closes idle HTTP connections after 5 seconds, which is
	// also the sync interval. Retire our idle connection before that boundary
	// rather than race its close with a POST or replay a request after EOF.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.IdleConnTimeout = 4 * time.Second
	instID := loadInstanceID(instancePath)
	return &Client{
		config: cfg, masterPubKey: key, startTime: time.Now().UTC(), currentMode: ModePull,
		modeChanged: make(chan struct{}),
		publicIPs:   systeminfo.NewPublicIPResolver(),
		instanceID:  instID,
		machineID:   loadMachineID(machinePaths, dmiUUIDPath, instID),
		httpClient: &http.Client{
			Transport:     transport,
			Timeout:       DefaultHTTPClientTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (c *Client) notifyModeChangedLocked() {
	if c.modeChanged != nil {
		close(c.modeChanged)
		c.modeChanged = make(chan struct{})
	}
}

func (c *Client) ExchangeXray(ctx context.Context, payload []byte) ([]byte, error) {
	if c.wsManaged.Load() {
		for {
			c.wsMu.RLock()
			p := c.wsPeer
			c.modeMu.RLock()
			conflict := time.Now().Before(c.tokenConflictUntil)
			mode, connected, ch := c.currentMode, c.connected, c.modeChanged
			c.modeMu.RUnlock()
			c.wsMu.RUnlock()
			if p != nil {
				return p.exchangeXray(ctx, payload)
			}
			if conflict {
				return nil, errTokenInUse
			}
			if mode == ModeHTTP && connected {
				return c.doEncryptedHTTP(ctx, c.endpoint("/api/v1/remote/xray/sync", false), payload)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ch:
			}
		}
	}
	c.wsMu.RLock()
	p := c.wsPeer
	c.wsMu.RUnlock()
	if p != nil {
		return p.exchangeXray(ctx, payload)
	}
	return c.doEncryptedHTTP(ctx, c.endpoint("/api/v1/remote/xray/sync", false), payload)
}
func (c *Client) setMode(mode ConnectionMode, connected bool) {
	c.modeMu.Lock()
	defer c.modeMu.Unlock()
	changed := c.currentMode != mode || c.connected != connected
	if changed {
		slog.Info("Agent connection state changed", "event", "transport.state", "mode", mode, "connected", connected)
	}
	if connected {
		logging.Recovered("transport." + string(mode))
	}
	if connected && mode == ModeWebSocket {
		c.tokenConflictUntil = time.Time{}
	}
	c.currentMode, c.connected = mode, connected
	if changed || (connected && (mode == ModeWebSocket || mode == ModeHTTP)) {
		c.notifyModeChangedLocked()
	}
}
func (c *Client) IsConnected() bool { c.modeMu.RLock(); defer c.modeMu.RUnlock(); return c.connected }
func (c *Client) GetCurrentMode() ConnectionMode {
	c.modeMu.RLock()
	defer c.modeMu.RUnlock()
	return c.currentMode
}

func (c *Client) Start(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	c.cancel = cancel
	// IP discovery is shared with agent/info and must also run in pure Pull.
	c.wg.Add(1)
	go func() { defer c.wg.Done(); c.publicIPs.Run(ctx) }()
	// An incomplete installation can expose local diagnostics, but never sends
	// credentials over an unverified/plaintext fallback connection.
	if c.config.MasterURL == "" || c.config.Token == "" || c.masterPubKey == nil {
		slog.Warn("Controller connection disabled; connection configuration incomplete", "event", "transport.disabled", "has_master_url", c.config.MasterURL != "", "has_token", c.config.Token != "", "has_master_key", c.masterPubKey != nil)
		return
	}
	if c.config.ConnectionMode == string(ModeWebSocket) || c.config.ConnectionMode == string(ModeAuto) {
		c.wsManaged.Store(true)
	}
	if c.xraySync != nil {
		c.wg.Add(1)
		go func() { defer c.wg.Done(); c.xraySync(ctx) }()
	}
	if c.config.ConnectionMode == "pull" {
		slog.Info("Pull management mode enabled; Xray snapshots use authenticated controller fetch", "event", "transport.pull")
		return
	}
	c.wg.Add(1)
	go func() { defer c.wg.Done(); c.run(ctx) }()
	c.wg.Add(1)
	go func() { defer c.wg.Done(); c.runHTTPProbe(ctx) }()
}

func (c *Client) Stop() {
	if c.cancel != nil {
		c.cancel()
	}
	c.wg.Wait()
	c.releaseHTTPSession()
	c.httpClient.CloseIdleConnections()
}

func wait(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// A newly discovered/changed address is reported immediately, or wakes a
// reconnect backoff. Existing healthy WebSocket connections are kept intact.
func (c *Client) waitForIPChange(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	case <-c.publicIPs.Changes():
		return true
	}
}

// step tells the transport loop how to continue after a connection attempt.
type step int

const (
	stepNext  step = iota // fall through to the next transport or the backoff wait
	stepRetry             // restart the loop immediately
	stepStop              // the client is stopping
)

// run tries WebSocket and then HTTP push according to the configured mode.
// HTTP push remains the outbound fallback where WebSocket upgrades are blocked
// and the controller cannot reach the inbound Pull listener.
func (c *Client) run(ctx context.Context) {
	backoff := ReconnectBaseBackoff
	for ctx.Err() == nil {
		if remaining := c.tokenConflictRemaining(); remaining > 0 {
			if !wait(ctx, remaining) {
				return
			}
		}
		mode := ConnectionMode(c.config.ConnectionMode)
		if mode == ModeWebSocket || mode == ModeAuto {
			switch c.attemptWebSocket(ctx, mode, &backoff) {
			case stepStop:
				return
			case stepRetry:
				continue
			}
		}
		if mode == ModeHTTP || mode == ModeAuto {
			switch c.attemptHTTP(ctx, mode, &backoff) {
			case stepStop:
				return
			case stepRetry:
				continue
			}
		}
		if c.tokenConflictRemaining() > 0 {
			backoff = min(max(backoff, TokenConflictBaseBackoff)*2, ReconnectMaxBackoff)
			continue
		}
		if !c.waitForIPChange(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, ReconnectMaxBackoff)
	}
}

func (c *Client) attemptWebSocket(ctx context.Context, mode ConnectionMode, backoff *time.Duration) step {
	started := time.Now()
	err := c.connectAndRun(ctx)
	if ctx.Err() != nil {
		return stepStop
	}
	if errors.Is(err, errTokenInUse) {
		c.rejectToken(*backoff)
		*backoff = min(max(*backoff, TokenConflictBaseBackoff)*2, ReconnectMaxBackoff)
		return stepRetry
	}
	if time.Since(started) >= WebSocketHeartbeatInterval {
		*backoff = ReconnectBaseBackoff
	}
	logging.Failure("transport.websocket", "cause", logging.Cause(err), "connection_duration_ms", time.Since(started).Milliseconds(), "configured_mode", mode, "backoff_ms", backoff.Milliseconds())
	return stepNext
}

// attemptHTTP keeps HTTP heartbeats running. In auto mode it returns after the
// backoff interval so that WebSocket is retried; a failed push leaves Pull available.
func (c *Client) attemptHTTP(ctx context.Context, mode ConnectionMode, backoff *time.Duration) step {
	until := time.Now().Add(*backoff)
	for ctx.Err() == nil {
		if err := c.sendHeartbeatHTTP(ctx); err != nil {
			if ctx.Err() != nil {
				return stepStop
			}
			if errors.Is(err, errTokenInUse) {
				c.rejectToken(*backoff)
			}
			c.setMode(ModePull, false)
			logging.Failure("transport.http", "cause", logging.Cause(err), "configured_mode", mode, "backoff_ms", backoff.Milliseconds())
			break
		}
		c.setMode(ModeHTTP, true)
		delay := WebSocketHeartbeatInterval
		if mode == ModeAuto && time.Until(until) < delay {
			delay = time.Until(until)
		}
		if !c.waitForIPChange(ctx, delay) {
			return stepStop
		}
		if mode == ModeAuto && !time.Now().Before(until) {
			break
		}
	}
	if ctx.Err() != nil {
		return stepStop
	}
	if mode == ModeAuto && c.IsConnected() {
		*backoff = min(*backoff*2, ReconnectMaxBackoff)
		return stepRetry
	}
	return stepNext
}

// endpoint preserves a deployment prefix such as https://host/shion.
func (c *Client) endpoint(path string, websocket bool) string {
	u, _ := url.Parse(c.config.MasterURL)
	u.Path = strings.TrimRight(u.Path, "/") + path
	u.RawPath = ""
	if websocket {
		if u.Scheme == "https" {
			u.Scheme = "wss"
		} else {
			u.Scheme = "ws"
		}
	}
	return u.String()
}

// SystemInfo only reads the cache; no external request can block an RPC or heartbeat.
func (c *Client) SystemInfo() map[string]any {
	info := systeminfo.Info()
	info["master_connection"] = config.MasterStatus(c.config)
	ipv4, ipv6 := c.publicIPs.Snapshot()
	if ipv4 != "" {
		info["public_ipv4"] = ipv4
	}
	if ipv6 != "" {
		info["public_ipv6"] = ipv6
	}
	return info
}

func (c *Client) heartbeat() map[string]any {
	info := c.SystemInfo()
	port, _ := strconv.Atoi(c.config.ListenPort)
	info["agent_version"], info["boot_time"] = version.Version, c.startTime.Unix()
	info["listen_port"], info["local_time"] = port, time.Now().Unix()
	info["instance_id"] = c.instanceID
	info["machine_id"] = c.machineID
	return info
}

func (c *Client) sendHeartbeatHTTP(ctx context.Context) error {
	payload, err := json.Marshal(c.heartbeat())
	if err != nil {
		return err
	}
	response, err := c.doEncryptedHTTP(ctx, c.endpoint(PathRemoteHeartbeat, false), payload)
	if err != nil {
		return err
	}
	var result struct {
		Success bool `json:"success"`
	}
	if err := strictjson.Unmarshal(response, &result); err != nil {
		return err
	}
	if !result.Success {
		return fmt.Errorf("heartbeat rejected")
	}
	return nil
}

var errTokenInUse = errors.New("client token is already in use by another online node")

func (c *Client) tokenConflictRemaining() time.Duration {
	c.modeMu.RLock()
	defer c.modeMu.RUnlock()
	return time.Until(c.tokenConflictUntil)
}

func (c *Client) rejectToken(backoff time.Duration) {
	// A late HTTP rejection after WS admission belongs to the retired HTTP session.
	c.wsMu.RLock()
	defer c.wsMu.RUnlock()
	if c.wsPeer != nil {
		return
	}
	delay := min(max(backoff, TokenConflictBaseBackoff), ReconnectMaxBackoff)
	c.modeMu.Lock()
	first := !time.Now().Before(c.tokenConflictUntil)
	if until := time.Now().Add(delay); until.After(c.tokenConflictUntil) {
		c.tokenConflictUntil = until
	}
	c.currentMode, c.connected = ModePull, false
	c.notifyModeChangedLocked()
	c.modeMu.Unlock()
	if first {
		slog.Warn("Client token is occupied by another online node; HTTP fallback paused", "event", "transport.token_conflict", "error_code", "token_in_use", "retry_in_seconds", delay.Seconds())
	}
}
