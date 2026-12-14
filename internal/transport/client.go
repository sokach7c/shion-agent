package transport

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/probe"
	"github.com/sokach7c/shion-agent/internal/systeminfo"
	"github.com/sokach7c/shion-agent/internal/version"
)

type Client struct {
	config          *config.Config
	startTime       time.Time
	instanceID      string
	publicIPs       *systeminfo.PublicIPResolver
	rpc             http.Handler
	probe           *probe.Manager
	probeMu         sync.Mutex
	probeSyncID     string
	probeSyncNeeded bool
	xraySync        func(context.Context)
	onXrayWake      func()
	dialer          websocket.Dialer
	wsMu            sync.Mutex
	wsPeer          *peer
	ready           chan struct{}
	cancel          context.CancelFunc
	wg              sync.WaitGroup
}

type Options struct {
	OnXrayWake func()
	RPC        http.Handler
	Probe      *probe.Manager
}

func NewClient(cfg *config.Config, opts Options) *Client {
	c := newClient(cfg, cfg.Paths().InstanceID)
	c.rpc, c.probe, c.onXrayWake = opts.RPC, opts.Probe, opts.OnXrayWake
	return c
}

func newClient(cfg *config.Config, instancePath string) *Client {
	return &Client{
		config: cfg, startTime: time.Now().UTC(), instanceID: loadInstanceID(instancePath),
		publicIPs: systeminfo.NewPublicIPResolver(), ready: make(chan struct{}),
		dialer: websocket.Dialer{HandshakeTimeout: WebSocketHandshakeTimeout},
	}
}

func (c *Client) SetXraySync(sync func(context.Context)) { c.xraySync = sync }

// Wait for admission on startup and reconnect. Never replay an in-flight exchange.
func (c *Client) ExchangeXray(ctx context.Context, payload []byte) ([]byte, error) {
	for {
		c.wsMu.Lock()
		p, ready := c.wsPeer, c.ready
		c.wsMu.Unlock()
		if p != nil {
			return p.exchangeXray(ctx, payload)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ready:
		}
	}
}

func (c *Client) Start(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	c.cancel = cancel
	if !config.ValidMasterURL(c.config.MasterURL) || c.config.Token == "" {
		slog.Warn("Controller HTTPS URL and token required", "event", "transport.disabled")
		return
	}
	c.wg.Go(func() { c.publicIPs.Run(ctx) })
	if c.xraySync != nil {
		c.wg.Go(func() { c.xraySync(ctx) })
	}
	c.wg.Go(func() { c.run(ctx) })
}

func (c *Client) Stop() {
	if c.cancel != nil {
		c.cancel()
	}
	c.wg.Wait()
}

func (c *Client) run(ctx context.Context) {
	backoff := ReconnectBaseBackoff
	for ctx.Err() == nil {
		started := time.Now()
		err := c.connectAndRun(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= WebSocketHeartbeatInterval {
			backoff = ReconnectBaseBackoff
		}
		logging.Failure("transport.websocket", "cause", logging.Cause(err), "connection_duration_ms", time.Since(started).Milliseconds(), "backoff_ms", backoff.Milliseconds())
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		case <-c.publicIPs.Changes():
		}
		backoff = min(backoff*2, ReconnectMaxBackoff)
	}
}

func (c *Client) endpoint() string {
	u, _ := url.Parse(c.config.MasterURL)
	u.Scheme = "wss"
	u.Path = strings.TrimRight(u.Path, "/") + PathRemoteWebSocket
	u.RawPath = ""
	return u.String()
}

// SystemInfo only reads the cache; no external request can block an RPC or heartbeat.
func (c *Client) SystemInfo() map[string]any {
	info := systeminfo.Info()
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
	info["agent_version"], info["boot_time"] = version.Version, c.startTime.Unix()
	info["local_time"] = time.Now().Unix()
	info["instance_id"] = c.instanceID
	return info
}
