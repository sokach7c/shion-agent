package transport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/probe"
)

func requestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("random source unavailable")
	}
	return hex.EncodeToString(b[:])
}
func (c *Client) syncPayload() map[string]any {
	id := requestID()
	c.probeMu.Lock()
	c.probeSyncID = id
	c.probeMu.Unlock()
	return map[string]any{"request_id": id, "version": probe.ProtocolVersion, "capabilities": c.probe.Capabilities()}
}
func (c *Client) acceptProbe(kind string, payload json.RawMessage) {
	if c.probe == nil {
		return
	}
	if kind == "probe_config_changed" {
		c.requestProbeSync()
		return
	}
	var result struct {
		Version int    `json:"version"`
		Result  string `json:"result"`
	}
	// Peek at version and result only; probe.DecodeConfig decodes the full document strictly.
	if json.Unmarshal(payload, &result) != nil {
		logging.Failure("probe.protocol", "error_code", "invalid_message")
		return
	}
	if result.Version != probe.ProtocolVersion {
		logging.Failure("probe.protocol", "error_code", "unsupported_protocol")
		return
	}
	logging.Recovered("probe.protocol")
	if result.Result == "config_stale" || result.Result == "epoch_conflict" || result.Result == "rejected" {
		c.requestProbeSync()
	}
	if kind == "probe_config" {
		cfg, err := probe.DecodeConfig(payload)
		if err != nil {
			logging.Failure("probe.config", "stage", "decode_config", "cause", logging.Cause(err))
			return
		}
		c.probeMu.Lock()
		matches := cfg.RequestID == c.probeSyncID
		c.probeMu.Unlock()
		if matches {
			if err := c.probe.ApplyConfig(cfg); err != nil {
				logging.Failure("probe.config", "stage", "apply_config", "cause", logging.Cause(err), "revision", cfg.Revision)
			} else {
				logging.Recovered("probe.config")
			}
		}
		return
	}
	c.probe.HandleResult(payload)
}
func probeKind(action string) string {
	switch action {
	case "applied":
		return "probe_config_applied"
	default:
		return "probe_" + action
	}
}
func (c *Client) runWSProbe(ctx context.Context, p *peer) {
	if c.probe == nil {
		return
	}
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	nextSync := time.Time{}
	for ctx.Err() == nil {
		if c.consumeProbeSync() || time.Now().After(nextSync) {
			if err := p.send("probe_sync", c.syncPayload()); err != nil {
				if ctx.Err() == nil {
					logging.Failure("probe.websocket_sync", "cause", logging.Cause(err))
				}
				return
			}
			logging.Recovered("probe.websocket_sync")
			nextSync = time.Now().Add(30 * time.Second)
		}
		for _, msg := range c.probe.Pending(true) {
			if err := p.send(probeKind(msg.Action), msg.Payload); err != nil {
				if ctx.Err() == nil {
					logging.Failure("probe.websocket_upload", "cause", logging.Cause(err), "action", msg.Action)
				}
				return
			}
			logging.Recovered("probe.websocket_upload")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (c *Client) runHTTPProbe(ctx context.Context) {
	if c.probe == nil {
		return
	}
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	nextSync := time.Time{}
	unavailableUntil := time.Time{}
	for ctx.Err() == nil {
		if time.Now().Before(unavailableUntil) {
			if !wait(ctx, time.Until(unavailableUntil)) {
				return
			}
		}
		if c.GetCurrentMode() == ModeHTTP {
			if c.consumeProbeSync() || time.Now().After(nextSync) {
				data, _ := json.Marshal(c.syncPayload())
				response, err := c.doEncryptedHTTP(ctx, c.endpoint("/api/v1/remote/probe/sync", false), data)
				if err == nil {
					logging.Recovered("probe.http_sync")
					c.acceptProbe("probe_config", response)
					nextSync = time.Now().Add(30 * time.Second)
				} else {
					delay := probeRetryDelay(err)
					if ctx.Err() == nil {
						logging.Failure("probe.http_sync", "cause", logging.Cause(err), "retry_in_seconds", delay.Seconds())
					}
					nextSync = time.Now().Add(delay)
					if delay == 5*time.Minute {
						unavailableUntil = nextSync
						continue
					}
				}
			}
			for _, msg := range c.probe.Pending(true) {
				if c.GetCurrentMode() != ModeHTTP {
					break
				}
				requestCtx := ctx
				cancel := func() {}
				if msg.Action == "report" {
					requestCtx, cancel = context.WithTimeout(ctx, c.probe.AckTimeout())
				}
				response, err := c.doEncryptedHTTP(requestCtx, c.endpoint("/api/v1/remote/probe/"+msg.Action, false), msg.Payload)
				cancel()
				if err != nil {
					if probeRetryDelay(err) == 5*time.Minute {
						unavailableUntil = time.Now().Add(5 * time.Minute)
						nextSync = unavailableUntil
					}
					if ctx.Err() == nil {
						logging.Failure("probe.http_upload", "cause", logging.Cause(err), "action", msg.Action)
					}
					break
				}
				logging.Recovered("probe.http_upload")
				c.acceptProbe("probe_result", response)
			}
		} else {
			nextSync = time.Time{}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// HTTP heartbeats and probe reports share one encrypted session. An exchange is
// always made on the heartbeat endpoint, never on a metric mutation endpoint.
func (c *Client) doEncryptedHTTP(ctx context.Context, address string, payload []byte) ([]byte, error) {
	if c.tokenConflictRemaining() > 0 {
		return nil, errTokenInUse
	}
	body, err := c.encryptedHTTP(ctx, address, payload)
	if errors.Is(err, errTokenInUse) {
		c.rejectToken(TokenConflictBaseBackoff)
	}
	return body, err
}

func (c *Client) requestProbeSync() { c.probeMu.Lock(); c.probeSyncNeeded = true; c.probeMu.Unlock() }
func (c *Client) consumeProbeSync() bool {
	c.probeMu.Lock()
	defer c.probeMu.Unlock()
	value := c.probeSyncNeeded
	c.probeSyncNeeded = false
	return value
}

func probeRetryDelay(err error) time.Duration {
	var status logging.HTTPStatusError
	if errors.As(err, &status) && int(status) == http.StatusNotFound {
		return 5 * time.Minute
	}
	return 5 * time.Second
}
