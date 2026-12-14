package transport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
	if kind == "probe_report_result" {
		if c.probe.HandleResult(payload) {
			c.requestProbeSync()
		}
		return
	}
	cfg, err := probe.DecodeConfig(payload)
	if err != nil {
		logging.Failure("probe.config", "stage", "decode_config", "cause", logging.Cause(err))
		return
	}
	c.probeMu.Lock()
	matches := cfg.RequestID != "" && cfg.RequestID == c.probeSyncID
	c.probeMu.Unlock()
	if !matches {
		return
	}
	if err := c.probe.ApplyConfig(cfg); err != nil {
		logging.Failure("probe.config", "stage", "apply_config", "cause", logging.Cause(err), "revision", cfg.Revision)
	} else {
		logging.Recovered("probe.config")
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
		if report := c.probe.NextReport(); report != nil {
			if err := p.send("probe_report", report); err != nil {
				if ctx.Err() == nil {
					logging.Failure("probe.websocket_upload", "cause", logging.Cause(err))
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
func (c *Client) requestProbeSync() { c.probeMu.Lock(); c.probeSyncNeeded = true; c.probeMu.Unlock() }
func (c *Client) consumeProbeSync() bool {
	c.probeMu.Lock()
	defer c.probeMu.Unlock()
	value := c.probeSyncNeeded
	c.probeSyncNeeded = false
	return value
}
