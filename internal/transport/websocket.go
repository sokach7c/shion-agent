package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/strictjson"
	"github.com/sokach7c/shion-agent/internal/version"
)

type message struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

type peer struct {
	conn      *websocket.Conn
	mu        sync.Mutex
	pendingMu sync.Mutex
	pending   map[string]chan syncReply
	done      <-chan struct{}
}

func (p *peer) send(kind string, payload any) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	data, err := json.Marshal(map[string]any{"type": kind, "payload": payload})
	if err != nil {
		return err
	}
	if len(data) > MaxMessageSize {
		return fmt.Errorf("WebSocket frame exceeds size limit")
	}
	_ = p.conn.SetWriteDeadline(time.Now().Add(WebSocketWriteDeadline))
	return p.conn.WriteMessage(websocket.TextMessage, data)
}

func (p *peer) receive() (message, error) {
	var value message
	_ = p.conn.SetReadDeadline(time.Now().Add(WebSocketIdleDeadline))
	kind, data, err := p.conn.ReadMessage()
	if err != nil {
		return value, err
	}
	if kind != websocket.TextMessage {
		return value, fmt.Errorf("expected JSON text frame")
	}
	err = strictjson.Unmarshal(data, &value)
	return value, err
}

func (c *Client) connectAndRun(parent context.Context) (resultErr error) {
	stage := "dial"
	defer func() { resultErr = logging.Stage(stage, resultErr) }()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	conn, response, err := c.dialer.DialContext(ctx, c.endpoint(), http.Header{"User-Agent": []string{version.UserAgent}})
	if err != nil {
		if response != nil {
			_ = response.Body.Close()
			return logging.HTTPStatusError(response.StatusCode)
		}
		return err
	}
	conn.SetReadLimit(MaxMessageSize)
	closeOnCancel := context.AfterFunc(ctx, func() {
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
		_ = conn.Close()
	})
	defer closeOnCancel()
	defer conn.Close()
	p := &peer{conn: conn, pending: make(map[string]chan syncReply), done: ctx.Done()}
	auth := c.heartbeat()
	auth["token"] = c.config.Token
	stage = "send_authentication"
	if err := p.send("auth", auth); err != nil {
		return err
	}
	// The master must confirm authentication before RPC dispatch.
	stage = "verify_authentication"
	_ = conn.SetReadDeadline(time.Now().Add(WebSocketReadDeadline))
	kind, data, err := conn.ReadMessage()
	if err != nil {
		return err
	}
	if kind != websocket.TextMessage {
		return fmt.Errorf("expected JSON authentication result")
	}
	var result struct {
		Type    string `json:"type"`
		Payload struct {
			Success bool   `json:"success"`
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"payload"`
	}
	if err := strictjson.Unmarshal(data, &result); err != nil {
		return err
	}
	if result.Type != "auth_result" || !result.Payload.Success {
		return fmt.Errorf("authentication rejected")
	}
	c.wsMu.Lock()
	c.wsPeer = p
	close(c.ready)
	c.wsMu.Unlock()
	logging.Recovered("transport.websocket")
	var workers sync.WaitGroup
	defer func() {
		c.wsMu.Lock()
		c.wsPeer = nil
		c.ready = make(chan struct{})
		c.wsMu.Unlock()
		cancel()
		_ = conn.Close()
		workers.Wait()
	}()

	workers.Go(func() {
		ticker := time.NewTicker(WebSocketHeartbeatInterval)
		defer ticker.Stop()
		for {
			if err := p.send("heartbeat", c.heartbeat()); err != nil {
				if ctx.Err() == nil {
					logging.Failure("transport.websocket_send", "stage", "heartbeat", "cause", logging.Cause(err))
				}
				_ = conn.Close()
				return
			}
			logging.Recovered("transport.websocket_send")
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			case <-c.publicIPs.Changes():
			}
		}
	})
	workers.Go(func() { c.runWSProbe(ctx, p) })
	slots := make(chan struct{}, 16)
	stage = "receive_message"
	for ctx.Err() == nil {
		msg, err := p.receive()
		if err != nil {
			return err
		}
		switch msg.Type {
		case "xray_wake":
			if c.onXrayWake != nil {
				c.onXrayWake()
			}
		case "xray_sync_reply":
			p.acceptSyncReply(msg.Payload)
		case "probe_config_changed", "probe_config", "probe_report_result":
			c.acceptProbe(msg.Type, msg.Payload)
		case "heartbeat_ack":
			continue
		case "rpc_call":
			var call WSRPCCallPayload
			if strictjson.Unmarshal(msg.Payload, &call) != nil {
				return fmt.Errorf("invalid RPC message")
			}
			select {
			case slots <- struct{}{}:
				workers.Go(func() {
					defer func() { <-slots }()
					c.handleRPCCall(ctx, p, call)
				})
			default:
				_ = p.send("rpc_reply", WSRPCReplyPayload{RequestID: call.RequestID, Status: http.StatusServiceUnavailable, Body: json.RawMessage(`{"code":"unavailable","error":"Agent RPC concurrency limit reached"}`)})
			}
		}
	}
	return ctx.Err()
}
