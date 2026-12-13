package transport

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/securechan"
	"github.com/sokach7c/shion-agent/internal/strictjson"
	"github.com/sokach7c/shion-agent/internal/version"
)

type message struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

type peer struct {
	conn      *websocket.Conn
	session   *securechan.Session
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
	data, err = p.session.Encrypt(data)
	if err != nil {
		return err
	}
	if len(data) > MaxMessageSize {
		return fmt.Errorf("encrypted frame exceeds size limit")
	}
	_ = p.conn.SetWriteDeadline(time.Now().Add(WebSocketWriteDeadline))
	return p.conn.WriteMessage(websocket.BinaryMessage, data)
}

func (p *peer) receive() (message, error) {
	var value message
	_ = p.conn.SetReadDeadline(time.Now().Add(WebSocketIdleDeadline))
	kind, data, err := p.conn.ReadMessage()
	if err != nil {
		return value, err
	}
	if kind != websocket.BinaryMessage {
		return value, fmt.Errorf("expected encrypted message")
	}
	data, err = p.session.Decrypt(data)
	if err != nil {
		return value, err
	}
	err = strictjson.Unmarshal(data, &value)
	return value, err
}

func (c *Client) connectAndRun(parent context.Context) (resultErr error) {
	stage := "dial"
	defer func() { resultErr = logging.Stage(stage, resultErr) }()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	dialer := websocket.Dialer{HandshakeTimeout: WebSocketHandshakeTimeout}
	conn, response, err := dialer.DialContext(ctx, c.endpoint(PathRemoteWebSocket, true), http.Header{"User-Agent": []string{version.UserAgent}})
	if err != nil {
		if response != nil {
			_ = response.Body.Close()
			return logging.HTTPStatusError(response.StatusCode)
		}
		return err
	}
	conn.SetReadLimit(MaxMessageSize)
	closeOnCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer closeOnCancel()
	defer conn.Close()
	stage = "key_exchange"
	session, err := c.performKeyExchange(conn)
	if err != nil {
		return err
	}
	p := &peer{conn: conn, session: session, pending: make(map[string]chan syncReply), done: ctx.Done()}
	auth := c.heartbeat()
	auth["token"] = c.config.Token
	stage = "send_authentication"
	if err := p.send("auth", auth); err != nil {
		return err
	}
	// The master must confirm authentication before RPC dispatch or port hiding.
	stage = "verify_authentication"
	_ = conn.SetReadDeadline(time.Now().Add(WebSocketReadDeadline))
	kind, data, err := conn.ReadMessage()
	if err != nil {
		return err
	}
	if kind != websocket.BinaryMessage {
		return fmt.Errorf("expected encrypted authentication result")
	}
	data, err = session.Decrypt(data)
	if err != nil {
		return err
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
	if result.Type == "auth_result" && !result.Payload.Success && result.Payload.Code == "token_in_use" {
		return errTokenInUse
	}
	if result.Type != "auth_result" || !result.Payload.Success {
		return fmt.Errorf("authentication rejected")
	}
	c.wsMu.Lock()
	c.wsPeer = p
	c.wsMu.Unlock()
	c.httpMu.Lock()
	c.httpSession = nil
	c.httpMu.Unlock()
	defer func() {
		c.wsMu.Lock()
		if c.wsPeer == p {
			c.wsPeer = nil
		}
		c.wsMu.Unlock()
	}()
	c.setMode(ModeWebSocket, true)
	if c.onWSConnected != nil {
		c.onWSConnected()
	}
	defer func() {
		c.setMode(ModePull, false)
		if c.onWSDisconnected != nil {
			c.onWSDisconnected()
		}
	}()

	var workers sync.WaitGroup
	defer func() { cancel(); _ = conn.Close(); workers.Wait() }()
	workers.Add(1)
	go func() {
		defer workers.Done()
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
	}()
	workers.Add(1)
	go func() { defer workers.Done(); c.runWSProbe(ctx, p) }()
	slots := make(chan struct{}, 16)
	stage = "receive_message"
	for ctx.Err() == nil {
		msg, err := p.receive()
		if err != nil {
			return err
		}
		switch msg.Type {
		case "xray_sync_reply":
			p.acceptSyncReply(msg.Payload)
		case "probe_config_changed", "probe_config", "probe_config_applied_result", "probe_epoch_result", "probe_report_result":
			c.acceptProbe(msg.Type, msg.Payload)
		case "heartbeat_ack", "config_update":
			// This stage has no remotely configurable business or metric modules.
		case "rpc_call":
			var call WSRPCCallPayload
			if strictjson.Unmarshal(msg.Payload, &call) != nil {
				return fmt.Errorf("invalid RPC message")
			}
			select {
			case slots <- struct{}{}:
				workers.Add(1)
				go func() { defer workers.Done(); defer func() { <-slots }(); c.handleRPCCall(ctx, p, call) }()
			default:
				_ = p.send("rpc_reply", WSRPCReplyPayload{RequestID: call.RequestID, Status: http.StatusServiceUnavailable, Body: json.RawMessage(`{"code":"unavailable","error":"Agent RPC concurrency limit reached"}`)})
			}
		}
	}
	return ctx.Err()
}

// performKeyExchange retains the original securechan-v1 signed ephemeral handshake.
func (c *Client) performKeyExchange(conn *websocket.Conn) (*securechan.Session, error) {
	agentPriv, agentPub, err := securechan.GenerateEphemeral()
	if err != nil {
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(WebSocketWriteDeadline))
	if err := conn.WriteJSON(map[string]any{"type": "key_exchange", "payload": map[string]string{"agent_ephemeral_pub": base64.StdEncoding.EncodeToString(agentPub)}}); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(WebSocketReadDeadline))
	_, data, err := conn.ReadMessage()
	if err != nil {
		return nil, err
	}
	var response struct {
		Type    string `json:"type"`
		Payload struct {
			Public string `json:"master_ephemeral_pub"`
			// Legacy is the v1 signature over the controller key alone, still sent for
			// older Agents. It is never accepted: it could be replayed by a relay.
			Legacy    string `json:"signature"`
			Signature string `json:"signature_v2"`
		} `json:"payload"`
	}
	if err := strictjson.Unmarshal(data, &response); err != nil {
		return nil, err
	}
	if response.Type != "key_exchange_resp" {
		return nil, fmt.Errorf("invalid handshake response")
	}
	return c.deriveSession(securechan.HandshakeWebSocket, agentPriv, agentPub, response.Payload.Public, response.Payload.Signature)
}

// deriveSession accepts only the v2 signature binding both ephemeral keys and the channel.
func (c *Client) deriveSession(channel string, private, public []byte, remote, signature string) (*securechan.Session, error) {
	master, err := base64.StdEncoding.DecodeString(remote)
	if err != nil || len(master) != 32 {
		return nil, fmt.Errorf("invalid master ephemeral key")
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || !securechan.Verify(c.masterPubKey, securechan.HandshakeMessage(channel, public, master), sig) {
		return nil, fmt.Errorf("invalid master signature")
	}
	shared, err := securechan.ComputeSharedSecret(private, master)
	if err != nil {
		return nil, err
	}
	return securechan.DeriveSession(shared, public, master, false)
}
