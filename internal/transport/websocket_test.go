package transport

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/probe"
)

func TestProbeConfigStaleRequestsOneRefresh(t *testing.T) {
	c := newTestClient(t, &config.Config{})
	c.probe = probe.New(t.Context())
	defer c.probe.Stop()
	agent, controller, _ := websocketPair(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.runWSProbe(ctx, agent)
	}()
	defer func() { cancel(); <-done }()
	read := func(want string, value any) {
		t.Helper()
		_ = controller.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		var frame message
		if err := controller.conn.ReadJSON(&frame); err != nil || frame.Type != want {
			t.Fatalf("got %s, want %s: %v", frame.Type, want, err)
		}
		if err := json.Unmarshal(frame.Payload, value); err != nil {
			t.Fatal(err)
		}
	}
	for _, revision := range []string{"1", "2"} {
		var sync struct {
			RequestID string `json:"request_id"`
		}
		read("probe_sync", &sync)
		cfg := probe.Config{
			Version: probe.ProtocolVersion, RequestID: sync.RequestID, Revision: revision,
			Groups:               map[string]bool{"system": false, "network": false, "probe": false, "xray": false},
			SpeedIntervalSeconds: 1, ReportIntervalSeconds: 5, SystemIntervalSeconds: 3, ProbeIntervalSeconds: 10,
		}
		payload, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		c.acceptProbe("probe_config", payload)
		var report probe.Report
		read("probe_report", &report)
		if report.Revision != revision || report.Epoch == "" {
			t.Fatal("configuration did not start reporting", report)
		}
		result := "accepted"
		if revision == "1" {
			result = "config_stale"
		}
		reply, err := json.Marshal(map[string]any{"version": cfg.Version, "request_id": report.RequestID, "result": result})
		if err != nil {
			t.Fatal(err)
		}
		c.acceptProbe("probe_report_result", reply)
		if revision == "2" && c.consumeProbeSync() {
			t.Fatal("unexpected refresh after", result)
		}
	}
}

func TestWebSocketUnauthorizedBeforePolicyClose(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if _, _, err := conn.ReadMessage(); err != nil {
			t.Error(err)
			return
		}
		if err := conn.WriteJSON(map[string]any{
			"type":    "auth_result",
			"payload": map[string]any{"success": false, "code": "unauthorized"},
		}); err != nil {
			t.Error(err)
			return
		}
		closeFrame := websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "")
		_ = conn.WriteControl(websocket.CloseMessage, closeFrame, time.Now().Add(time.Second))
	}))
	defer server.Close()
	c := newTestClient(t, &config.Config{MasterURL: server.URL, Token: "revoked-token"})
	c.dialer.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	err := c.connectAndRun(t.Context())
	if err == nil || err.Error() != "authentication rejected" || c.wsPeer != nil {
		t.Fatalf("expected authentication rejection without a session, got %v", err)
	}
}

func TestWebSocketAuthenticationRPCAndUpgradeStream(t *testing.T) {
	accepted := make(chan *websocket.Conn, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/panel/api/v1/remote/ws" {
			t.Error("unexpected WebSocket endpoint")
		}
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		accepted <- conn
	}))
	defer server.Close()
	c := newTestClient(t, &config.Config{MasterURL: server.URL + "/panel/", Token: "test-token"})
	wake := make(chan struct{}, 1)
	c.onXrayWake = func() { wake <- struct{}{} }
	c.dialer.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/operations/test", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if !Authenticated(r) || r.URL.Query().Get("id") != "a b" || err != nil || string(body) != `{"test":true}` {
			t.Error("RPC lost authentication, query or body")
		}
		if _, ok := w.(http.Flusher); ok {
			t.Error("ordinary RPC exposed streaming")
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	const event = "data: {\"type\":\"complete\"}\n\n"
	mux.HandleFunc("POST /api/v1/agent/upgrade", func(w http.ResponseWriter, r *http.Request) {
		if !Authenticated(r) {
			t.Error("unauthenticated stream")
		}
		_, _ = io.WriteString(w, event)
		w.(http.Flusher).Flush()
	})
	c.rpc = mux
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- c.connectAndRun(ctx) }()
	var conn *websocket.Conn
	select {
	case conn = <-accepted:
	case err := <-stopped:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	read := func(want string) map[string]any {
		t.Helper()
		kind, raw, err := conn.ReadMessage()
		if err != nil || kind != websocket.TextMessage {
			t.Fatal("expected text frame", err)
		}
		var frame struct {
			Type    string         `json:"type"`
			Payload map[string]any `json:"payload"`
		}
		if json.Unmarshal(raw, &frame) != nil || frame.Type != want {
			t.Fatalf("got %s, want %s", frame.Type, want)
		}
		return frame.Payload
	}
	send := func(kind string, payload any) {
		t.Helper()
		if err := conn.WriteJSON(map[string]any{"type": kind, "payload": payload}); err != nil {
			t.Fatal(err)
		}
	}
	auth := read("auth")
	if auth["token"] != c.config.Token || auth["instance_id"] != c.instanceID {
		t.Fatal("missing token or instance ID")
	}
	send("auth_result", map[string]any{"success": true, "message": "ok"})
	if _, ok := read("heartbeat")["token"]; ok {
		t.Fatal("token repeated in heartbeat")
	}
	send("heartbeat_ack", map[string]int{"server_time": 1})
	send("xray_wake", map[string]any{})
	select {
	case <-wake:
	case <-ctx.Done():
		t.Fatal("xray_wake was not delivered")
	}
	send("rpc_call", WSRPCCallPayload{RequestID: "normal", Method: "POST", Path: "/api/v1/operations/test", Query: "id=a+b", Body: json.RawMessage(`{"test":true}`)})
	reply := read("rpc_reply")
	if reply["status"] != float64(200) || reply["request_id"] != "normal" || reply["body"].(map[string]any)["ok"] != true {
		t.Fatal(reply)
	}
	send("rpc_call", WSRPCCallPayload{RequestID: "upgrade", Method: "POST", Path: "/api/v1/agent/upgrade", Stream: true})
	if data := read("rpc_stream_data"); data["request_id"] != "upgrade" || data["data"] != event {
		t.Fatal(data)
	}
	if reply := read("rpc_reply"); reply["status"] != float64(200) || reply["request_id"] != "upgrade" {
		t.Fatal(reply)
	}
	exchanged := make(chan error, 1)
	go func() {
		_, err := c.ExchangeXray(ctx, []byte(`{"state":{}}`))
		exchanged <- err
	}()
	read("xray_sync")
	cancel()
	if err := <-exchanged; err == nil {
		t.Fatal("interrupted exchange succeeded")
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("WebSocket workers did not drain")
	}
}
