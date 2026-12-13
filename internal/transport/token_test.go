package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/securechan"
)

func newTestClient(t *testing.T, cfg *config.Config) *Client {
	t.Helper()
	return newClient(cfg, filepath.Join(t.TempDir(), "instance-id"))
}

func TestInstanceIdentityPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state/instance-id")
	first := newClient(&config.Config{}, path)
	second := newClient(&config.Config{}, path)
	id := first.instanceID
	decoded, err := hex.DecodeString(id)
	if err != nil || len(decoded) != 16 || second.instanceID != id || first.heartbeat()["instance_id"] != id {
		t.Fatal("identity not persisted", err)
	}
	file, err := os.Stat(path)
	if err != nil || file.Mode().Perm() != 0600 {
		t.Fatal(file, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if next := loadInstanceID(path); next == id {
		t.Fatal("reinstallation reused removed identity")
	}
	var wg sync.WaitGroup
	expected := loadInstanceID(path)
	for range 8 {
		wg.Go(func() {
			if actual := loadInstanceID(path); actual != expected {
				t.Error("concurrent identity changed")
			}
		})
	}
	wg.Wait()
	other := loadInstanceID(filepath.Join(t.TempDir(), "instance-id"))
	if other == expected {
		t.Fatal("different state dirs share identity")
	}
	// A regular file as the parent reliably simulates an unwritable state directory, even as root.
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	fallback := newClient(&config.Config{}, filepath.Join(blocked, "instance-id"))
	if len(fallback.instanceID) != 32 || fallback.heartbeat()["instance_id"] != fallback.instanceID {
		t.Fatal("no process-local fallback")
	}
}

func TestMachineIDStabilityAndCloneSeparation(t *testing.T) {
	dir := t.TempDir()
	midFile := filepath.Join(dir, "machine-id")
	dmiFileA := filepath.Join(dir, "dmi-a")
	dmiFileB := filepath.Join(dir, "dmi-b")
	zeroDmi := filepath.Join(dir, "dmi-zero")
	if err := os.WriteFile(midFile, []byte("0123456789abcdef0123456789abcdef\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dmiFileA, []byte("11111111-2222-3333-4444-555555555555\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dmiFileB, []byte("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zeroDmi, []byte("00000000-0000-0000-0000-000000000000\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Uninstall + reinstall deletes instance-id, yet same host produces the exact same machine_id.
	first := newClientWithHost(&config.Config{}, filepath.Join(t.TempDir(), "instance-id"), []string{midFile}, dmiFileA)
	reinstalled := newClientWithHost(&config.Config{}, filepath.Join(t.TempDir(), "instance-id"), []string{midFile}, dmiFileA)
	if len(first.machineID) != 64 || first.machineID != reinstalled.machineID {
		t.Fatalf("same host reinstall changed machine_id: %s vs %s", first.machineID, reinstalled.machineID)
	}
	if first.instanceID == reinstalled.instanceID {
		t.Fatal("reinstall should still generate a fresh instance_id")
	}
	if first.heartbeat()["machine_id"] != first.machineID {
		t.Fatal("heartbeat missing machine_id")
	}

	// Cloned VM with same /etc/machine-id but distinct hypervisor DMI UUID gets a distinct machine_id.
	clone := newClientWithHost(&config.Config{}, filepath.Join(t.TempDir(), "instance-id"), []string{midFile}, dmiFileB)
	if clone.machineID == first.machineID {
		t.Fatal("cloned VM with different DMI UUID collided with original machine_id")
	}

	// Placeholder DMI UUID (all zeros) is ignored cleanly so machine-id alone is hashed.
	noDMI := newClientWithHost(&config.Config{}, filepath.Join(t.TempDir(), "instance-id"), []string{midFile}, filepath.Join(dir, "missing"))
	withZeroDMI := newClientWithHost(&config.Config{}, filepath.Join(t.TempDir(), "instance-id"), []string{midFile}, zeroDmi)
	if noDMI.machineID != withZeroDMI.machineID {
		t.Fatal("all-zero placeholder DMI UUID was not ignored")
	}

	// Fallback when neither machine-id nor DMI UUID exists derives from instance_id.
	fallback := newClientWithHost(&config.Config{}, filepath.Join(t.TempDir(), "instance-id"), []string{filepath.Join(dir, "missing")}, filepath.Join(dir, "missing-dmi"))
	if len(fallback.machineID) != 64 {
		t.Fatalf("invalid fallback machine_id: %q", fallback.machineID)
	}
}

func rejectServer(t *testing.T) (*httptest.Server, ed25519.PublicKey, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	key, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wsCalls, httpCalls := new(atomic.Int32), new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PathRemoteWebSocket {
			httpCalls.Add(1)
			w.WriteHeader(409)
			return
		}
		wsCalls.Add(1)
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		var exchange struct {
			Payload struct {
				Public string `json:"agent_ephemeral_pub"`
			} `json:"payload"`
		}
		if err := conn.ReadJSON(&exchange); err != nil {
			t.Error(err)
			return
		}
		agent, err := base64.StdEncoding.DecodeString(exchange.Payload.Public)
		if err != nil {
			t.Error(err)
			return
		}
		private, master, err := securechan.GenerateEphemeral()
		if err != nil {
			t.Error(err)
			return
		}
		shared, err := securechan.ComputeSharedSecret(private, agent)
		if err != nil {
			t.Error(err)
			return
		}
		session, err := securechan.DeriveSession(shared, agent, master, true)
		if err != nil {
			t.Error(err)
			return
		}
		if err := conn.WriteJSON(map[string]any{"type": "key_exchange_resp", "payload": map[string]string{"master_ephemeral_pub": base64.StdEncoding.EncodeToString(master), "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, master)), "signature_v2": signHandshake(privateKey, securechan.HandshakeWebSocket, agent, master)}}); err != nil {
			t.Error(err)
			return
		}
		p := &peer{conn: conn, session: session}
		msg, err := p.receive()
		if err != nil {
			t.Error(err)
			return
		}
		var auth map[string]any
		if err := json.Unmarshal(msg.Payload, &auth); err != nil {
			t.Error(err)
			return
		}
		if msg.Type != "auth" || len(auth["instance_id"].(string)) != 32 || len(auth["machine_id"].(string)) != 64 {
			t.Error("missing auth identity")
		}
		if err := p.send("auth_result", map[string]any{"success": false, "code": "token_in_use", "message": "该客户端 Token 已被另一在线节点占用"}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	return server, key, wsCalls, httpCalls
}

func TestWSTokenConflictSkipsHTTPAndWaits(t *testing.T) {
	server, key, wsCalls, httpCalls := rejectServer(t)
	c := newTestClient(t, &config.Config{MasterURL: server.URL, Token: "test", MasterPublicKey: base64.StdEncoding.EncodeToString(key), ConnectionMode: "auto"})
	if err := c.connectAndRun(context.Background()); !errors.Is(err, errTokenInUse) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	c.run(ctx)
	if wsCalls.Load() != 2 || httpCalls.Load() != 0 || c.IsConnected() {
		t.Fatalf("ws=%d http=%d connected=%v", wsCalls.Load(), httpCalls.Load(), c.IsConnected())
	}
	remaining := c.tokenConflictRemaining()
	if remaining < TokenConflictBaseBackoff-time.Second || remaining > ReconnectMaxBackoff {
		t.Fatal(remaining)
	}
	// Independent Xray sync must obey the same rejection cooldown.
	if _, err := c.ExchangeXray(context.Background(), []byte(`{}`)); !errors.Is(err, errTokenInUse) || httpCalls.Load() != 0 {
		t.Fatal(err, httpCalls.Load())
	}
	c.rejectToken(time.Hour)
	if remaining := c.tokenConflictRemaining(); remaining > ReconnectMaxBackoff || remaining < ReconnectMaxBackoff-time.Second {
		t.Fatal(remaining)
	}
}

func TestHTTPHeartbeatConflictAndConcurrentSync(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(http.StatusConflict) }))
	defer server.Close()
	c := newTestClient(t, &config.Config{MasterURL: server.URL, Token: "test", ConnectionMode: "http"})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	c.run(ctx)
	if calls.Load() != 1 || c.IsConnected() || c.tokenConflictRemaining() < TokenConflictBaseBackoff-time.Second {
		t.Fatal(calls.Load(), c.IsConnected(), c.tokenConflictRemaining())
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, err := c.ExchangeXray(context.Background(), []byte(`{}`))
			if !errors.Is(err, errTokenInUse) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("HTTP attempted during cooldown")
	}
}

func TestEncryptedHTTPTokenConflictClearsSession(t *testing.T) {
	session, _ := sessionPair(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		_, _ = w.Write([]byte(`{"error_code":"token_in_use"}`))
	}))
	defer server.Close()
	c := newTestClient(t, &config.Config{MasterURL: server.URL, Token: "test"})
	c.httpSession = session
	_, err := c.ExchangeXray(context.Background(), []byte(`{}`))
	if !errors.Is(err, errTokenInUse) || c.httpSession != nil || c.IsConnected() {
		t.Fatal(err, c.httpSession)
	}
}

func TestLateHTTPConflictDoesNotInvalidateAcceptedWS(t *testing.T) {
	c := newTestClient(t, &config.Config{})
	c.rejectToken(time.Minute)
	c.wsPeer = &peer{}
	c.setMode(ModeWebSocket, true)
	c.rejectToken(time.Minute)
	if !c.IsConnected() || c.GetCurrentMode() != ModeWebSocket || c.tokenConflictRemaining() > 0 {
		t.Fatal("late HTTP conflict displaced authenticated WS")
	}
}

func TestWSManagedExchangeXrayWaitsForWSWithoutHTTPRace(t *testing.T) {
	key, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var httpCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PathRemoteWebSocket {
			httpCalls.Add(1)
			w.WriteHeader(http.StatusConflict)
			return
		}
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		var exchange struct {
			Payload struct {
				Public string `json:"agent_ephemeral_pub"`
			} `json:"payload"`
		}
		if err := conn.ReadJSON(&exchange); err != nil {
			return
		}
		agent, _ := base64.StdEncoding.DecodeString(exchange.Payload.Public)
		private, master, _ := securechan.GenerateEphemeral()
		shared, _ := securechan.ComputeSharedSecret(private, agent)
		session, _ := securechan.DeriveSession(shared, agent, master, true)
		_ = conn.WriteJSON(map[string]any{
			"type": "key_exchange_resp",
			"payload": map[string]string{
				"master_ephemeral_pub": base64.StdEncoding.EncodeToString(master),
				"signature":            base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, master)),
				"signature_v2":         signHandshake(privateKey, securechan.HandshakeWebSocket, agent, master),
			},
		})
		p := &peer{conn: conn, session: session}
		if _, err := p.receive(); err != nil {
			return
		}
		// Delay WS auth_result slightly so a racing XraySync would hit HTTP if uncoordinated.
		time.Sleep(40 * time.Millisecond)
		if err := p.send("auth_result", map[string]any{"success": true, "message": "ok"}); err != nil {
			return
		}
		for {
			msg, err := p.receive()
			if err != nil {
				return
			}
			if msg.Type == "xray_sync" {
				var req struct {
					RequestID string          `json:"request_id"`
					Data      json.RawMessage `json:"data"`
				}
				_ = json.Unmarshal(msg.Payload, &req)
				_ = p.send("xray_sync_reply", map[string]any{"request_id": req.RequestID, "status": 200, "data": map[string]bool{"ok": true}})
			}
		}
	}))
	defer server.Close()

	synced := make(chan error, 1)
	var c *Client
	c = newClient(&config.Config{
		MasterURL:       server.URL,
		Token:           "test",
		MasterPublicKey: base64.StdEncoding.EncodeToString(key),
		ConnectionMode:  "auto",
	}, filepath.Join(t.TempDir(), "instance-id"))
	c.xraySync = func(ctx context.Context) {
		reply, err := c.ExchangeXray(ctx, []byte(`{"state":{}}`))
		if err == nil && string(reply) != `{"ok":true}` {
			err = errors.New("unexpected reply: " + string(reply))
		}
		synced <- err
	}
	c.Start(context.Background())
	defer c.Stop()

	select {
	case err := <-synced:
		if err != nil {
			t.Fatalf("ExchangeXray failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for WS Xray exchange")
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls during WS startup, got %d", httpCalls.Load())
	}
}

func TestStopReleasesHTTPSessionOnDisconnect(t *testing.T) {
	var c *Client
	agentSession, controllerSession := sessionPair(t)
	var disconnected atomic.Bool
	var gotID atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PathRemoteDisconnect || r.Header.Get("X-Encrypted") != "1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		plain, err := controllerSession.DecryptWithAAD(body, testAAD(r, c, nil))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var payload map[string]string
		_ = json.Unmarshal(plain, &payload)
		gotID.Store(payload["instance_id"])
		disconnected.Store(true)
		reply, _ := controllerSession.EncryptWithAAD([]byte(`{"success":true}`), testAAD(r, c, body))
		w.Header().Set("X-Encrypted", "1")
		_, _ = w.Write(reply)
	}))
	defer server.Close()

	c = newTestClient(t, &config.Config{MasterURL: server.URL, Token: "test", ConnectionMode: "http"})
	c.httpSession = agentSession
	c.Stop()

	if !disconnected.Load() {
		t.Fatal("expected Stop to send encrypted HTTP disconnect")
	}
	if gotID.Load() != c.instanceID {
		t.Fatalf("disconnect instance_id=%v want %s", gotID.Load(), c.instanceID)
	}
	if c.httpSession != nil {
		t.Fatal("expected httpSession to be cleared on Stop")
	}
}
