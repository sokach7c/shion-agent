package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/securechan"
)

func testAAD(req *http.Request, client *Client, request []byte) []byte {
	return securechan.PushAAD(strings.TrimPrefix(req.URL.Path, "/api/v1/remote/"), securechan.PushIdentity(client.instanceID, client.machineID), request)
}

func TestPushContextRejectsSubstitution(t *testing.T) {
	agent, controller := sessionPair(t)
	identity := securechan.PushIdentity("one", "machine")
	request, _ := agent.EncryptWithAAD(nil, securechan.PushAAD("heartbeat", identity, nil))
	for _, aad := range [][]byte{securechan.PushAAD("disconnect", identity, nil), securechan.PushAAD("heartbeat", securechan.PushIdentity("two", "machine"), nil), securechan.PushAAD("heartbeat", identity, request)} {
		if _, err := controller.DecryptWithAAD(request, aad); err == nil {
			t.Fatal("accepted wrong context")
		}
	}
	if _, err := controller.DecryptWithAAD(request, securechan.PushAAD("heartbeat", identity, nil)); err != nil {
		t.Fatal(err)
	}
}

func sessionPair(t *testing.T) (*securechan.Session, *securechan.Session) {
	t.Helper()
	shared, agent, master := make([]byte, 32), make([]byte, 32), make([]byte, 32)
	agent[0], master[0], shared[0] = 1, 2, 3
	a, err := securechan.DeriveSession(shared, agent, master, false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := securechan.DeriveSession(shared, agent, master, true)
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

func TestBusinessErrorsPreserveHTTPSession(t *testing.T) {
	for _, status := range []int{400, 401, 404, 409, 422, 500} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			agent, controller := sessionPair(t)
			var c *Client
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Header.Get("X-Key-Exchange") != "" {
					t.Error("unexpected re-handshake")
				}
				data, _ := io.ReadAll(r.Body)
				if _, err := controller.DecryptWithAAD(data, testAAD(r, c, nil)); err != nil {
					t.Error(err)
				}
				if calls == 1 {
					w.WriteHeader(status)
					return
				}
				reply, err := controller.EncryptWithAAD([]byte(`{"ok":true}`), testAAD(r, c, data))
				if err != nil {
					t.Error(err)
				}
				w.Header().Set("X-Encrypted", "1")
				_, _ = w.Write(reply)
			}))
			defer server.Close()
			c = newTestClient(t, &config.Config{MasterURL: server.URL, Token: "test"})
			c.httpSession = agent
			_, err := c.doEncryptedHTTP(context.Background(), server.URL+"/api/v1/remote/probe/sync", []byte(`{}`))
			if err == nil || c.httpSession != agent {
				t.Fatalf("business error reset session: %v", err)
			}
			body, err := c.ExchangeXray(context.Background(), []byte(`{}`))
			if err != nil || string(body) != `{"ok":true}` || calls != 2 {
				t.Fatalf("subsequent exchange: %s %v calls=%d", body, err, calls)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

type brokenBody struct{}

func (brokenBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (brokenBody) Close() error             { return nil }

func TestBrokenTransportResetsHTTPSession(t *testing.T) {
	for _, kind := range []string{"network", "read", "decrypt", "plaintext", "expired"} {
		t.Run(kind, func(t *testing.T) {
			session, _ := sessionPair(t)
			c := newTestClient(t, &config.Config{MasterURL: "http://unused", Token: "test"})
			c.httpSession = session
			c.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
				if kind == "network" {
					return nil, errors.New("connection lost")
				}
				r := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("invalid encrypted data"))}
				r.Header.Set("X-Encrypted", "1")
				if kind == "read" {
					r.Body = brokenBody{}
				}
				if kind == "plaintext" {
					r.Header.Del("X-Encrypted")
				}
				if kind == "expired" {
					r.StatusCode = 412
				}
				return r, nil
			})
			_, err := c.doEncryptedHTTP(context.Background(), c.endpoint("/api/v1/remote/heartbeat", false), []byte(`{}`))
			if err == nil || c.httpSession != nil {
				t.Fatalf("session retained after %s: %v", kind, err)
			}
		})
	}
}

func TestProbeMissingModuleBackoff(t *testing.T) {
	if got := probeRetryDelay(logging.Stage("send", logging.HTTPStatusError(404))); got != 5*time.Minute {
		t.Fatal(got)
	}
	if got := probeRetryDelay(logging.HTTPStatusError(503)); got != 5*time.Second {
		t.Fatal(got)
	}
}

func TestSlowProbeDoesNotBlockEncryptedHTTP(t *testing.T) {
	var c *Client
	session, controller := sessionPair(t)
	entered, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if _, err := controller.DecryptWithAAD(raw, testAAD(r, c, nil)); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/probe/report") {
			close(entered)
			<-release
		}
		reply, err := controller.EncryptWithAAD([]byte(`{"ok":true}`), testAAD(r, c, raw))
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("X-Encrypted", "1")
		_, _ = w.Write(reply)
	}))
	defer server.Close()
	var once sync.Once
	releaseProbe := func() { once.Do(func() { close(release) }) }
	defer releaseProbe()
	c = newTestClient(t, &config.Config{MasterURL: server.URL, Token: "test"})
	c.httpSession = session
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	probeDone := make(chan error, 1)
	go func() {
		_, err := c.doEncryptedHTTP(ctx, server.URL+"/api/v1/remote/probe/report", []byte(`{}`))
		probeDone <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("probe did not start")
	}
	fastDone := make(chan error, 1)
	go func() { _, err := c.ExchangeXray(ctx, []byte(`{}`)); fastDone <- err }()
	select {
	case err := <-fastDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("slow probe blocked Xray exchange")
	}
	releaseProbe()
	if err := <-probeDone; err != nil {
		t.Fatal(err)
	}
}

func TestOldHTTPExchangeCannotInvalidateNewSession(t *testing.T) {
	for _, kind := range []string{"network", "decrypt", "expired", "success"} {
		t.Run(kind, func(t *testing.T) {
			old, controller := sessionPair(t)
			newSession, err := securechan.DeriveSession(bytes.Repeat([]byte{9}, 32), make([]byte, 32), make([]byte, 32), false)
			if err != nil {
				t.Fatal(err)
			}
			c := newTestClient(t, &config.Config{MasterURL: "http://unused", Token: "test"})
			c.httpSession = old
			calls := 0
			c.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					c.httpMu.Lock()
					c.httpSession = newSession
					c.httpMu.Unlock()
				}
				if kind == "network" {
					return nil, errors.New("old transport failed")
				}
				raw, _ := io.ReadAll(r.Body)
				reply, _ := controller.EncryptWithAAD([]byte(`{}`), testAAD(r, c, raw))
				status := 200
				if kind == "decrypt" {
					reply = []byte("broken")
				}
				if kind == "expired" {
					status = 412
					if calls > 1 {
						status = 400
					}
				}
				header := make(http.Header)
				header.Set("X-Encrypted", "1")
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(string(reply)))}, nil
			})
			_, err = c.doEncryptedHTTP(context.Background(), c.endpoint("/api/v1/remote/heartbeat", false), []byte(`{}`))
			if kind == "success" && err != nil {
				t.Fatal("reply was not decrypted with its original session", err)
			}
			if kind != "success" && err == nil {
				t.Fatal("expected failure")
			}
			if c.httpSession != newSession {
				t.Fatal("old exchange invalidated a newer session")
			}
		})
	}
}

func TestHTTPHandshakeSerializesAndRecoversAfterExpiry(t *testing.T) {
	var c *Client
	key, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var controller *securechan.Session
	handshakes := 0
	expired := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if exchange := r.Header.Get("X-Key-Exchange"); exchange != "" {
			if r.URL.Path != "/api/v1/remote/heartbeat" {
				t.Error("handshake used mutation endpoint")
			}
			// Sent before any key exists: identity only, never the heartbeat's system information.
			var body map[string]any
			if raw, _ := io.ReadAll(r.Body); json.Unmarshal(raw, &body) != nil || len(body) != 3 || body["handshake"] != true || body["instance_id"] == nil || body["machine_id"] == nil {
				t.Errorf("plaintext handshake body %v", body)
			}
			public, err := base64.StdEncoding.DecodeString(exchange)
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			private, master, err := securechan.GenerateEphemeral()
			if err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			shared, err := securechan.ComputeSharedSecret(private, public)
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			controller, err = securechan.DeriveSession(shared, public, master, true)
			if err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			handshakes++
			expired = false
			w.Header().Set("X-Key-Exchange", base64.StdEncoding.EncodeToString(master)+"|"+base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, master)))
			identity := securechan.PushIdentity(body["instance_id"].(string), body["machine_id"].(string))
			if identity != r.Header.Get("X-Push-Identity") || r.Header.Get("Authorization") != securechan.HTTPProof("test", "shion-http-push-v1", append(public, identity...)) {
				t.Error("wrong identity binding")
			}
			w.Header().Set("X-Key-Exchange-Signature", signHandshake(privateKey, securechan.HandshakeHTTPPush+"\n"+identity, public, master))
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if expired {
			w.WriteHeader(412)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		if controller == nil {
			t.Error("mutation before handshake")
			w.WriteHeader(412)
			return
		}
		if _, err := controller.DecryptWithAAD(raw, testAAD(r, c, nil)); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		reply, err := controller.EncryptWithAAD([]byte(`{}`), testAAD(r, c, raw))
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		w.Header().Set("X-Encrypted", "1")
		_, _ = w.Write(reply)
	}))
	defer server.Close()
	c = newTestClient(t, &config.Config{MasterURL: server.URL, Token: "test", MasterPublicKey: base64.StdEncoding.EncodeToString(key)})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 8)
	for range 8 {
		go func() { _, err := c.ExchangeXray(ctx, []byte(`{}`)); done <- err }()
	}
	for range 8 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	count := handshakes
	expired = true
	mu.Unlock()
	if count != 1 {
		t.Fatal("concurrent requests duplicated handshake", count)
	}
	if _, err := c.ExchangeXray(ctx, []byte(`{}`)); err != nil {
		t.Fatal("session did not recover", err)
	}
	mu.Lock()
	count = handshakes
	mu.Unlock()
	if count != 2 {
		t.Fatal("expiry did not re-handshake", count)
	}
}
