package transport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/securechan"
)

func TestPullEncryptedEmptyBody(t *testing.T) {
	key, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, public, err := securechan.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	const token = "pull-test-token"
	calls := 0
	handler := PullAuthMiddleware(token, CryptoMiddleware(key, token, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if !Authenticated(r) {
			t.Error("valid proof did not authorize the request")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || len(data) != 0 {
			t.Errorf("empty plaintext: %q %v", data, err)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})))
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	signed := append([]byte("shion-pull-kx-v1\n"+stamp+"\n"), public...)
	handshake := httptest.NewRequest("GET", "/api/v1/agent/info", nil)
	handshake.Header.Set("User-Agent", "custom-controller/2")
	handshake.Header.Set("Authorization", "Shion-Proof "+base64.StdEncoding.EncodeToString(securechan.PullProof(token, securechan.PullProofMaster, public, []byte(stamp))))
	handshake.Header.Set("X-Key-Exchange", base64.StdEncoding.EncodeToString(public)+"|"+base64.StdEncoding.EncodeToString(ed25519.Sign(signer, signed))+"|"+stamp)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, handshake)
	if w.Code != 200 {
		t.Fatalf("handshake: %d %s", w.Code, w.Body.String())
	}
	if calls != 0 || w.Body.String() != `{"ok":true}` {
		t.Fatal("handshake exposed handler")
	}
	replay := httptest.NewRecorder()
	handler.ServeHTTP(replay, handshake.Clone(handshake.Context()))
	if replay.Code != 403 {
		t.Fatal("replayed handshake accepted")
	}
	parts := strings.Split(w.Header().Get("X-Key-Exchange"), "|")
	if len(parts) != 2 {
		t.Fatal("missing session response")
	}
	agentPublic, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	shared, err := securechan.ComputeSharedSecret(private, agentPublic)
	if err != nil {
		t.Fatal(err)
	}
	session, err := securechan.DeriveSession(shared, agentPublic, public, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []struct{ method, path string }{{"GET", "/api/v1/xray"}, {"POST", "/api/v1/xray/stop"}} {
		for _, envelope := range []bool{false, true} {
			var body []byte
			if envelope {
				body, err = session.EncryptWithAAD(nil, []byte("pull-req-v1\n"+route.method+"\n"+route.path))
				if err != nil {
					t.Fatal(err)
				}
			}
			req := httptest.NewRequest(route.method, route.path, bytes.NewReader(body))
			req.Header.Set("X-Encrypted", "1")
			req.Header.Set("Authorization", "Shion-Proof "+base64.StdEncoding.EncodeToString(securechan.PullProof(token, securechan.PullProofRequest)))
			// No User-Agent is also valid: it is transport metadata, not an identity.
			before := calls
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, req)
			if !envelope {
				if out.Code != 400 || calls != before {
					t.Fatalf("empty ciphertext accepted: %d", out.Code)
				}
			} else {
				if out.Code != 200 || calls != before+1 {
					t.Fatalf("encrypted empty plaintext rejected: %d %s", out.Code, out.Body.String())
				}
				plain, err := session.DecryptWithAAD(out.Body.Bytes(), []byte("pull-resp-v1\n"+route.method+"\n"+route.path))
				if err != nil || string(plain) != `{"ok":true}` {
					t.Fatalf("response: %s %v", plain, err)
				}
			}
		}
	}
	// Handshake headers cannot turn an encrypted request back into plaintext.
	handshake.Header.Set("Authorization", "Shion-Proof "+base64.StdEncoding.EncodeToString(securechan.PullProof(token, securechan.PullProofMaster, public, []byte(stamp))))
	handshake.Header.Set("X-Encrypted", "1")
	before := calls
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, handshake)
	if w.Code != 400 || calls != before {
		t.Fatal("ambiguous encryption headers bypassed decryption")
	}
}

func TestPullRouteBindingReplayAndRenewalGrace(t *testing.T) {
	key, signer, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	const token = "renewal-test"
	calls := 0
	handler := PullAuthMiddleware(token, cryptoMiddleware(key, token, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"secret":"encrypted-only"}`))
	}), func() time.Time { return now }))
	handshake := func(at time.Time) (*securechan.Session, int) {
		t.Helper()
		private, public, _ := securechan.GenerateEphemeral()
		stamp := strconv.FormatInt(at.Unix(), 10)
		signed := append([]byte("shion-pull-kx-v1\n"+stamp+"\n"), public...)
		req := httptest.NewRequest("GET", "/api/v1/agent/info", nil)
		req.Header.Set("Authorization", "Shion-Proof "+base64.StdEncoding.EncodeToString(securechan.PullProof(token, securechan.PullProofMaster, public, []byte(stamp))))
		req.Header.Set("X-Key-Exchange", base64.StdEncoding.EncodeToString(public)+"|"+base64.StdEncoding.EncodeToString(ed25519.Sign(signer, signed))+"|"+stamp)
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		if out.Code != 200 {
			return nil, out.Code
		}
		if strings.Contains(out.Body.String(), "secret") {
			t.Fatal("plaintext management response")
		}
		agent, _ := base64.StdEncoding.DecodeString(strings.Split(out.Header().Get("X-Key-Exchange"), "|")[0])
		shared, _ := securechan.ComputeSharedSecret(private, agent)
		session, _ := securechan.DeriveSession(shared, agent, public, true)
		return session, out.Code
	}
	first, status := handshake(now)
	if status != 200 {
		t.Fatal(status)
	}
	send := func(session *securechan.Session, method, path, aadMethod, aadPath string) int {
		t.Helper()
		data, _ := session.EncryptWithAAD(nil, []byte("pull-req-v1\n"+aadMethod+"\n"+aadPath))
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		req.Header.Set("X-Encrypted", "1")
		req.Header.Set("Authorization", "Shion-Proof "+base64.StdEncoding.EncodeToString(securechan.PullProof(token, securechan.PullProofRequest)))
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		if out.Code == 200 {
			if _, err := session.DecryptWithAAD(out.Body.Bytes(), []byte("pull-resp-v1\n"+method+"\n"+path)); err != nil {
				t.Fatal(err)
			}
		}
		return out.Code
	}
	path := "/api/v1/agent/info?q=a%2Fb+x"
	if code := send(first, "POST", path, "GET", path); code != 400 {
		t.Fatal("method substitution", code)
	}
	if code := send(first, "GET", "/api/v1/xray/stop", "GET", path); code != 400 {
		t.Fatal("path substitution", code)
	}
	if code := send(first, "GET", path+"x", "GET", path); code != 400 {
		t.Fatal("query substitution", code)
	}
	if calls != 0 {
		t.Fatal("forged request entered handler")
	}
	if _, code := handshake(now.Add(-121 * time.Second)); code != 403 {
		t.Fatal("stale handshake", code)
	}
	if _, code := handshake(now.Add(31 * time.Second)); code != 403 {
		t.Fatal("future handshake", code)
	}
	second, code := handshake(now)
	if code != 200 {
		t.Fatal(code)
	}
	if code := send(first, "GET", path, "GET", path); code != 200 {
		t.Fatal("in-flight old session rejected", code)
	}
	now = now.Add(31 * time.Second)
	if code := send(first, "GET", path, "GET", path); code != 400 {
		t.Fatal("old session survived grace", code)
	}
	if code := send(second, "GET", path, "GET", path); code != 200 {
		t.Fatal("new session invalid", code)
	}
	now = now.Add(time.Hour)
	third, code := handshake(now)
	if code != 200 || send(second, "GET", path, "GET", path) == 200 {
		t.Fatal("expired session revived")
	}
	now = now.Add(time.Hour - time.Second)
	if _, code := handshake(now); code != 200 {
		t.Fatal(code)
	}
	now = now.Add(2 * time.Second)
	if send(third, "GET", path, "GET", path) == 200 {
		t.Fatal("grace exceeded original expiry")
	}
}
