package managed

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOperationPayloadAndKinds(t *testing.T) {
	received := make(chan string, 2)
	s := New(t.TempDir(), Deps{
		Geodata: func(_ context.Context, payload json.RawMessage) (json.RawMessage, error) {
			received <- string(payload)
			return json.RawMessage(`{"revision":"1"}`), nil
		},
		SourceBindings: func(_ context.Context, payload json.RawMessage) (json.RawMessage, error) {
			received <- string(payload)
			return json.RawMessage(`{"bindings":[]}`), nil
		},
	})
	mux := http.NewServeMux()
	for _, route := range s.Routes() {
		mux.HandleFunc(route.Method+" "+route.Path, route.Handler)
	}
	for _, pair := range [][2]string{
		{"geodata", `{"action":"configure","force":true}`},
		{"source_ips", `{"action":"receipt","id":"1"}`},
	} {
		kind, body := pair[0], pair[1]
		req := httptest.NewRequest("POST", "/api/v1/operations/"+kind, strings.NewReader(body))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != 200 || <-received != body {
			t.Fatalf("operation envelope changed: %d %s", w.Code, w.Body.String())
		}
	}
	for _, kind := range []string{"geodata", "certificate", "certificate_receipt", "fake_site", "warp", "source_ips", "tool", "subscription_fetch"} {
		if !SupportedKind(kind) {
			t.Fatal(kind)
		}
	}
	for _, kind := range []string{"lease", "unknown"} {
		raw, _ := json.Marshal(request{Kind: kind, Payload: json.RawMessage(`{}`)})
		if _, err := s.Dispatch(context.Background(), raw); err == nil {
			t.Fatal("unsupported outbound command accepted", kind)
		}
	}
}

func TestMalformedOperationReturnsBadRequest(t *testing.T) {
	s := New(t.TempDir(), Deps{})
	mux := http.NewServeMux()
	for _, route := range s.Routes() {
		mux.HandleFunc(route.Method+" "+route.Path, route.Handler)
	}
	for _, body := range []string{`{"id":"1","action":"unknown"}`, `{"id":"1","action":"register","extra":true}`} {
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, httptest.NewRequest("POST", "/api/v1/operations/warp", strings.NewReader(body)))
		if out.Code != 400 {
			t.Fatal("invalid parameters reported as conflict", out.Code, out.Body.String())
		}
	}
}

func TestSubscriptionFetchOperationIsStrictAndReportsFailures(t *testing.T) {
	s := New(t.TempDir(), Deps{})
	mux := http.NewServeMux()
	for _, route := range s.Routes() {
		mux.HandleFunc(route.Method+" "+route.Path, route.Handler)
	}
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/v1/operations/subscription_fetch", strings.NewReader(body))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	for _, body := range []string{
		`{"url":"https://example.com/a","user_agent":"mihomo/1.19.24","extra":1}`,
		`{"url":"file:///etc/passwd","user_agent":"mihomo/1.19.24"}`,
		`{"url":"https://example.com/a"}`,
	} {
		if w := post(body); w.Code != http.StatusBadRequest {
			t.Fatalf("%s accepted: %d %s", body, w.Code, w.Body.String())
		}
	}
	// Loopback is never dialed for the controller; the failure is a result, not an HTTP error.
	w := post(`{"url":"http://127.0.0.1:1/sub","user_agent":"mihomo/1.19.24","timeout_ms":2000}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"error_code":"private_address"`) {
		t.Fatalf("unexpected response: %d %s", w.Code, w.Body.String())
	}
}
