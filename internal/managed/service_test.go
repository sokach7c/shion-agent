package managed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/maintenance"
	"github.com/sokach7c/shion-agent/internal/warp"
)

type warpTransport func(*http.Request) (*http.Response, error)

func (fn warpTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestWARPOperationsAndLiveStatus(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, Deps{Root: t.Context(), Gate: &maintenance.Gate{}})
	license := "free"
	client := &http.Client{Transport: warpTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.cloudflareclient.com" {
			t.Errorf("unexpected request %s", r.URL.Host)
		}
		if r.Method == "PUT" {
			license = "paid"
		}
		key := base64.StdEncoding.EncodeToString(make([]byte, 32))
		body, _ := json.Marshal(map[string]any{
			"id": "device", "token": "warp-test-token",
			"account": map[string]any{"license": license, "account_type": map[bool]string{true: "unlimited", false: "free"}[license == "paid"]},
			"config":  map[string]any{"client_id": "AQID", "interface": map[string]any{"addresses": map[string]any{"v4": "172.16.0.2"}}, "peers": []any{map[string]any{"public_key": key, "endpoint": map[string]any{"host": "162.159.193.10:2408"}}}},
		})
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})}
	s.Warp = warp.NewService(dir, client)
	call := func(action string) map[string]any {
		t.Helper()
		payload, _ := json.Marshal(warpRequest{ID: "1", Action: action, License: "paid"})
		raw, _ := json.Marshal(request{Kind: "warp", Payload: payload})
		result, err := s.Dispatch(t.Context(), raw)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		var value map[string]any
		if err := json.Unmarshal(result, &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if got := call("status"); got["status"] != "unregistered" {
		t.Fatal(got)
	}

	if got := call("register"); got["status"] != "registered" {
		t.Fatal(got)
	}
	call("license")
	if got := call("status"); got["license_active"] != true {
		t.Fatal(got)
	}
	if got := call("unregister"); got["status"] != "unregistered" {
		t.Fatal(got)
	}
}

func TestFakeSiteStartupRetriesAfterPortReleased(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	sites := &FakeSites{dir: t.TempDir()}
	f := sites.newSite("1")
	sites.sites = map[string]*FakeSite{"1": f}
	if err := os.MkdirAll(f.root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "index.html"), []byte("ready"), 0600); err != nil {
		t.Fatal(err)
	}
	f.state.Port = occupied.Addr().(*net.TCPAddr).Port
	f.state.Enabled = true
	if err := f.open(); err == nil {
		t.Fatal("started while port occupied")
	}
	defer f.Close()
	if sites.Broken() {
		t.Fatal("a busy listener is not corrupt state")
	}
	occupied.Close()
	select {
	case <-f.retryDone:
		if !f.snap.Load().running {
			t.Fatal("website did not recover")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("startup retry timed out")
	}
}

func TestFakeSiteUnreadableStateBlocksUpgrade(t *testing.T) {
	for _, file := range []string{"fake-sites.json", "fake-sites/42/fake-site.json"} {
		dir := t.TempDir()
		if err := writeJSON(filepath.Join(dir, "fake-sites.json"), []string{"42"}); err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(filepath.Join(dir, file), 42); err != nil {
			t.Fatal(err)
		}
		s := New(dir, Deps{})
		if s.OpenFakeSite("http://controller") == nil || !s.FakeSite.Broken() {
			t.Fatalf("accepted invalid %s", file)
		}
	}
}

func TestFakeSiteDispatchReadsAppliedOperationAfterRestart(t *testing.T) {
	dir := t.TempDir()
	if err := writeJSON(filepath.Join(dir, "fake-sites.json"), []string{"42"}); err != nil {
		t.Fatal(err)
	}
	state := fakeState{OperationID: "7", Address: "127.0.0.1", Port: 20667}
	if err := writeJSON(filepath.Join(dir, "fake-sites", "42", "fake-site.json"), state); err != nil {
		t.Fatal(err)
	}
	service := New(dir, Deps{})
	if err := service.OpenFakeSite("http://controller"); err != nil {
		t.Fatal(err)
	}
	defer service.FakeSite.Close()
	raw := json.RawMessage(`{"kind":"fake_site","payload":{"action":"status","instance_id":"42"}}`)
	result, err := service.Dispatch(context.Background(), raw)
	if err != nil || !strings.Contains(string(result), `"operation_id":"7"`) || !strings.Contains(string(result), `"status":"confirmed"`) {
		t.Fatalf("unexpected status %s %v", result, err)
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

func testSelfSignedCert(t *testing.T, dnsName string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, hex.EncodeToString(sum[:])
}

func TestFakeSiteRejectsMismatchedCertificate(t *testing.T) {
	cert, fp := testSelfSignedCert(t, "example.test")
	// Start a real TLS listener serving a DIFFERENT certificate to confirm mismatch is still caught.
	otherCert, _ := testSelfSignedCert(t, "example.test")
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{otherCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	go func() {
		conn, err := tlsLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.(*tls.Conn).Handshake()
	}()
	_, portStr, _ := net.SplitHostPort(tlsLn.Addr().String())
	port, _ := strconv.Atoi(portStr)

	mismatch := &websiteTLS{
		certificate: cert,
		access: fakeAccess{
			HTTPS:        true,
			Domain:       "example.test",
			HTTPSAddress: "127.0.0.1",
			HTTPSPort:    port,
			Fingerprint:  fp,
		},
	}
	if err := (&FakeSite{}).verifyTLS(mismatch); err == nil {
		t.Fatal("expected TLS verification error for mismatched certificate")
	}
}
