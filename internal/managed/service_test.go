package managed

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/maintenance"
	"github.com/sokach7c/shion-agent/internal/warp"
)

type warpTransport func(*http.Request) (*http.Response, error)

func (fn warpTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestWARPOperationsAndLiveStatus(t *testing.T) {
	dir := t.TempDir()
	// Old installations may still contain these files; they must not fence work.
	if err := writeJSON(filepath.Join(dir, "warp-pending.json"), map[string]any{"id": "1"}); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(dir, "warp-operations", "1.json"), map[string]any{"digest": "cancelled-before-execution"}); err != nil {
		t.Fatal(err)
	}
	s := New(dir, Deps{Root: t.Context(), Gate: &maintenance.Gate{}})
	license := "free"
	counts := map[string]int{}
	client := &http.Client{Transport: warpTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.cloudflareclient.com" {
			t.Errorf("unexpected request %s", r.URL.Host)
		}
		counts[r.Method]++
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
	for range 2 {
		if got := call("register"); got["status"] != "registered" {
			t.Fatal(got)
		}
	}
	if counts["POST"] != 1 {
		t.Fatal("registration was repeated", counts)
	}
	for range 2 {
		call("refresh")
		call("license")
	}
	if got := call("status"); got["license_active"] != true || len(s.jobs) != 0 {
		t.Fatal(got, s.jobs)
	}
	for range 2 {
		if got := call("unregister"); got["status"] != "unregistered" {
			t.Fatal(got)
		}
	}
	if counts["DELETE"] != 1 {
		t.Fatal("uninstall repeated", counts)
	}
	if got := call("status"); got["status"] != "unregistered" {
		t.Fatal(got)
	}
	pending, err := os.ReadFile(filepath.Join(dir, "warp-pending.json"))
	if err != nil || !strings.Contains(string(pending), `"id":"1"`) {
		t.Fatal("legacy lock unexpectedly used", err)
	}
	// No per-operation receipts or cancellation tombstones were created.
	call("status")
	entries, err := os.ReadDir(filepath.Join(dir, "warp-operations"))
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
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

func TestFakeSiteWatermarkAndRetryableDownloadSurviveRestart(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(503) }))
	defer server.Close()
	dir := t.TempDir()
	service := New(dir, Deps{})
	if err := service.OpenFakeSite(server.URL); err != nil {
		t.Fatal(err)
	}
	request := fakeRequest{Action: "remove", InstanceID: "12", ID: "10"}
	if result, err := service.FakeSite.operation(t.Context(), request); err != nil || result["status"] != "confirmed" {
		t.Fatal(result, err)
	}
	service.FakeSite.Close()
	if err := service.OpenFakeSite(server.URL); err != nil {
		t.Fatal(err)
	}
	defer service.FakeSite.Close()
	for _, item := range []struct{ id, action, status string }{{"9", "stop", "failed"}, {"10", "stop", "failed"}, {"10", "remove", "confirmed"}} {
		request.ID, request.Action, request.URL = item.id, item.action, server.URL+"?renewed"
		if result, err := service.FakeSite.operation(t.Context(), request); err != nil || result["status"] != item.status {
			t.Fatal(result, err)
		}
	}
	request.ID, request.Action, request.Address, request.Port, request.Digest, request.Size = "11", "deploy", "127.0.0.1", 1234, strings.Repeat("0", 64), 1
	for range 2 {
		if result, err := service.FakeSite.operation(t.Context(), request); err != nil || result["status"] != "failed" || result["error_code"] != "website_download_failed" {
			t.Fatal(result, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := io.Copy(io.Discard, archiveReader{ctx, strings.NewReader("payload")}); err != context.Canceled {
		t.Fatal(err)
	}
}

func TestFakeSiteStatusDoesNotFenceLaterOperations(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, Deps{})
	if err := s.OpenFakeSite("http://controller"); err != nil {
		t.Fatal(err)
	}
	defer s.FakeSite.Close()
	q := fakeRequest{InstanceID: "42", ID: "1", Action: "status"}
	result, err := s.FakeSite.operation(context.Background(), q)
	if err != nil || result["removed"] != true {
		t.Fatal(result, err)
	}
	if len(s.FakeSite.sites) != 0 {
		t.Fatal("status created a tombstone instance")
	}
	f := s.FakeSite.newSite("42")
	f.root = filepath.Join(dir, "site")
	s.FakeSite.sites["42"] = f
	// Ignore historical cancelled receipts and return current state instead.
	if err := writeJSON(filepath.Join(f.dir, "fake-site-receipts", "1.json"), map[string]any{"digest": "cancelled"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		q.Action = "stop"
		result, err = s.FakeSite.operation(context.Background(), q)
		if err != nil || result["status"] != "confirmed" {
			t.Fatal(result, err)
		}
	}
	if result["operation_id"] != "1" || result["enabled"] != false || result["running"] != false {
		t.Fatal(result)
	}
	q.Action, q.ID = "status", "2"
	result, err = s.FakeSite.operation(context.Background(), q)
	if err != nil || result["status"] != "confirmed" || result["operation_id"] != "1" {
		t.Fatal(result, err)
	}
	q.Action = "remove"
	result, err = s.FakeSite.operation(context.Background(), q)
	if err != nil || result["removed"] != true {
		t.Fatal(result, err)
	}
	q.Action = "status"
	result, err = s.FakeSite.operation(context.Background(), q)
	if err != nil || result["removed"] != true || result["status"] != "confirmed" {
		t.Fatal(result, err)
	}
}

func TestFakeSiteStatusIsNonBlockingDuringDeployDownload(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("index.html")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("<h1>ok</h1>")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	payloadBytes := buf.Bytes()
	sum := sha256.Sum256(payloadBytes)
	digest := hex.EncodeToString(sum[:])

	downloading := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		close(downloading)
		<-release
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write(payloadBytes)
	}))
	defer server.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	rootCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(t.TempDir(), Deps{Root: rootCtx, Gate: &maintenance.Gate{}})
	if err := s.OpenFakeSite(server.URL); err != nil {
		t.Fatal(err)
	}
	defer func() {
		s.Wait()
		s.FakeSite.Close()
	}()

	deployReq := json.RawMessage(fmt.Sprintf(
		`{"kind":"fake_site","payload":{"id":"10","instance_id":"42","action":"deploy","address":"127.0.0.1","port":%d,"url":%q,"digest":%q,"size":%d,"access":{"address":"127.0.0.1","port":%d,"https":false}}}`,
		port, server.URL+"/site.zip", digest, len(payloadBytes), port,
	))
	done := make(chan error, 1)
	go func() {
		out, err := s.Dispatch(rootCtx, deployReq)
		if err == nil && (!strings.Contains(string(out), `"status":"confirmed"`) || !strings.Contains(string(out), digest)) {
			err = fmt.Errorf("unexpected deployment result %s", out)
		}
		done <- err
	}()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	select {
	case <-downloading:
	case <-time.After(3 * time.Second):
		t.Fatal("deploy download did not start")
	}

	// Read-only status must return immediately without blocking behind the active download.
	statusCtx, statusCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer statusCancel()
	statusReq := json.RawMessage(`{"kind":"fake_site","payload":{"action":"status","instance_id":"42"}}`)
	out, err := s.Dispatch(statusCtx, statusReq)
	if err != nil {
		t.Fatalf("status blocked during deploy download: %v", err)
	}
	var snap map[string]any
	if err := json.Unmarshal(out, &snap); err != nil || snap["status"] != "confirmed" || snap["running"] != false {
		t.Fatalf("unexpected status during download: %s %v", out, err)
	}

	if _, err := s.Dispatch(statusCtx, deployReq); err != maintenance.ErrBusy {
		t.Fatalf("concurrent deploy accepted: %v", err)
	}
	unblock()
	if err := <-done; err != nil {
		t.Error(err)
	}
	out, err = s.Dispatch(t.Context(), statusReq)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"running":true`) || !strings.Contains(string(out), digest) {
		t.Fatalf("deploy did not confirm: %s", out)
	}
}

func TestFakeSiteConfigureRecoversEnabledStoppedListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	s := New(t.TempDir(), Deps{})
	if err := s.OpenFakeSite("http://controller"); err != nil {
		t.Fatal(err)
	}
	defer s.FakeSite.Close()

	f := s.FakeSite.newSite("42")
	if err := os.MkdirAll(f.root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "index.html"), []byte("<h1>ok</h1>"), 0600); err != nil {
		t.Fatal(err)
	}
	f.state = fakeState{
		Address:     "127.0.0.1",
		Port:        port,
		Enabled:     true,
		Digest:      strings.Repeat("a", 64),
		OperationID: "1",
		Access:      fakeAccess{Address: "127.0.0.1", Port: port, HTTPS: false},
	}
	f.publishSnapshot()
	s.FakeSite.sites["42"] = f

	// Simulate an enabled site whose listener is down (e.g., failed at startup):
	// configure with the same address/port must restart the listener instead of failing.
	result, err := s.FakeSite.operation(context.Background(), fakeRequest{
		ID:         "2",
		InstanceID: "42",
		Action:     "configure",
		Address:    "127.0.0.1",
		Port:       port,
		Access:     fakeAccess{Address: "127.0.0.1", Port: port, HTTPS: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result["status"] != "confirmed" || result["running"] != true || result["enabled"] != true {
		t.Fatalf("expected configure to recover stopped listener, got %+v", result)
	}
}

func TestWarpStatusBypassesBusyWriter(t *testing.T) {
	s := New(t.TempDir(), Deps{})
	s.execSem <- struct{}{}
	defer func() { <-s.execSem }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	raw := json.RawMessage(`{"kind":"warp","payload":{"id":"1","action":"status"}}`)
	out, err := s.Dispatch(ctx, raw)
	if err != nil || !strings.Contains(string(out), `"unregistered"`) {
		t.Fatal(string(out), err)
	}
}

func TestOnlyCertificateJobsUseReceipts(t *testing.T) {
	s := New(t.TempDir(), Deps{})
	if err := s.OpenFakeSite("http://controller"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"kind":"warp","payload":{"id":"1","action":"receipt"}}`,
		`{"kind":"fake_site","payload":{"id":"1","instance_id":"42","action":"receipt"}}`,
	} {
		if _, err := s.Dispatch(t.Context(), json.RawMessage(raw)); err == nil {
			t.Fatalf("unexpected receipt support: %s", raw)
		}
	}
	s.jobs["1"] = &job{}
	query := json.RawMessage(`{"kind":"certificate_receipt","payload":{"id":"1"}}`)
	if out, err := s.Dispatch(t.Context(), query); err != nil || !strings.Contains(string(out), `"running"`) {
		t.Fatal(string(out), err)
	}
	s.jobs["1"].result = json.RawMessage(`{"status":"success"}`)
	if out, err := s.Dispatch(t.Context(), query); err != nil || !strings.Contains(string(out), `"success"`) || len(s.jobs) != 0 {
		t.Fatal(string(out), err)
	}
}
