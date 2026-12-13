package managed

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sokach7c/shion-agent/internal/warp"
)

type warpTransport func(*http.Request) (*http.Response, error)

func (fn warpTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestWARPOperationsAndLiveReceipts(t *testing.T) {
	dir := t.TempDir()
	// Old installations may still contain these files; they must not fence work.
	if err := writeJSON(filepath.Join(dir, "warp-pending.json"), map[string]any{"id": "1"}); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(dir, "warp-operations", "1.json"), map[string]any{"digest": "cancelled-before-execution"}); err != nil {
		t.Fatal(err)
	}
	s := New(dir, Deps{})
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
		result, err := s.Execute(context.Background(), raw)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		var value map[string]any
		if err := json.Unmarshal(result, &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if got := call("receipt"); got["status"] != "unregistered" {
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
	// Reconcile must observe current state even if a completed job cached an older result.
	s.jobs["warp:1"] = &job{result: json.RawMessage(`{"status":"unregistered"}`)}
	raw := json.RawMessage(`{"kind":"warp","payload":{"id":"1","action":"receipt"}}`)
	result, err := s.Dispatch(context.Background(), raw)
	if err != nil || !strings.Contains(string(result), `"license_active":true`) {
		t.Fatalf("stale receipt %s %v", result, err)
	}
	// In-flight and failed/unknown jobs must still surface via receipt without blocking or false success.
	s.jobs["warp:2"] = &job{}
	rawRunning := json.RawMessage(`{"kind":"warp","payload":{"id":"2","action":"receipt"}}`)
	if result, err := s.Dispatch(context.Background(), rawRunning); err != nil || !strings.Contains(string(result), `"status":"running"`) {
		t.Fatalf("running receipt %s %v", result, err)
	}
	s.jobs["warp:2"].result = json.RawMessage(`{"status":"failed","error_code":"warp_license_failed"}`)
	if result, err := s.Dispatch(context.Background(), rawRunning); err != nil || !strings.Contains(string(result), `"status":"failed"`) {
		t.Fatalf("failed receipt %s %v", result, err)
	}
	if _, exists := s.jobs["warp:2"]; exists {
		t.Fatal("consumed failure job was not removed")
	}
	for range 2 {
		if got := call("unregister"); got["status"] != "unregistered" {
			t.Fatal(got)
		}
	}
	if counts["DELETE"] != 1 {
		t.Fatal("uninstall repeated", counts)
	}
	if got := call("receipt"); got["status"] != "unregistered" {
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
	service.jobs["fake_site:6:42"] = &job{result: json.RawMessage(`{"status":"confirmed","operation_id":"6"}`)}
	raw := json.RawMessage(`{"kind":"fake_site","payload":{"action":"receipt","instance_id":"42","id":"6"}}`)
	result, err := service.Dispatch(context.Background(), raw)
	if err != nil || !strings.Contains(string(result), `"operation_id":"7"`) || !strings.Contains(string(result), `"status":"unknown"`) {
		t.Fatalf("stale receipt %s %v", result, err)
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
	for _, action := range []string{"deploy", "receipt"} {
		request.Action = action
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

func TestFakeSiteReceiptDoesNotFenceLaterOperations(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, Deps{})
	if err := s.OpenFakeSite("http://controller"); err != nil {
		t.Fatal(err)
	}
	defer s.FakeSite.Close()
	q := fakeRequest{InstanceID: "42", ID: "1", Action: "receipt"}
	result, err := s.FakeSite.operation(context.Background(), q)
	if err != nil || result["status"] != "unknown" {
		t.Fatal(result, err)
	}
	if len(s.FakeSite.sites) != 0 {
		t.Fatal("receipt created a tombstone instance")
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
	q.Action, q.ID = "receipt", "2"
	result, err = s.FakeSite.operation(context.Background(), q)
	if err != nil || result["status"] != "unknown" || result["operation_id"] != "1" {
		t.Fatal(result, err)
	}
	q.Action = "remove"
	result, err = s.FakeSite.operation(context.Background(), q)
	if err != nil || result["removed"] != true {
		t.Fatal(result, err)
	}
	q.Action = "receipt"
	result, err = s.FakeSite.operation(context.Background(), q)
	if err != nil || result["removed"] != true || result["status"] != "confirmed" {
		t.Fatal(result, err)
	}
}
