package managed

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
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

func TestFakeSiteReceiptDoesNotFenceLaterOperations(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, Deps{})
	if err := s.OpenFakeSite("http://controller"); err != nil {
		t.Fatal(err)
	}
	defer s.FakeSite.Close()
	q := fakeRequest{InstanceID: "42", ID: "1", Action: "receipt"}
	result, err := s.FakeSite.operation(context.Background(), q)
	if err != nil || result["status"] != "confirmed" {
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
