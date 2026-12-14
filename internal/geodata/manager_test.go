package geodata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// A category with no records is a valid empty DAT category.
var testDAT = []byte{0x0a, 4, 0x0a, 2, 'C', 'N'}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

func testManager(t *testing.T) *Manager {
	t.Helper()
	m := New(context.Background(), t.TempDir(), func(kind, candidate, destination string) error { return os.Rename(candidate, destination) })
	t.Cleanup(m.Stop)
	return m
}

func configFor(url string) Config {
	return Config{Protocol: 1, Revision: "1", GeoIP: url + "/ip", GeoSite: url + "/site", Auto: true, Hours: 1, Refresh: "2"}
}

func ageFiles(m *Manager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for kind, file := range m.files {
		file.Checked = time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano)
		m.files[kind] = file
	}
	m.wake()
}

func TestConfigureWithoutDemandDoesNotDownload(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.Write(testDAT) }))
	defer server.Close()
	m := testManager(t)
	if m.NeedsConfig(nil) || !m.NeedsConfig(map[string]bool{"geoip": true}) {
		t.Fatal("incorrect config demand")
	}
	if err := m.Configure(configFor(server.URL)); err != nil {
		t.Fatal(err)
	}
	ageFiles(m)
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatal("unrequested download")
	}
	if m.NeedsConfig(map[string]bool{"geoip": true}) {
		t.Fatal("config already received")
	}
	for _, file := range m.Status().Files {
		if file.Ready || file.Error != "" {
			t.Fatalf("unexpected status: %+v", file)
		}
	}
}

func TestDemandSelectsKindUpdatesAndStops(t *testing.T) {
	var ip, site, callbacks atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			ip.Add(1)
		} else {
			site.Add(1)
		}
		w.Write(testDAT)
	}))
	defer server.Close()
	m := testManager(t)
	m.SetOnReady(func(kind string) {
		// Call back into the manager to ensure no manager/commit mutex remains held.
		m.SetRequired(map[string]bool{"geoip": true})
		if !m.Status().Files[kind].Ready {
			t.Error("callback preceded ready state")
		}
		if _, err := os.Stat(m.root + "/geodata-state.json"); err != nil {
			t.Error(err)
		}
		callbacks.Add(1)
	})
	if err := m.Configure(configFor(server.URL)); err != nil {
		t.Fatal(err)
	}
	m.SetRequired(map[string]bool{"geoip": true})
	waitFor(t, func() bool { return callbacks.Load() == 1 })
	if err := os.WriteFile(m.root+"/geoip.dat", []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	ageFiles(m)
	waitFor(t, func() bool { return callbacks.Load() == 2 })
	if data, err := os.ReadFile(m.root + "/geoip.dat"); err != nil || string(data) != string(testDAT) {
		t.Fatal("same hash not repaired", err)
	}
	if ip.Load() != 2 || site.Load() != 0 {
		t.Fatalf("ip=%d site=%d", ip.Load(), site.Load())
	}
	m.SetOnReady(nil)
	m.SetRequired(nil)
	ageFiles(m)
	time.Sleep(100 * time.Millisecond)
	if ip.Load() != 2 || site.Load() != 0 {
		t.Fatal("downloads continued after demand removed")
	}
	if !m.Status().Files["geoip"].Ready {
		t.Fatal("cache was removed")
	}
}

func TestDownloadRedirectDropsPrivateHeaders(t *testing.T) {
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		for _, name := range []string{"Referer", "If-None-Match", "If-Modified-Since"} {
			if req.Header.Get(name) != "" {
				t.Errorf("leaked %s", name)
			}
		}
		w.Write(testDAT)
	}))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { http.Redirect(w, req, destination.URL, 302) }))
	defer origin.Close()
	file, err := os.CreateTemp(t.TempDir(), "geo")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := download(t.Context(), origin.URL+"?secret=hidden", file, "version", http.TimeFormat); err != nil {
		t.Fatal(err)
	}
}

func TestRemovedDemandCancelsDownloadAndRetry(t *testing.T) {
	started, cancelled := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done(); close(cancelled) }))
	defer server.Close()
	m := testManager(t)
	m.SetRequired(map[string]bool{"geoip": true})
	if err := m.Configure(configFor(server.URL)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("download not started")
	}
	m.SetRequired(nil)
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("download not cancelled")
	}
	waitFor(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.downloadCancel == nil })
	if file := m.Status().Files["geoip"]; file.Error != "" || file.State != "missing" {
		t.Fatalf("cancel became failure: %+v", file)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failures["geoip"] != 0 || !m.next["geoip"].IsZero() {
		t.Fatal("cancel scheduled retry")
	}
}

func TestManualForceDownloadsBothKindsAndIsIdempotent(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.Write(testDAT) }))
	defer server.Close()
	m := testManager(t)
	config := configFor(server.URL)
	raw, _ := json.Marshal(map[string]any{"action": "configure", "config": config, "force": true})
	if _, err := m.Operation(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	// Removing ordinary demand must not cancel a manual operation.
	m.SetRequired(nil)
	waitFor(t, func() bool { return m.Status().Files["geoip"].Ready && m.Status().Files["geosite"].Ready })
	waitFor(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return len(m.manualRequested) == 0 })
	if _, err := m.Operation(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	ageFiles(m)
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 2 {
		t.Fatalf("manual refresh replayed or enabled auto update: %d", calls.Load())
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.required["geoip"] || m.required["geosite"] {
		t.Fatal("manual operation changed required set")
	}
}

func TestDemandRemovalStopsFailedDownloadRetries(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(500) }))
	defer server.Close()
	m := testManager(t)
	m.SetRequired(map[string]bool{"geoip": true})
	if err := m.Configure(configFor(server.URL)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return m.Status().Files["geoip"].State == "error" })
	m.SetRequired(nil)
	ageFiles(m)
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatal("retry after demand removed")
	}
	if file := m.Status().Files["geoip"]; file.Error != "" {
		t.Fatal(file)
	}
}

func TestFailedMetadataCommitDoesNotSignalReady(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(testDAT) }))
	defer server.Close()
	m := testManager(t)
	if err := os.Mkdir(m.root+"/geodata-state.json", 0700); err != nil {
		t.Fatal(err)
	}
	var callbacks atomic.Int32
	m.SetOnReady(func(string) { callbacks.Add(1) })
	c := configFor(server.URL)
	c.GeoSite = ""
	c.Force = true
	if err := m.Configure(c); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return m.Status().Files["geoip"].State == "error" })
	if callbacks.Load() != 0 {
		t.Fatal("failed commit announced ready")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.manualRequested["geoip"] {
		t.Fatal("failed manual request discarded")
	}
}

func TestOperationOnlyAllowsConfigureAndLogsManualFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }))
	defer server.Close()
	m := testManager(t)
	raw, _ := json.Marshal(map[string]any{"action": "rollback", "id": "3", "kind": "geoip"})
	if _, err := m.Operation(context.Background(), raw); err == nil {
		t.Fatal("rollback action should be rejected")
	}
	cfg := configFor(server.URL)
	cfg.GeoSite = ""
	raw, _ = json.Marshal(map[string]any{"action": "configure", "config": cfg, "force": true})
	if _, err := m.Operation(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return m.Status().Files["geoip"].State == "error" })
	if code := m.Status().Files["geoip"].Error; code != "http_status" {
		t.Fatalf("unexpected error code: %s", code)
	}
}

func TestCanonicalSourceAndCdnSwitchPreservesVerifiedCache(t *testing.T) {
	direct := "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
	proxied := "https://gh-proxy.org/" + direct
	customPath := "https://cdn.example.com/gh/" + direct
	otherRepo := "https://gh-proxy.org/https://github.com/Other/repo/releases/latest/download/geoip.dat"
	nonGitHub := "https://cdn.example.com/https://example.org/geoip.dat"

	if canonicalSource(proxied) != direct || canonicalSource(customPath) != direct {
		t.Fatalf("failed to unwrap CDN prefix: %q / %q", canonicalSource(proxied), canonicalSource(customPath))
	}
	if sourceHash(direct) != sourceHash(proxied) || sourceHash(direct) != sourceHash(customPath) {
		t.Fatal("CDN prefix should not change logical GitHub source hash")
	}
	if sourceHash(otherRepo) == sourceHash(direct) {
		t.Fatal("different upstream GitHub repo must have distinct source hash")
	}
	if canonicalSource(nonGitHub) != nonGitHub {
		t.Fatalf("non-GitHub URL should not be unwrapped: %q", canonicalSource(nonGitHub))
	}

	m := testManager(t)
	dest := m.root + "/geoip.dat"
	if err := os.WriteFile(dest, testDAT, 0600); err != nil {
		t.Fatal(err)
	}
	fileHash, err := digest(dest)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.categories["geoip"] = map[string]bool{"CN": true}
	m.files["geoip"] = FileState{
		Ready:        true,
		Matches:      true,
		State:        "ready",
		Hash:         fileHash,
		Source:       sourceHash(direct),
		FetchHash:    sha256Hex(direct),
		Refresh:      "2",
		Checked:      time.Now().UTC().Format(time.RFC3339Nano),
		ETag:         `"direct-etag"`,
		LastModified: http.TimeFormat,
	}
	m.mu.Unlock()

	if err := m.Configure(Config{Protocol: 1, Revision: "1", GeoIP: direct, Auto: true, Hours: 24, Refresh: "2"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Configure(Config{Protocol: 1, Revision: "2", GeoIP: proxied, Auto: true, Hours: 24, Refresh: "2"}); err != nil {
		t.Fatal(err)
	}
	status := m.Status().Files["geoip"]
	if !status.Ready || !status.Matches || status.State != "ready" {
		t.Fatalf("CDN switch invalidated valid local cache: %+v", status)
	}
	if err := m.Required(Requirements{"geoip": {"CN"}}); err != nil {
		t.Fatalf("Required failed after CDN switch: %v", err)
	}
	m.mu.Lock()
	internal := m.files["geoip"]
	m.mu.Unlock()
	if internal.ETag != "" || internal.LastModified != "" || internal.FetchHash != "" {
		t.Fatalf("stale proxy validators were not cleared on CDN switch: %+v", internal)
	}
}

func TestStreamedDATValidationAndDigest(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "geoip-*")
	if err != nil {
		t.Fatal(err)
	}
	data := append(append([]byte{}, testDAT...), 0x0a, 4, 0x0a, 2, 'U', 'S')
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(data) }))
	defer server.Close()
	downloaded, err := download(t.Context(), server.URL, file, "", "")
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	codes, err := categories(file.Name(), "geoip", hash)
	if err != nil || !codes["CN"] || !codes["US"] || downloaded.Hash != hex.EncodeToString(hash.Sum(nil)) {
		t.Fatal(codes, err)
	}
	for _, bad := range [][]byte{data[:len(data)-1], append(data, 0x80), append(data, testDAT...)} {
		if err := os.WriteFile(file.Name(), bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := categories(file.Name(), "geoip", nil); err == nil {
			t.Fatal("accepted invalid DAT")
		}
	}
}
