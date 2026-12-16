package geodata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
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

func TestPublicDownloadCannotRedirectIntoPrivateNetworks(t *testing.T) {
	for _, destination := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "100.64.0.1", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1"} {
		p := &downloadPolicy{}
		if err := p.check([]netip.Addr{netip.MustParseAddr("8.8.8.8")}); err != nil {
			t.Fatal(err)
		}
		if err := p.check([]netip.Addr{netip.MustParseAddr(destination)}); err == nil {
			t.Fatal("private redirect accepted", destination)
		}
	}
	private := &downloadPolicy{}
	if err := private.check([]netip.Addr{netip.MustParseAddr("127.0.0.1")}); err != nil {
		t.Fatal("explicit private source blocked", err)
	}
}

func TestDownloadFollowsDemand(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ip" {
			t.Errorf("unrequested download %s", r.URL.Path)
		}
		w.Write(testDAT)
	}))
	defer server.Close()
	m := testManager(t)
	if m.NeedsConfig(nil) || !m.NeedsConfig(map[string]bool{"geoip": true}) {
		t.Fatal("incorrect config demand")
	}
	if err := m.Configure(configFor(server.URL)); err != nil {
		t.Fatal(err)
	}
	m.SetRequired(map[string]bool{"geoip": true})
	waitFor(t, func() bool { return m.Status().Files["geoip"].Ready })
	m.SetRequired(nil)
	if m.Status().Files["geosite"].Ready {
		t.Fatal("downloaded unrequested file")
	}
	if data, err := os.ReadFile(m.root + "/geoip.dat"); err != nil || string(data) != string(testDAT) {
		t.Fatal("lost verified cache", err)
	}
}
