package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/managed"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestMigrateLayoutMovesLegacyStateOnce(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, "etc")
	paths := (&config.Config{StateDir: filepath.Join(root, "state")}).Paths()
	xrayDir := filepath.Dir(paths.XrayState)
	write(t, filepath.Join(legacy, "geoip.dat"), "geoip")
	write(t, filepath.Join(legacy, "geodata-state.json"), "{}")
	write(t, filepath.Join(legacy, "config.yml"), "token: keep")
	write(t, filepath.Join(legacy, "fake-sites", "7", "index.html"), "site")
	write(t, filepath.Join(legacy, "fake-sites", "7.previous", "index.html"), "old site")
	write(t, filepath.Join(xrayDir, "state.json"), "snapshot")
	write(t, filepath.Join(xrayDir, "usage.db"), "ledger")
	write(t, filepath.Join(xrayDir, "certificate-receipts", "1.json"), "receipt")
	write(t, filepath.Join(xrayDir, "warp.json"), "warp")
	write(t, filepath.Join(xrayDir, "fake-sites.json"), `["7"]`)
	write(t, filepath.Join(xrayDir, "fake-sites", "7", "fake-site.json"), "site state")
	write(t, filepath.Join(xrayDir, "bbr-baseline.conf"), "bbr")

	if err := migrateLayout(paths, legacy); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		filepath.Join(paths.Geodata, "geoip.dat"):                                         "geoip",
		filepath.Join(paths.Geodata, "geodata-state.json"):                                "{}",
		filepath.Join(paths.Managed, "certificate-receipts", "1.json"):                    "receipt",
		filepath.Join(paths.Managed, "warp.json"):                                         "warp",
		filepath.Join(paths.Managed, "fake-sites.json"):                                   `["7"]`,
		filepath.Join(paths.Managed, "fake-sites", "7", "fake-site.json"):                 "site state",
		filepath.Join(managed.FakeSiteRoot(paths.Managed, "7"), "index.html"):             "site",
		filepath.Join(managed.FakeSiteRoot(paths.Managed, "7")+".previous", "index.html"): "old site",
		filepath.Join(paths.Tools, "bbr-baseline.conf"):                                   "bbr",
		// Configuration and the Xray snapshot and ledger stay where they are.
		filepath.Join(legacy, "config.yml"):  "token: keep",
		filepath.Join(xrayDir, "state.json"): "snapshot",
		filepath.Join(xrayDir, "usage.db"):   "ledger",
	} {
		if got := read(t, path); got != want {
			t.Fatalf("%s = %q, want %q", path, got, want)
		}
	}
	for _, gone := range []string{filepath.Join(legacy, "geoip.dat"), filepath.Join(legacy, "fake-sites"), filepath.Join(xrayDir, "warp.json")} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatal("legacy location kept", gone)
		}
	}
	// A second start finds nothing to move.
	if err := migrateLayout(paths, legacy); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateLayoutNeverOverwritesNewState(t *testing.T) {
	root := t.TempDir()
	paths := (&config.Config{StateDir: filepath.Join(root, "state")}).Paths()
	write(t, filepath.Join(filepath.Dir(paths.XrayState), "warp.json"), "stale")
	write(t, filepath.Join(paths.Managed, "warp.json"), "current")
	if err := migrateLayout(paths, filepath.Join(root, "etc")); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(paths.Managed, "warp.json")) != "current" {
		t.Fatal("new state overwritten")
	}
	if read(t, filepath.Join(filepath.Dir(paths.XrayState), "warp.json")) != "stale" {
		t.Fatal("conflicting legacy state must be left for inspection")
	}
}
