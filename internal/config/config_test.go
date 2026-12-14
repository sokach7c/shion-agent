package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestURLBoundaryAndDefaults(t *testing.T) {
	for _, value := range []string{"http://example.org", "https://user:pass@example.org", "https://example.org?x=1", "https://example.org#x", "ftp://example.org", "https://example.org:0", "https://example.org:65536", "https://example.org/\n"} {
		if ValidMasterURL(value) {
			t.Fatal("accepted", value)
		}
	}
	path := filepath.Join(t.TempDir(), "config.yml")
	data := `master_url: https://master.test/shion
token: example
connection_mode: pull
listen_port: invalid
master_public_key: obsolete
hide_port_on_ws: true
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ApplyDefaults()
	if cfg.Validate() != nil || cfg.Token != "example" || cfg.MasterURL != "https://master.test/shion" {
		t.Fatal("old configuration rejected")
	}
}

func TestStateAndCertificatePathDefaults(t *testing.T) {
	var cfg Config
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	paths := cfg.Paths()
	if paths.XrayState != "/var/lib/shion-agent/xray/state.json" || paths.Geodata != "/var/lib/shion-agent/geodata" || paths.Managed != "/var/lib/shion-agent/managed" || paths.InstanceID != "/var/lib/shion-agent/instance-id" {
		t.Fatal("default paths", paths)
	}
	if len(cfg.CertificatePaths) == 0 || cfg.CertificatePaths[0] != "/etc/shion-agent/certs" {
		t.Fatal("certificate defaults", cfg.CertificatePaths)
	}
	cfg.CertificatePaths[0] = "/changed"
	if DefaultCertificatePaths[0] != "/etc/shion-agent/certs" {
		t.Fatal("defaults share backing storage with a config")
	}
	for _, invalid := range []Config{{StateDir: "relative"}, {StateDir: "/"}, {StateDir: "/var/lib/../tmp"}, {CertificatePaths: []string{"/"}}, {CertificatePaths: []string{"etc/ssl"}}} {
		invalid.ApplyDefaults()
		if invalid.Validate() == nil {
			t.Fatal("accepted", invalid.StateDir, invalid.CertificatePaths)
		}
	}
}
