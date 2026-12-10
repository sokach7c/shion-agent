package config

import "testing"

func TestURLBoundaryAndDefaults(t *testing.T) {
	for _, value := range []string{"http://user:pass@example.org", "http://example.org?x=1", "http://example.org#x", "ftp://example.org", "http://example.org:0", "http://example.org:65536", "http://example.org/\n"} {
		if ValidMasterURL(value) {
			t.Fatal("accepted", value)
		}
	}
	cfg := &Config{MasterPublicKey: "invalid"}
	cfg.ApplyDefaults()
	if cfg.Validate() == nil {
		t.Fatal("invalid key accepted")
	}
	if cfg.ListenPort != DefaultListenPort || cfg.HidePortOnWS == nil || !*cfg.HidePortOnWS {
		t.Fatal(cfg)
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
