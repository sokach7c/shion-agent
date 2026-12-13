package xray

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
)

func TestControllerKernelContract(t *testing.T) {
	api := filepath.Join("..", "..", "..", "shion", "shion-api")
	if _, err := os.Stat(filepath.Join(api, "pyproject.toml")); os.IsNotExist(err) {
		t.Skip("cross-repository test requires the sibling shion-api checkout")
	}
	dir := t.TempDir()
	identity, err := cert.Generate(nil)
	if err != nil {
		t.Fatal(err)
	}
	certificate, key := identity.ToPEM()
	for name, data := range map[string][]byte{"server.pem": certificate, "server.key": key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command("uv", "run", "--frozen", "python", "tests/xray_contract.py", dir)
	command.Dir = api
	command.Env = append(os.Environ(), "PYTHONPATH=.")
	command.Stderr = os.Stderr
	data, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	config, err := ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	if len(built.Inbound) != 7 || len(built.Outbound) != 23 {
		t.Fatalf("unexpected kernel fixture: %d inbounds, %d outbounds", len(built.Inbound), len(built.Outbound))
	}
	for _, outbound := range built.Outbound {
		want, warp := map[string]internet.DomainStrategy{"warp-v4": internet.DomainStrategy_FORCE_IP46, "warp-v6": internet.DomainStrategy_FORCE_IP64}[outbound.Tag]
		if warp {
			sender, err := outbound.SenderSettings.GetInstance()
			if err != nil || sender.(*proxyman.SenderConfig).TargetStrategy != want {
				t.Fatalf("invalid %s sender: %v", outbound.Tag, err)
			}
		}
	}
	denied, _, _, err := overlayAuthorization(config, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := denied.Build(); err != nil {
		t.Fatal(err)
	}
}

func TestControllerTopLevelKeysAndGeoFields(t *testing.T) {
	for _, document := range []string{`{"inbounds":[],"INBOUNDS":[]}`, `{"inboundſ":[]}`, `{"routing":{},"rout\u0069ng":{}}`} {
		if _, err := ParseConfig([]byte(document)); err == nil {
			t.Fatalf("accepted conflicting keys: %s", document)
		}
	}
	needed, err := requirements(`{"routing":{"rules":[{"ruleTag":"geoip:ignored","sourceIP":["geoip:cn"]}]},"dns":{"servers":[{"tag":"geosite:ignored","domains":["geosite:ads"]}]}}`)
	if err != nil || len(needed["geoip"]) != 1 || needed["geoip"][0] != "CN" || len(needed["geosite"]) != 1 || needed["geosite"][0] != "ADS" {
		t.Fatalf("unexpected GEO dependencies: %v, %v", needed, err)
	}
}
