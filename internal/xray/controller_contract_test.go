package xray

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	canonical, config, err := parseConfigCanonical(data)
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
	muxCount := 0
	for _, outbound := range built.Outbound {
		if outbound.Tag == "out-vless" || outbound.Tag == "out-vmess" {
			sender, err := outbound.SenderSettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			mux := sender.(*proxyman.SenderConfig).MultiplexSettings
			if !mux.GetEnabled() || mux.GetConcurrency() != 8 {
				t.Fatalf("unexpected %s mux: %v", outbound.Tag, mux)
			}
			muxCount++
		}
		want, warp := map[string]internet.DomainStrategy{"warp-v4": internet.DomainStrategy_FORCE_IP46, "warp-v6": internet.DomainStrategy_FORCE_IP64}[outbound.Tag]
		if warp {
			sender, err := outbound.SenderSettings.GetInstance()
			if err != nil || sender.(*proxyman.SenderConfig).TargetStrategy != want {
				t.Fatalf("invalid %s sender: %v", outbound.Tag, err)
			}
		}
	}
	if muxCount != 2 {
		t.Fatalf("expected both VLESS and VMess mux fixtures, got %d", muxCount)
	}
	_, denied, _, _, err := overlayAuthorization(canonical, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := denied.Build(); err != nil {
		t.Fatal(err)
	}
}

func TestControllerTopLevelKeysAndGeoFields(t *testing.T) {
	for _, document := range []string{`{"inbounds":[],"INBOUNDS":[]}`, `{"inboundſ":[]}`, `{"routing":{},"rout\u0069ng":{}}`, `{"transport":{}}`, `{"reverse":{}}`} {
		if _, err := ParseConfig([]byte(document)); err == nil {
			t.Fatalf("accepted invalid keys: %s", document)
		}
	}
	needed, err := requirements(`{"routing":{"rules":[{"ruleTag":"geoip:ignored","sourceIP":["geoip:cn"]}]},"dns":{"servers":[{"tag":"geosite:ignored","domains":["geosite:ads"]}]}}`)
	if err != nil || len(needed["geoip"]) != 1 || needed["geoip"][0] != "CN" || len(needed["geosite"]) != 1 || needed["geosite"][0] != "ADS" {
		t.Fatalf("unexpected GEO dependencies: %v, %v", needed, err)
	}
}

func TestPrepareRealityAddresses(t *testing.T) {
	const document = `{"inbounds":[{"tag":"in","streamSettings":{"security":"reality","realitySettings":{%s}}}]}`
	for _, host := range []string{
		"cloudflare.com", "www.CloudFlare.COM.", "foo.workers.dev", "one.one.one.one", "1.1.1.1", "104.16.1.1",
		"[2606:4700:4700::1111]", "[2a06:98c7:ffff::1]", "[::ffff:104.16.0.1]", "[::ffff:6810:1]",
	} {
		for _, fields := range []string{
			fmt.Sprintf(`"target":"%s:443"`, host),
			fmt.Sprintf(`"target":"example.org:443","dest":"%s:443"`, host),
			fmt.Sprintf(`"serverNames":["example.org","%s"]`, host),
			fmt.Sprintf(`"serverNames":["%s"]`, strings.Trim(host, "[]")),
		} {
			if _, err := prepare([]byte(fmt.Sprintf(document, fields))); err == nil || !strings.Contains(err.Error(), "Cloudflare") {
				t.Errorf("expected Cloudflare error for %s, got %v", fields, err)
			}
		}
	}
	for _, fields := range []string{
		`"target":"notcloudflare.com:443","serverNames":["cloudflare.com.example.org"]`,
		`"target":"104.28.0.1:443","serverNames":["example.org"]`,
		`"target":"[2a06:98c8::1]:443","serverNames":["2001:db8::1"]`,
		`"dest":443`,
	} {
		if _, err := prepare([]byte(fmt.Sprintf(document, fields))); err != nil {
			t.Errorf("rejected %s: %v", fields, err)
		}
	}
}
