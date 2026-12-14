package xray

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	dispatcher "github.com/sokach7c/shion-agent/internal/xray/dispatch"
	official "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

func ParseConfig(data []byte) (*conf.Config, error) {
	_, cfg, err := parseConfigCanonical(data)
	return cfg, err
}

func parseConfigCanonical(data []byte) ([]byte, *conf.Config, error) {
	// Canonicalize embedded RawMessage values so formatting is not a runtime change.
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, nil, fmt.Errorf("xray config must be a JSON object")
	}
	document := map[string]any{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, nil, fmt.Errorf("invalid xray config key")
		}
		switch key {
		case "log", "routing", "dns", "inbounds", "outbounds", "policy", "api", "metrics", "stats", "fakeDns", "observatory", "burstObservatory", "version", "geodata", "_shion":
		default:
			return nil, nil, fmt.Errorf("unknown xray config key")
		}
		if _, exists := document[key]; exists {
			return nil, nil, fmt.Errorf("duplicate xray config key")
		}
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil, nil, err
		}
		document[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, nil, err
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, nil, fmt.Errorf("xray config must contain one JSON object")
	}
	// Runtime capability, independent of probe scheduling. Never mutate the signed publication.
	document["stats"] = map[string]interface{}{}
	policy, _ := document["policy"].(map[string]interface{})
	if document["policy"] != nil && policy == nil {
		return nil, nil, fmt.Errorf("policy must be an object")
	}
	if policy == nil {
		policy = map[string]interface{}{}
		document["policy"] = policy
	}
	system, _ := policy["system"].(map[string]interface{})
	if policy["system"] != nil && system == nil {
		return nil, nil, fmt.Errorf("system policy must be an object")
	}
	if system == nil {
		system = map[string]interface{}{}
		policy["system"] = system
	}
	system["statsInboundUplink"], system["statsInboundDownlink"] = true, true
	system["statsOutboundUplink"], system["statsOutboundDownlink"] = false, false
	if levels, ok := policy["levels"].(map[string]interface{}); ok {
		for _, entry := range levels {
			if level, ok := entry.(map[string]interface{}); ok {
				level["statsUserUplink"], level["statsUserDownlink"], level["statsUserOnline"] = false, false, false
			}
		}
	}
	canonical, err := json.Marshal(document)
	if err != nil {
		return nil, nil, err
	}
	var cfg *conf.Config
	if err := json.Unmarshal(canonical, &cfg); err != nil {
		return nil, nil, err
	}
	if cfg == nil {
		return nil, nil, fmt.Errorf("xray config must be a JSON object")
	}
	return canonical, cfg, nil
}

var cloudflareNetworks = func() []netip.Prefix {
	var networks []netip.Prefix
	for _, cidr := range strings.Fields(`
		173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
		108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
		162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 1.1.1.0/24 1.0.0.0/24
		2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32
	`) {
		networks = append(networks, netip.MustParsePrefix(cidr))
	}
	return networks
}()

var cloudflareDomains = strings.Fields(`
	cloudflare.com cloudflare.net cloudflare-dns.com cloudflare-ech.com cloudflare-ipfs.com
	cloudflareclient.com cloudflareinsights.com cloudflareok.com cloudflareportal.com cloudflarepreview.com
	cloudflarestatus.com cloudflarestorage.com cf-ipfs.com cfargotunnel.com cfcdn.club cftest5.cn cftest6.cn
	cftest7.com cftest8.com one.one.one.one workers.dev pages.dev trycloudflare.com r2.dev pacloudflare.com warp.plus
`)

func isCloudflare(host string) bool {
	host = strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.WithZone("").Unmap()
		for _, network := range cloudflareNetworks {
			if network.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, domain := range cloudflareDomains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func prepare(data []byte) (*conf.Config, error) {
	_, cfg, err := prepareCanonical(data)
	return cfg, err
}

// Publications are immutable. Only cache bytes, as Xray mutates parsed configs during Build.
func (p *Publication) canonicalBase() ([]byte, error) {
	if p.canonical == nil {
		raw, _, err := prepareCanonical([]byte(p.Config))
		if err != nil {
			return nil, err
		}
		p.canonical = raw
	}
	return p.canonical, nil
}

func prepareCanonical(data []byte) (canonical []byte, cfg *conf.Config, err error) {
	started := time.Now()
	stage := "parse_config"
	defer func() {
		err = logging.Stage(stage, err)
		slog.Debug("Xray configuration build finished", "event", "xray.build", "bytes", len(data), "success", err == nil, "cause", logging.Cause(err), "duration_ms", time.Since(started).Milliseconds())
	}()
	defer func() {
		if recovered := recover(); recovered != nil {
			logging.Panic("xray.panic", "summary", logging.PanicSummary(recovered))
			err = fmt.Errorf("configuration build failed")
		}
	}()
	logging.ConfigSecrets(data)
	canonical, cfg, err = parseConfigCanonical(data)
	if err != nil {
		return
	}
	stage = "validate_config"
	if cfg.API != nil || cfg.Metrics != nil {
		return nil, nil, fmt.Errorf("management listeners are not supported")
	}
	for _, inbound := range cfg.InboundConfigs {
		if inbound.StreamSetting == nil || inbound.StreamSetting.REALITYSettings == nil {
			continue
		}
		reality := inbound.StreamSetting.REALITYSettings
		for _, raw := range []json.RawMessage{reality.Target, reality.Dest} {
			var target string
			if json.Unmarshal(raw, &target) != nil {
				continue // Xray also accepts a numeric local port.
			}
			target = strings.TrimSpace(target)
			if host, _, err := net.SplitHostPort(target); err == nil {
				target = host
			}
			if isCloudflare(target) {
				return nil, nil, fmt.Errorf("REALITY 目标禁止使用 Cloudflare 地址")
			}
		}
		for _, name := range reality.ServerNames {
			if isCloudflare(name) {
				return nil, nil, fmt.Errorf("REALITY serverNames 禁止使用 Cloudflare 地址")
			}
		}
	}
	// Levels follow the published configuration; paths belong to redacting writers.
	if cfg.LogConfig == nil {
		cfg.LogConfig = &conf.LogConfig{LogLevel: "warning"}
	}
	if cfg.LogConfig.LogLevel == "" {
		cfg.LogConfig.LogLevel = "warning"
	}
	cfg.LogConfig.ErrorLog = logPaths["error"]
	if cfg.LogConfig.AccessLog != "" && cfg.LogConfig.AccessLog != "none" {
		cfg.LogConfig.AccessLog = logPaths["access"]
	} else {
		cfg.LogConfig.AccessLog = "none"
	}
	var document map[string]json.RawMessage
	if err = json.Unmarshal(canonical, &document); err != nil {
		return nil, nil, err
	}
	if document["log"], err = json.Marshal(cfg.LogConfig); err != nil {
		return nil, nil, err
	}
	if canonical, err = json.Marshal(document); err != nil {
		return nil, nil, err
	}
	for _, tags := range [][]string{inboundTags(cfg), outboundTags(cfg)} {
		seen := map[string]bool{}
		for _, tag := range tags {
			if tag == "" || seen[tag] {
				return nil, nil, fmt.Errorf("tags must be nonempty and unique")
			}
			seen[tag] = true
		}
	}
	return canonical, cfg, nil
}

func build(data []byte) (cfg *conf.Config, pb *core.Config, err error) {
	canonical, cfg, err := prepareCanonical(data)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			logging.Panic("xray.panic", "summary", logging.PanicSummary(recovered))
			err = fmt.Errorf("configuration build failed")
		}
	}()
	// Validate a denied overlay, never the manually authenticated base snapshot.
	_, denied, _, _, overlayErr := overlayAuthorization(canonical, nil)
	if overlayErr != nil {
		return nil, nil, overlayErr
	}
	pb, err = denied.Build()
	if err == nil {
		injectPolicyDispatcher(pb)
	}
	return
}
func inboundTags(cfg *conf.Config) []string {
	var out []string
	for _, v := range cfg.InboundConfigs {
		out = append(out, v.Tag)
	}
	return out
}
func outboundTags(cfg *conf.Config) []string {
	var out []string
	for _, v := range cfg.OutboundConfigs {
		out = append(out, v.Tag)
	}
	return out
}

func injectPolicyDispatcher(pb *core.Config) {
	for index, app := range pb.App {
		if app.Type == serial.GetMessageType(&official.Config{}) {
			pb.App[index] = serial.ToTypedMessage(&dispatcher.Config{})
		}
	}
}
