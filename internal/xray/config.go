package xray

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	dispatcher "github.com/sokach7c/shion-agent/internal/xray/dispatch"
	official "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

func ParseConfig(data []byte) (*conf.Config, error) {
	// Canonicalize embedded RawMessage values so formatting is not a runtime change.
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, fmt.Errorf("xray config must be a JSON object")
	}
	document := map[string]any{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, fmt.Errorf("invalid xray config key")
		}
		switch key {
		case "transport", "log", "routing", "dns", "inbounds", "outbounds", "policy", "api", "metrics", "stats", "reverse", "fakeDns", "observatory", "burstObservatory", "version", "geodata", "_shion":
		default:
			return nil, fmt.Errorf("unknown xray config key")
		}
		if _, exists := document[key]; exists {
			return nil, fmt.Errorf("duplicate xray config key")
		}
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		document[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("xray config must contain one JSON object")
	}
	// Runtime capability, independent of probe scheduling. Never mutate the signed publication.
	document["stats"] = map[string]interface{}{}
	policy, _ := document["policy"].(map[string]interface{})
	if document["policy"] != nil && policy == nil {
		return nil, fmt.Errorf("policy must be an object")
	}
	if policy == nil {
		policy = map[string]interface{}{}
		document["policy"] = policy
	}
	system, _ := policy["system"].(map[string]interface{})
	if policy["system"] != nil && system == nil {
		return nil, fmt.Errorf("system policy must be an object")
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
		return nil, err
	}
	var cfg *conf.Config
	if err := json.Unmarshal(canonical, &cfg); err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, fmt.Errorf("xray config must be a JSON object")
	}
	return cfg, nil
}

func prepare(data []byte) (cfg *conf.Config, err error) {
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
	cfg, err = ParseConfig(data)
	if err != nil {
		return
	}
	stage = "validate_config"
	if cfg.API != nil || cfg.Metrics != nil {
		return nil, fmt.Errorf("management listeners are not supported")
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
	for _, tags := range [][]string{inboundTags(cfg), outboundTags(cfg)} {
		seen := map[string]bool{}
		for _, tag := range tags {
			if tag == "" || seen[tag] {
				return nil, fmt.Errorf("tags must be nonempty and unique")
			}
			seen[tag] = true
		}
	}
	return cfg, nil
}

func build(data []byte) (cfg *conf.Config, pb *core.Config, err error) {
	cfg, err = prepare(data)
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
	denied, _, _, overlayErr := overlayAuthorization(cfg, "", nil)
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
