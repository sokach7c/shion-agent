package probe

import (
	"bytes"
	"encoding/json"
	"regexp"
)

var provinceCode = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
var epochID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validTargets(cfg Config) bool {
	if len(cfg.Groups) != 4 || cfg.Epoch != nil && !epochID.MatchString(*cfg.Epoch) {
		return false
	}
	for _, group := range []string{"system", "network", "probe", "xray"} {
		if _, ok := cfg.Groups[group]; !ok {
			return false
		}
	}
	if !cfg.Groups["probe"] && len(cfg.Targets) > 0 {
		return false
	}
	operators := map[string]bool{}
	province, engine, revision := "", "", ""
	for _, target := range cfg.Targets {
		tags := target.Tags
		op := tags["operator"]
		if len(tags) != 4 || !provinceCode.MatchString(tags["province"]) || (op != "ct" && op != "cu" && op != "cm") || operators[op] || (tags["engine"] != "tcp_connect" && tags["engine"] != "icmp_echo") || !validID(tags["target_revision"]) || target.Port != 80 || target.Host != tags["province"]+"-"+op+"-v4.ip.zstaticcdn.com" {
			return false
		}
		if province != "" && (province != tags["province"] || engine != tags["engine"] || revision != tags["target_revision"]) {
			return false
		}
		province, engine, revision = tags["province"], tags["engine"], tags["target_revision"]
		operators[op] = true
	}
	return len(cfg.Targets) == 0 || len(cfg.Targets) == 3
}
func sameSettings(left, right Config) bool {
	left.RequestID, right.RequestID = "", ""
	left.Epoch, right.Epoch = nil, nil
	a, e1 := json.Marshal(left)
	b, e2 := json.Marshal(right)
	return e1 == nil && e2 == nil && bytes.Equal(a, b)
}
