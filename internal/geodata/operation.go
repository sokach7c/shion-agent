package geodata

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/sokach7c/shion-agent/internal/strictjson"
)

// Operation handles controller-triggered GEO configuration and immediate update requests.
func (m *Manager) Operation(_ context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var request struct {
		Action string `json:"action"`
		Force  bool   `json:"force,omitempty"`
		Config Config `json:"config"`
	}
	if err := strictjson.Unmarshal(raw, &request); err != nil || request.Action != "configure" {
		return nil, fmt.Errorf("invalid GEO operation")
	}
	request.Config.Force = request.Config.Force || request.Force
	if err := m.Configure(request.Config); err != nil {
		return nil, err
	}
	return json.Marshal(m.Status())
}
