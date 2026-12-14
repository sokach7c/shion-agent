package xray

import (
	"log/slog"
	"net/http"

	"github.com/sokach7c/shion-agent/internal/httpapi"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/strictjson"
)

// Routes are mounted behind the Agent's authenticated transport. Mutations run
// under the maintenance gate; status reads do not.
func (m *Manager) Routes() []httpapi.Route {
	routes := []httpapi.Route{
		{Method: http.MethodGet, Path: "/api/v1/xray", Handler: m.handleStatus},
		{Method: http.MethodPost, Path: "/api/v1/xray/validate", Handler: m.handleValidate, Exclusive: true},
	}
	for _, action := range []string{"start", "stop", "restart"} {
		routes = append(routes, httpapi.Route{Method: http.MethodPost, Path: "/api/v1/xray/" + action, Handler: m.handleControl(action), Exclusive: true})
	}
	return routes
}

func (m *Manager) handleStatus(w http.ResponseWriter, _ *http.Request) {
	httpapi.JSON(w, http.StatusOK, m.Status())
}

func (m *Manager) handleValidate(w http.ResponseWriter, r *http.Request) {
	var p Publication
	if err := strictjson.Decode(r.Body, MaxConfigBytes*2+4096, &p); err != nil {
		slog.Warn("Publication request decoding failed", "event", "xray.request", "stage", "decode", "cause", logging.Cause(err))
		httpapi.Error(w, http.StatusBadRequest, "invalid publication")
		return
	}
	if err := m.Validate(p); err != nil {
		slog.Warn("Configuration validation failed", "event", "xray.validate", "cause", logging.Cause(err), "revision", p.Revision)
		httpapi.JSON(w, http.StatusOK, map[string]any{"valid": false, "error": "configuration validation failed", "error_code": configurationErrorCode(err, "invalid_config"), "detail": configurationErrorDetail(err)})
		return
	}
	slog.Info("Configuration validated", "event", "xray.validate", "revision", p.Revision)
	httpapi.JSON(w, http.StatusOK, map[string]bool{"valid": true})
}

func (m *Manager) handleControl(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state, err := m.Control(r.Context(), action)
		if err != nil {
			httpapi.JSON(w, http.StatusConflict, map[string]any{"error": "core operation failed", "state": state})
			return
		}
		httpapi.JSON(w, http.StatusOK, state)
	}
}
