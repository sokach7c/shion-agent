package xray

import (
	"log/slog"
	"net/http"

	"github.com/sokach7c/shion-agent/internal/httpapi"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/strictjson"
	"github.com/sokach7c/shion-agent/internal/xray/policy"
)

// Routes are mounted behind the Agent's authenticated transport. Mutations run
// under the maintenance gate; status reads and publication notices do not.
func (m *Manager) Routes() []httpapi.Route {
	routes := []httpapi.Route{
		{Method: http.MethodGet, Path: "/api/v1/xray", Handler: m.handleStatus},
		{Method: http.MethodGet, Path: "/api/v1/xray/authorization", Handler: m.handleAuthorizationReport},
		{Method: http.MethodPost, Path: "/api/v1/xray/notify", Handler: m.handleNotify},
		{Method: http.MethodPost, Path: "/api/v1/xray/retire", Handler: m.handleRetire, Exclusive: true},
		{Method: http.MethodPost, Path: "/api/v1/xray/ledger-recovery", Handler: m.handleLedgerRecovery, Exclusive: true},
		{Method: http.MethodPost, Path: "/api/v1/xray/authorization", Handler: m.handleAuthorization, Exclusive: true},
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

func (m *Manager) handleAuthorizationReport(w http.ResponseWriter, _ *http.Request) {
	httpapi.JSON(w, http.StatusOK, m.AuthorizationReport())
}

func (m *Manager) handleNotify(w http.ResponseWriter, r *http.Request) {
	var desired PublicationNotice
	if strictjson.Decode(r.Body, 1024, &desired) != nil || m.Notify(desired) != nil {
		httpapi.Error(w, http.StatusBadRequest, "invalid publication notification")
		return
	}
	httpapi.JSON(w, http.StatusAccepted, map[string]bool{"accepted": true})
}

func (m *Manager) handleRetire(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Revision string `json:"revision"`
	}
	if strictjson.Decode(r.Body, 1024, &input) != nil {
		httpapi.Error(w, http.StatusBadRequest, "invalid retirement")
		return
	}
	state, err := m.RetirePublication(r.Context(), input.Revision)
	if err != nil {
		slog.Warn("Publication retirement failed", "event", "xray.retire", "cause", logging.Cause(err))
		httpapi.Error(w, http.StatusConflict, "retirement not confirmed")
		return
	}
	httpapi.JSON(w, http.StatusOK, state)
}

func (m *Manager) handleLedgerRecovery(w http.ResponseWriter, r *http.Request) {
	var recovery policy.Recovery
	if strictjson.Decode(r.Body, MaxConfigBytes*2, &recovery) != nil {
		httpapi.Error(w, http.StatusBadRequest, "invalid ledger recovery")
		return
	}
	if err := m.RecoverLedger(r.Context(), recovery); err != nil {
		slog.Warn("Ledger recovery not applied", "event", "billing.recovery_request", "cause", logging.Cause(err))
		httpapi.Error(w, http.StatusConflict, "ledger recovery not applied")
		return
	}
	persisted := m.policies.MatchesLedger(recovery.Generation, recovery.ID)
	httpapi.JSON(w, http.StatusOK, map[string]bool{"persisted": persisted, "staged": !persisted})
}

func (m *Manager) handleAuthorization(w http.ResponseWriter, r *http.Request) {
	var a Authorization
	if err := strictjson.Decode(r.Body, MaxConfigBytes, &a); err != nil {
		slog.Warn("Authorization request rejected", "event", "authorization.request", "stage", "decode_request", "cause", logging.Cause(err))
		httpapi.Error(w, http.StatusBadRequest, "invalid authorization")
		return
	}
	if err := m.AcceptAuthorization(r.Context(), a); err != nil {
		slog.Warn("Authorization not applied", "event", "authorization.request", "stage", "accept_authorization", "cause", logging.Cause(err), "revision", a.Revision, "configurations", len(a.Configurations), "ledger_healthy", m.policies.Healthy(), "ledger_health", m.policies.HealthReason())
		httpapi.Error(w, http.StatusConflict, "authorization not applied")
		return
	}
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
