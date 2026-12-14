package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/fsutil"
	"github.com/sokach7c/shion-agent/internal/httpapi"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/strictjson"
)

func (h *Handler) HandleMasterStatus(w http.ResponseWriter, r *http.Request) {
	status := config.MasterStatus(h.config)
	if stored, err := config.Load(h.configPath); err == nil {
		status["stored_digest"] = config.URLDigest(stored.MasterURL)
		status["stored_migration_id"] = stored.MigrationID
	}
	httpapi.JSON(w, 200, status)
}

func (h *Handler) HandleAgentMasterURL(w http.ResponseWriter, r *http.Request) {
	var input struct {
		MasterURL string `json:"master_url"`
		ID        string `json:"migration_id"`
		Expected  string `json:"expected_digest"`
	}
	if strictjson.Decode(r.Body, 4096, &input) != nil || len(input.ID) != 32 || len(input.Expected) != 64 || !config.ValidMasterURL(input.MasterURL) {
		httpapi.Error(w, 400, "Invalid migration request")
		return
	}
	if _, err := hex.DecodeString(input.ID); err != nil {
		httpapi.Error(w, 400, "Invalid migration ID")
		return
	}
	// TryLock rather than Acquire: a retry after a committed migration must still be answered.
	if !h.gate.TryLock() {
		httpapi.JSON(w, 409, map[string]string{"code": "maintenance_busy", "error": "Agent maintenance operation in progress"})
		return
	}
	defer h.gate.Unlock()
	stored, err := config.Load(h.configPath)
	if err != nil {
		httpapi.JSON(w, 409, map[string]string{"code": "config_unavailable", "error": "Configuration unavailable"})
		return
	}
	slog.Info("Controller migration started", "event", "agent.migration", "migration_id", input.ID)
	target := config.NormalizeURL(input.MasterURL)
	if stored.MigrationID == input.ID {
		if config.URLDigest(stored.MasterURL) != config.URLDigest(target) {
			httpapi.JSON(w, 409, map[string]string{"code": "migration_conflict", "error": "Migration ID conflict"})
			return
		}
		if !h.gate.RestartPending() && h.config.MigrationID != input.ID {
			if err := fsutil.SyncDirectory(filepath.Dir(h.configPath)); err != nil {
				httpapi.JSON(w, 409, map[string]string{"code": "config_sync_failed", "error": "Configuration sync failed"})
				return
			}
			h.gate.RequestRestart()
			h.restartAgent()
		}
		h.HandleMasterStatus(w, r)
		return
	}
	if h.gate.RestartPending() || config.URLDigest(stored.MasterURL) != input.Expected {
		httpapi.JSON(w, 409, map[string]string{"code": "restart_pending", "error": "Configuration changed or restart pending"})
		return
	}
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	verified, err := probeMaster(r.Context(), transport, target, h.config.Token)
	if err != nil {
		slog.Warn("Controller migration failed", "event", "agent.migration", "migration_id", input.ID, "stage", "connect_target", "cause", logging.Cause(err))
		httpapi.JSON(w, 409, map[string]string{"code": "target_unreachable", "error": "Target controller is unreachable"})
		return
	}
	if !verified {
		httpapi.JSON(w, 409, map[string]string{"code": "identity_mismatch", "error": "Target controller rejected the migration probe"})
		return
	}
	if err = config.ChangeMasterURL(h.configPath, target, input.ID, input.Expected); err != nil {
		if errors.Is(err, fsutil.ErrReplaced) {
			httpapi.JSON(w, 409, map[string]string{"code": "config_sync_failed", "error": "Configuration replaced; retry to confirm persistence"})
			return
		}
		slog.Warn("Controller migration failed", "event", "agent.migration", "migration_id", input.ID, "stage", "persist_config", "cause", logging.Cause(err))
		httpapi.JSON(w, 409, map[string]string{"code": "config_write_failed", "error": "Configuration write failed or changed"})
		return
	}
	slog.Info("Controller migration saved; restart pending", "event", "agent.migration", "migration_id", input.ID, "target_digest", config.URLDigest(target), "stage", "restart_pending")
	h.gate.RequestRestart()
	httpapi.JSON(w, 200, map[string]any{"accepted": true, "migration_id": input.ID})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	h.restartAgent()
}

func probeMaster(ctx context.Context, transport http.RoundTripper, target, token string) (bool, error) {
	body, _ := json.Marshal(map[string]string{"target_digest": config.URLDigest(target)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target+"/api/v1/remote/master-probe", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Transport:     transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var result struct {
		OK bool `json:"ok"`
	}
	return resp.StatusCode == http.StatusOK && strictjson.Decode(resp.Body, 4096, &result) == nil && result.OK, nil
}
