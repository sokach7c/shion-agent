package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
	"github.com/sokach7c/shion-agent/internal/securechan"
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
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		httpapi.Error(w, 500, "Challenge unavailable")
		return
	}
	challenge := hex.EncodeToString(nonce[:])
	body, _ := json.Marshal(map[string]string{"challenge": challenge, "target_digest": config.URLDigest(target)})
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target+"/api/v1/remote/master-probe", bytes.NewReader(body))
	if err != nil {
		httpapi.Error(w, 422, "Invalid target URL")
		return
	}
	req.Header.Set("Authorization", securechan.HTTPProof(h.config.Token, "shion-master-probe-v1", []byte(challenge+":"+config.URLDigest(target))))
	req.Header.Set("Content-Type", "application/json")
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		slog.Warn("Controller migration failed", "event", "agent.migration", "migration_id", input.ID, "stage", "connect_target", "cause", logging.Cause(err))
		httpapi.JSON(w, 409, map[string]string{"code": "target_unreachable", "error": "Target controller is unreachable"})
		return
	}
	defer resp.Body.Close()
	var proof struct {
		Signature string `json:"signature"`
	}
	key, keyErr := securechan.ParsePublicKey(h.config.MasterPublicKey)
	err = strictjson.Decode(resp.Body, 4096, &proof)
	signature, sigErr := base64.StdEncoding.DecodeString(proof.Signature)
	message := []byte("shion-master-migration-v1:" + challenge + ":" + config.URLDigest(target))
	if resp.StatusCode != 200 || err != nil || keyErr != nil || sigErr != nil || !ed25519.Verify(key, message, signature) {
		slog.Warn("Controller migration failed", "event", "agent.migration", "migration_id", input.ID, "stage", "verify_identity", "http_status", resp.StatusCode, "error_code", "controller_identity_unverified")
		httpapi.JSON(w, 409, map[string]string{"code": "identity_mismatch", "error": "Target controller identity verification failed"})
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
