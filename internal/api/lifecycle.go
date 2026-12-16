package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sokach7c/shion-agent/internal/httpapi"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/maintenance"
	"github.com/sokach7c/shion-agent/internal/runtimeassets"
	"github.com/sokach7c/shion-agent/internal/selfupdate"
	"github.com/sokach7c/shion-agent/internal/strictjson"
	"github.com/sokach7c/shion-agent/internal/version"
)

func (h *Handler) HandleAgentUpgrade(w http.ResponseWriter, r *http.Request) {
	release, err := h.gate.AcquireWait(r.Context(), 10*time.Second)
	if err != nil {
		writeGateError(w, err)
		return
	}
	defer release()
	if runtime.GOOS != "linux" {
		httpapi.Error(w, http.StatusBadRequest, "Agent release upgrades require Linux")
		return
	}
	var update struct {
		Manifest     selfupdate.Envelope `json:"manifest"`
		DownloadURL  string              `json:"download_url"`
		SignatureURL string              `json:"signature_url"`
		ExpiresAt    int64               `json:"expires_at"`
	}
	if err := strictjson.Decode(r.Body, 64*1024, &update); err != nil {
		httpapi.Error(w, http.StatusBadRequest, "Invalid Agent upgrade request")
		return
	}
	manifest, err := selfupdate.VerifyManifest(update.Manifest)
	if err != nil {
		httpapi.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	for index, address := range []string{update.DownloadURL, update.SignatureURL} {
		if len(address) > 8192 || strings.ContainsAny(address, "\r\n\"\\") {
			httpapi.Error(w, http.StatusBadRequest, "Valid download_url and signature_url required")
			return
		}
		downloadURL, err := url.Parse(address)
		name := fmt.Sprintf("/shion-agent-linux-%s-%s", runtime.GOARCH, manifest.Version)
		if index == 1 {
			name += ".sig"
		}
		if err != nil || (downloadURL.Scheme != "http" && downloadURL.Scheme != "https") || downloadURL.Hostname() == "" || downloadURL.User != nil || downloadURL.Fragment != "" || !strings.HasSuffix(downloadURL.Path, name) {
			httpapi.Error(w, http.StatusBadRequest, "Download URLs must match the signed version and architecture, without credentials or fragments; signed query parameters are allowed")
			return
		}
	}
	if err := selfupdate.RequireNewer(manifest.Version, version.Version); err != nil {
		httpapi.Error(w, http.StatusConflict, err.Error())
		return
	}
	if _, ok := manifest.Files[runtime.GOARCH]; !ok {
		httpapi.Error(w, http.StatusBadRequest, "Release does not support this architecture")
		return
	}
	if update.ExpiresAt <= time.Now().Unix() {
		httpapi.Error(w, http.StatusConflict, "Download URL expired; request a new upgrade from the controller")
		return
	}
	selfBin, err := os.Executable()
	if err != nil {
		httpapi.Error(w, http.StatusInternalServerError, "Cannot locate current Agent binary")
		return
	}
	manifestFile, err := os.CreateTemp("", "shion-agent-release-*.json")
	if err != nil {
		httpapi.Error(w, http.StatusInternalServerError, "Cannot create release metadata file")
		return
	}
	defer os.Remove(manifestFile.Name())
	writeErr := json.NewEncoder(manifestFile).Encode(update.Manifest)
	closeErr := manifestFile.Close()
	if writeErr != nil || closeErr != nil {
		httpapi.Error(w, http.StatusInternalServerError, "Cannot save release metadata")
		return
	}
	slog.Info("Agent upgrade started", "event", "agent.upgrade", "operation_id", logging.Operation(r.Context()), "target_version", manifest.Version)
	// Download, verification, binary replacement and SSE share one deadline; cancellation kills the command.
	upgradeCtx, upgradeCancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer upgradeCancel()
	cmdReq := r.Clone(upgradeCtx)
	cmd := exec.Command("bash", "-c", runtimeassets.AgentUpgrade, "shion-agent-upgrade", selfBin, runtime.GOARCH, manifestFile.Name(), strconv.FormatInt(update.ExpiresAt, 10))
	cmd.Stdin = strings.NewReader(update.DownloadURL + "\n" + update.SignatureURL + "\n")
	cmd.Env = os.Environ()
	success := sseStreamCmd(w, cmdReq, cmd, "upgrade", "Agent binary replaced; waiting for restart and the new version heartbeat")
	if !success {
		if token, err := selfupdate.Pending(selfBin); err == nil && token != "" {
			if err := selfupdate.Finish(selfBin, token, true); err != nil {
				slog.Error("Upgrade rollback failed", "cause", logging.Cause(err))
			}
		}
		slog.Warn("Agent upgrade script failed; process retained", "event", "agent.upgrade", "operation_id", logging.Operation(r.Context()), "target_version", manifest.Version)
		return
	}
	h.gate.RequestRestart()
	h.restartAgent()
}

// Let the response flush before asking the owner to drain all services and exec.
func (h *Handler) restartAgent() {
	if h.restart != nil {
		time.AfterFunc(300*time.Millisecond, h.restart)
	}
}

// Runtime script output is not forwarded: downloaded URLs and command errors may
// contain credentials. Terminal status is based on the actual process result.
func sseStreamCmd(w http.ResponseWriter, r *http.Request, cmd *exec.Cmd, action, completeMsg string) bool {
	flusher, ok := w.(http.Flusher)
	if !ok {
		httpapi.Error(w, 500, "Streaming unavailable")
		return false
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	sseEvent(w, flusher, map[string]string{"type": "output", "data": "Agent operation started"})
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	var phase atomic.Value
	phase.Store("start_script")
	var reason atomic.Value
	reason.Store("none")
	finishProgress := func() {}
	if action == "upgrade" {
		read, write, err := os.Pipe()
		if err != nil {
			slog.Error("Upgrade progress channel unavailable", "event", "agent.upgrade", "cause", logging.Cause(err))
			sseEvent(w, flusher, map[string]string{"type": "error", "code": "operation_unavailable", "error": "Agent operation unavailable"})
			return false
		}
		defer read.Close()
		defer write.Close()
		cmd.ExtraFiles = []*os.File{write}
		cmd.Args = append(cmd.Args, "3")
		done := make(chan struct{})
		go func() {
			defer close(done)
			scanner := bufio.NewScanner(read)
			scanner.Buffer(make([]byte, 256), 1024)
			for scanner.Scan() {
				line := scanner.Text()
				if code, ok := strings.CutPrefix(line, "error:"); ok {
					switch code {
					case "unsupported_arch", "invalid_expiry", "missing_dependency", "lock_unavailable", "lock_busy", "uninstall_pending", "download_expired", "download_binary_failed", "download_signature_failed", "verify_release_failed", "stage_binary_failed", "replace_binary_failed":
						reason.Store(code)
					}
					continue
				}
				switch line {
				case "download_binary", "download_signature", "verify_release", "check_expiry", "stage_binary", "replace_binary", "binary_replaced":
					phase.Store(line)
					slog.Info("Upgrade progress", "event", "agent.upgrade", "operation_id", logging.Operation(r.Context()), "stage", line)
				}
			}
		}()
		finishProgress = func() {
			_ = write.Close()
			select {
			case <-done:
			case <-time.After(250 * time.Millisecond):
				_ = read.Close()
				<-done
			}
		}
	}
	started := time.Now()
	defer func() {
		slog.Debug("Maintenance command finished", "event", "agent.maintenance", "operation_id", logging.Operation(r.Context()), "action", action, "stage", phase.Load(), "reason", reason.Load(), "duration_ms", time.Since(started).Milliseconds(), "cancelled", r.Context().Err() != nil)
	}()
	runErr := maintenance.RunGroup(r.Context(), cmd)
	finishProgress()
	if err := runErr; err != nil {
		slog.Error("Agent maintenance command failed", "event", "agent.maintenance", "operation_id", logging.Operation(r.Context()), "action", action, "stage", phase.Load(), "reason", reason.Load(), "cause", logging.Cause(err), "context_cause", logging.Cause(r.Context().Err()), "duration_ms", time.Since(started).Milliseconds())
		sseEvent(w, flusher, map[string]string{"type": "error", "code": "operation_failed", "stage": phase.Load().(string), "reason": reason.Load().(string), "error": "Agent operation failed or was cancelled"})
		return false
	}
	slog.Info("Agent maintenance command completed", "event", "agent.maintenance", "operation_id", logging.Operation(r.Context()), "action", action, "stage", phase.Load(), "duration_ms", time.Since(started).Milliseconds())
	sseEvent(w, flusher, map[string]any{"type": "complete", "message": completeMsg})
	return true
}
func sseEvent(w http.ResponseWriter, flusher http.Flusher, data interface{}) {
	b, _ := json.Marshal(data)
	fmt.Fprintf(w, "data: %s\n\n", b)
	flusher.Flush()
}
