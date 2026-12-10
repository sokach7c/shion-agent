package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/httpapi"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/strictjson"
)

// Log operations are restricted to the configured Agent file and its rotations.
type logFileInfo struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Modified string `json:"modified"`
	Active   bool   `json:"active"`
}

// HandleLogFiles lists managed files; cleanup has a separate POST handler.
func (h *Handler) HandleLogFiles(w http.ResponseWriter, r *http.Request) {
	if h.logPath == "" {
		httpapi.Error(w, http.StatusInternalServerError, "agent log path not configured")
		return
	}

	files, total, err := h.collectLogFiles()
	if err != nil {
		logging.Failure("logs.list", "cause", logging.Cause(err))
		httpapi.Error(w, 500, "Unable to list log files")
		return
	}
	logging.Recovered("logs.list")
	httpapi.JSON(w, 200, map[string]any{"files": files, "total_size": total, "dir": filepath.Dir(h.logPath)})
}

func (h *Handler) activeLogNames() map[string]bool {
	return map[string]bool{filepath.Base(h.logPath): true, "xray-error.log": true, "xray-access.log": true}
}

// Only lumberjack names for this exact configured log are managed.
func (h *Handler) ownsLog(name string) bool {
	for base := range h.activeLogNames() {
		if ownsLogFamily(base, name) {
			return true
		}
	}
	return false
}

func ownsLogFamily(base, name string) bool {
	if name == base {
		return true
	}
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext) + "-"
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ext) {
		return false
	}
	stamp := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ext)
	_, err := time.Parse("2006-01-02T15-04-05.000", stamp)
	return err == nil
}

func (h *Handler) collectLogFiles() ([]logFileInfo, int64, error) {
	dir := filepath.Dir(h.logPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []logFileInfo{}, 0, nil
		}
		return nil, 0, err
	}
	active := h.activeLogNames()
	out := make([]logFileInfo, 0, len(entries))
	var total int64
	for _, e := range entries {
		if !e.Type().IsRegular() || !h.ownsLog(e.Name()) {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue // removed by rotation meanwhile
		}
		total += info.Size()
		out = append(out, logFileInfo{
			Name:     e.Name(),
			Size:     info.Size(),
			Modified: info.ModTime().Format("2006-01-02 15:04:05"),
			Active:   active[e.Name()],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Active != out[j].Active {
			return out[i].Active
		}
		return out[i].Modified > out[j].Modified
	})
	return out, total, nil
}

func (h *Handler) handleLogFilesAction(w http.ResponseWriter, r *http.Request) {
	if h.logPath == "" {
		httpapi.Error(w, 500, "Agent log path not configured")
		return
	}
	var req struct {
		Action string `json:"action"`
		Name   string `json:"name"`
	}
	if err := strictjson.Decode(r.Body, 4096, &req); err != nil {
		httpapi.Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if req.Action != "remove" && req.Action != "clear" {
		httpapi.Error(w, http.StatusBadRequest, "action must be remove or clear")
		return
	}
	if req.Action == "clear" {
		files, _, err := h.collectLogFiles()
		if err != nil {
			httpapi.Error(w, http.StatusInternalServerError, "Unable to list managed logs")
			return
		}
		removed, freed := 0, int64(0)
		failed := 0
		for _, f := range files {
			if perr := h.purgeLogFile(f.Name); perr != nil {
				failed++
				continue // one failure does not stop the sweep
			}
			removed++
			freed += f.Size
		}
		status := http.StatusOK
		if failed > 0 {
			status = http.StatusInternalServerError
		}
		result := map[string]any{"removed": removed, "freed": freed, "failed": failed}
		if failed > 0 {
			result["code"] = "log_cleanup_failed"
			result["error"] = "Some log files could not be cleared"
		}
		httpapi.JSON(w, status, result)
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		httpapi.Error(w, http.StatusBadRequest, "name 不能为空")
		return
	}
	if err := h.purgeLogFile(name); err != nil {
		httpapi.Error(w, http.StatusBadRequest, "Unable to clear managed log file")
		return
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{})
}

// purgeLogFile truncates an active log file and removes any other.
func (h *Handler) purgeLogFile(name string) (resultErr error) {
	if !h.ownsLog(name) {
		return errors.New("not an Agent log file")
	}
	defer func() {
		logging.Result(context.Background(), "Managed log cleanup finished", resultErr, "event", "logs.clear", "file", name, "active", h.activeLogNames()[name])
	}()
	dir := filepath.Dir(h.logPath)
	path, err := safeLogFilePath(dir, name)
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular log file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := logging.Flush(ctx); err != nil {
		return err
	}
	if h.activeLogNames()[filepath.Base(path)] {
		return logging.Truncate(ctx, path)
	}
	if rerr := os.Remove(path); rerr != nil && !os.IsNotExist(rerr) {
		return rerr
	}
	return nil
}

// safeLogFilePath resolves a bare file name inside dir and rejects any path.
//
// It rejects rather than applying filepath.Base: Base("../other.log") stays in
// the directory but would delete a file other than the one requested. Valid names
// come from the listing and never contain a path.
func safeLogFilePath(dir, name string) (string, error) {
	raw := strings.TrimSpace(name)
	if raw == "" || raw == "." || raw == ".." ||
		strings.ContainsAny(raw, `/\`) || strings.Contains(raw, "..") {
		return "", errors.New("非法的日志文件名")
	}
	path := filepath.Join(dir, raw)
	if filepath.Dir(path) != filepath.Clean(dir) {
		return "", errors.New("非法的日志文件名")
	}
	return path, nil
}
