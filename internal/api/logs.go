package api

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/sokach7c/shion-agent/internal/httpapi"
	"github.com/sokach7c/shion-agent/internal/logging"
)

func (h *Handler) HandleLogs(w http.ResponseWriter, r *http.Request) {

	service := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("service")))
	if service == "" {
		service = "agent"
	}
	lines := 200
	if v := r.URL.Query().Get("lines"); v != "" {
		if n := parseIntClamp(v, 1, 2000); n > 0 {
			lines = n
		}
	}

	name := strings.TrimSpace(r.URL.Query().Get("name"))
	truncated := false
	readLog := func(path string) (string, error) {
		if name != "" {
			if !ownsLogFamily(filepath.Base(path), name) {
				return "", os.ErrPermission
			}
			var err error
			path, err = safeLogFilePath(filepath.Dir(h.logPath), name)
			if err != nil {
				return "", err
			}
		}
		content, cut, err := tailLogFile(path, lines)
		truncated = cut
		return content, err
	}
	var content, message string
	enabled := true
	switch service {
	case "agent":
		path := h.logPath
		if path == "" {
			httpapi.Error(w, http.StatusInternalServerError, "agent log path not configured")
			return
		}
		out, err := readLog(path)
		if err != nil {
			slog.Warn("Agent log read failed", "event", "logs.read", "cause", logging.Cause(err))
			httpapi.Error(w, http.StatusInternalServerError, "Unable to read Agent log")
			return
		}
		content = out
	case "xray", "xray-error", "xray-access":
		if service == "xray" {
			service = "xray-access"
		}
		enabled = false
		if h.xrayLogStatus != nil {
			enabled = h.xrayLogStatus()[service]
		}
		if !enabled {
			message = "日志已关闭或核心未运行；以下为历史内容"
		}
		out, err := readLog(filepath.Join(filepath.Dir(h.logPath), service+".log"))
		if err != nil && !os.IsNotExist(err) {
			slog.Warn("Xray log read failed", "event", "logs.read", "cause", logging.Cause(err))
			httpapi.Error(w, 500, "Unable to read Xray log")
			return
		}
		content = out
	default:
		httpapi.Error(w, http.StatusBadRequest, "unsupported log service")
		return
	}

	if name != "" && !h.activeLogNames()[name] {
		message = "轮转历史日志"
	}
	httpapi.JSON(w, http.StatusOK, map[string]interface{}{
		"file":      name,
		"service":   service,
		"logs":      logging.Redact(content),
		"enabled":   enabled,
		"truncated": truncated,
		"message":   message,
	})
}
func parseIntClamp(s string, lo, hi int) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
		if n > hi {
			return hi
		}
	}
	if n < lo {
		return 0
	}
	return n
}
func tailLogFile(path string, n int) (string, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", false, err
	}
	if !info.Mode().IsRegular() {
		return "", false, os.ErrPermission
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	size := stat.Size()
	if size == 0 {
		return "", false, nil
	}
	// One bounded allocation/read; backwards selection scans each byte once.
	length := min(size, int64(1024*1024))
	buf := make([]byte, length)
	read, err := f.ReadAt(buf, size-length)
	if err != nil && err != io.EOF {
		return "", false, err
	}
	buf = buf[:read]
	buf = bytes.TrimSuffix(buf, []byte{'\n'})
	count, start := 0, 0
	for i := len(buf) - 1; i >= 0; i-- {
		if buf[i] == '\n' {
			count++
			if count == n {
				start = i + 1
				break
			}
		}
	}
	return string(buf[start:]), size > length || start > 0, nil
}
