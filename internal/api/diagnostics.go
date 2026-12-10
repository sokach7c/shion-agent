package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/sokach7c/shion-agent/internal/httpapi"
)

type diagnosticResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *diagnosticResponse) Header() http.Header  { return w.header }
func (w *diagnosticResponse) WriteHeader(code int) { w.status = code }
func (w *diagnosticResponse) Write(data []byte) (int, error) {
	if w.body.Len()+len(data) > 2*1024*1024 {
		return 0, fmt.Errorf("response too large")
	}
	return w.body.Write(data)
}

// Diagnostics serves log requests delivered as controller commands by the
// authenticated Xray sync worker, through the same handlers as the log routes.
func (h *Handler) Diagnostics(ctx context.Context, service string, lines int, action, name string) (json.RawMessage, error) {
	method, path, serve := http.MethodGet, httpapi.PathLog, h.HandleLogs
	var body []byte
	if service == "files" {
		path, serve = httpapi.PathLogFiles, h.HandleLogFiles
		if action != "" {
			method, path, serve = http.MethodPost, httpapi.PathLogCleanup, h.handleLogFilesAction
			body, _ = json.Marshal(map[string]string{"action": action, "name": name})
		}
	}
	query := url.Values{"service": {service}, "lines": {strconv.Itoa(lines)}, "name": {name}}
	req, err := http.NewRequestWithContext(ctx, method, path+"?"+query.Encode(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	out := &diagnosticResponse{header: make(http.Header), status: http.StatusOK}
	serve(out, req)
	if out.status != http.StatusOK {
		return nil, fmt.Errorf("diagnostic request failed")
	}
	return json.RawMessage(out.body.Bytes()), nil
}
