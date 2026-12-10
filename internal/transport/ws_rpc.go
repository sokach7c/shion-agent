package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/httpapi"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/version"
)

type WSRPCCallPayload struct {
	RequestID string          `json:"request_id"`
	Method    string          `json:"method"`
	Path      string          `json:"path"`
	Query     string          `json:"query,omitempty"`
	Body      json.RawMessage `json:"body,omitempty"`
	TimeoutMs int             `json:"timeout_ms,omitempty"`
	Stream    bool            `json:"stream,omitempty"`
}

type WSRPCReplyPayload struct {
	RequestID string          `json:"request_id"`
	Status    int             `json:"status"`
	Body      json.RawMessage `json:"body,omitempty"`
	Error     string          `json:"-"`
}

// HTTP and WS execute the same handlers and authorization. No network-supplied
// bypass header can turn a public HTTP request into an authenticated RPC.
func (c *Client) handleRPCCall(parent context.Context, p *peer, call WSRPCCallPayload) {
	parent = logging.WithOperation(parent, call.RequestID)
	started := time.Now()
	defer func() {
		slog.Debug("RPC handler finished", "event", "rpc.finish", "operation_id", logging.Operation(parent), "duration_ms", time.Since(started).Milliseconds())
	}()
	reply := WSRPCReplyPayload{RequestID: call.RequestID, Status: http.StatusBadRequest}
	defer func() {
		if recovered := recover(); recovered != nil {
			logging.Panic("rpc.panic", "operation_id", logging.Operation(parent), "summary", logging.PanicSummary(recovered))
			reply.Status, reply.Error = http.StatusInternalServerError, "Agent handler failed"
		}
		if reply.Status >= 400 && len(reply.Body) == 0 {
			message := reply.Error
			if message == "" {
				message = http.StatusText(reply.Status)
			}
			reply.Body, _ = json.Marshal(map[string]string{"code": httpapi.ErrorCode(reply.Status), "error": message})
		}
		if err := p.send("rpc_reply", reply); err != nil {
			slog.Warn("RPC reply delivery failed; remote receipt unknown", "event", "rpc.reply", "operation_id", logging.Operation(parent), "status", reply.Status, "cause", logging.Cause(err))
		}
	}()
	if c.rpc == nil {
		reply.Status = http.StatusServiceUnavailable
		return
	}
	if len(call.RequestID) == 0 || len(call.RequestID) > 128 || !strings.HasPrefix(call.Path, "/api/v1/") || (call.Method != http.MethodGet && call.Method != http.MethodPost) {
		reply.Error = "Invalid RPC request"
		return
	}
	timeout := 30 * time.Second
	if call.Stream || strings.HasPrefix(call.Path, "/api/v1/operations/") {
		timeout = 6 * time.Minute
	}
	if call.TimeoutMs > 0 {
		// Honor the controller's operation deadline in both transport modes,
		// while bounding authenticated RPC work to the lifecycle maximum.
		timeout = time.Duration(min(call.TimeoutMs, int(6*time.Minute/time.Millisecond))) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	u := &url.URL{Path: call.Path, RawQuery: call.Query}
	req, err := http.NewRequestWithContext(ctx, call.Method, u.String(), bytes.NewReader(call.Body))
	if err != nil {
		reply.Error = "Invalid RPC request"
		return
	}
	req.Header.Set("User-Agent", version.UserAgent)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "ws-rpc"
	req = Authorize(req)
	w := &rpcWriter{headers: make(http.Header), ctx: ctx, status: http.StatusOK}
	if call.Stream {
		w.stream = func(data []byte) error {
			return p.send("rpc_stream_data", map[string]string{"request_id": call.RequestID, "data": string(data)})
		}
	}
	var writer http.ResponseWriter = w
	if !call.Stream {
		// Hide Flush for ordinary RPC; streaming lifecycle operations must be
		// explicitly requested as streams before they can execute.
		writer = struct{ http.ResponseWriter }{w}
	}
	logging.Requests(c.rpc).ServeHTTP(writer, req)
	w.Flush()
	if ctx.Err() != nil {
		slog.Warn("RPC execution context ended", "event", "rpc.response", "operation_id", logging.Operation(parent), "cause", logging.Cause(ctx.Err()))
		reply.Status, reply.Error = http.StatusGatewayTimeout, "Agent handler deadline exceeded"
		return
	}
	if w.err != nil {
		slog.Warn("RPC response delivery failed", "event", "rpc.response", "operation_id", logging.Operation(parent), "cause", logging.Cause(w.err))
		reply.Status, reply.Error = http.StatusBadGateway, "Agent response unavailable"
		return
	}
	reply.Status = w.status
	if !call.Stream {
		if w.body.Len() > 0 && !json.Valid(w.body.Bytes()) {
			slog.Warn("RPC response cannot be encoded", "event", "rpc.response", "operation_id", logging.Operation(parent), "error_code", "invalid_json_response")
			reply.Status, reply.Error = http.StatusBadGateway, "Agent returned a non-JSON response"
			return
		}
		reply.Body = append(json.RawMessage(nil), w.body.Bytes()...)
	}
}

type rpcWriter struct {
	headers     http.Header
	body        bytes.Buffer
	status      int
	wroteHeader bool
	ctx         context.Context
	stream      func([]byte) error
	err         error
	total       int
}

func (w *rpcWriter) Header() http.Header { return w.headers }
func (w *rpcWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status, w.wroteHeader = code, true
	}
}
func (w *rpcWriter) Write(data []byte) (int, error) {
	if w.ctx.Err() != nil {
		return 0, w.ctx.Err()
	}
	if w.err != nil {
		return 0, w.err
	}
	if w.total+len(data) > MaxMessageSize {
		w.err = fmt.Errorf("RPC response too large")
		return 0, w.err
	}
	w.WriteHeader(http.StatusOK)
	w.total += len(data)
	return w.body.Write(data)
}
func (w *rpcWriter) Flush() {
	if w.stream == nil || w.body.Len() == 0 || w.err != nil {
		return
	}
	if w.ctx.Err() != nil {
		w.err = w.ctx.Err()
		return
	}
	w.err = w.stream(w.body.Bytes())
	w.body.Reset()
}
