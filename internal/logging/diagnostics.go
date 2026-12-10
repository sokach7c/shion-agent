package logging

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Panic records source locations and caller-supplied, redacted diagnostics.
func Panic(event string, attrs ...any) {
	pcs := make([]uintptr, 24)
	n := runtime.Callers(2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	stack := []string{}
	for {
		f, more := frames.Next()
		stack = append(stack, fmt.Sprintf("%s %s:%d", f.Function, filepath.Base(f.File), f.Line))
		if !more {
			break
		}
	}
	slog.Error("Operation panicked", append(attrs, "event", event, "error_code", "operation_panicked", "stack", stack)...)
}

type operationKey struct{}

var operations atomic.Uint64

func Operation(ctx context.Context) string { id, _ := ctx.Value(operationKey{}).(string); return id }
func WithOperation(ctx context.Context, id string) context.Context {
	if len(id) == 0 || len(id) > 128 || strings.IndexFunc(id, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) >= 0 {
		id = strconv.FormatUint(operations.Add(1), 10)
	}
	return context.WithValue(ctx, operationKey{}, id)
}

type requestWriter struct {
	http.ResponseWriter
	status int
}

func (w *requestWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *requestWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.ResponseWriter.Write(p)
}
func (w *requestWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type flushingRequestWriter struct{ *requestWriter }

func (w flushingRequestWriter) Flush() {
	if w.status == 0 {
		w.status = 200
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}
func Requests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if Operation(ctx) == "" {
			ctx = WithOperation(ctx, "")
		}
		r = r.WithContext(ctx)
		started := time.Now()
		out := &requestWriter{ResponseWriter: w}
		defer func() {
			level := slog.LevelDebug
			if out.status >= 400 {
				level = slog.LevelWarn
			}
			slog.Log(ctx, level, "Authenticated request finished", "event", "request.finish", "operation_id", Operation(ctx), "route", Route(r.URL.Path), "status", out.status, "context_cause", Cause(ctx.Err()), "duration_ms", time.Since(started).Milliseconds())
		}()
		var target http.ResponseWriter = out
		if _, ok := w.(http.Flusher); ok {
			target = flushingRequestWriter{out}
		}
		next.ServeHTTP(target, r)
	})
}
func Route(path string) string {
	for _, p := range []string{"/api/v1/remote/xray/sync", "/api/v1/remote/heartbeat", "/api/v1/remote/disconnect", "/api/v1/remote/probe/", "/api/v1/xray/", "/api/v1/agent/", "/api/v1/logs", "/api/v1/logs/", "/api/v1/operations/", "/api/v1/probe"} {
		if path == p || strings.HasSuffix(p, "/") && strings.HasPrefix(path, p) {
			return strings.TrimSuffix(p, "/")
		}
	}
	return "other"
}

func RecoverHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if Operation(r.Context()) == "" {
			r = r.WithContext(WithOperation(r.Context(), ""))
		}
		defer func() {
			if value := recover(); value != nil {
				if value == http.ErrAbortHandler {
					panic(value)
				}
				Panic("http.panic", "operation_id", Operation(r.Context()), "summary", PanicSummary(value))
				panic(http.ErrAbortHandler)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// Standard-library diagnostics may contain remote values. Record a fixed event
// instead; our recovery middleware captures safe panic locations separately.
type serverWriter struct{ component string }

func (w serverWriter) Write(p []byte) (int, error) {
	Failure("http.server", "stage", w.component, "error_code", "server_internal_error")
	return len(p), nil
}
func ServerLogger(component string) *log.Logger { return log.New(serverWriter{component}, "", 0) }

var _ io.Writer = serverWriter{}

// Label bounds a remotely influenced value used as a log field: only short
// lower-case identifiers are kept verbatim.
func Label(value string) string {
	if labelPattern.MatchString(value) {
		return value
	}
	return "other"
}

var labelPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// PanicSummary redacts before bounding so truncated credentials cannot escape.
func PanicSummary(value any) string {
	text := Redact(fmt.Sprint(value))
	if len(text) > 1024 {
		text = text[:1024] + " [truncated]"
	}
	return text
}
