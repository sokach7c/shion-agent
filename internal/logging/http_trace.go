package logging

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http/httptrace"
	"sync"
	"time"
)

// HTTPTrace carries only connection metadata, never addresses, headers or URLs.
type HTTPTrace struct {
	mu                                  sync.Mutex
	stage                               string
	reused, wasIdle, written, firstByte bool
	idle                                time.Duration
	started                             time.Time
}

func TraceHTTP(ctx context.Context) (context.Context, *HTTPTrace) {
	t := &HTTPTrace{stage: "get_connection", started: time.Now()}
	set := func(stage string) { t.mu.Lock(); t.stage = stage; t.mu.Unlock() }
	trace := &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { set("dns") },
		ConnectStart:      func(string, string) { set("connect") },
		TLSHandshakeStart: func() { set("tls_handshake") },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				set("write_request")
			}
		},
		GotConn: func(i httptrace.GotConnInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.stage = "write_request"
			t.reused = i.Reused
			t.wasIdle = i.WasIdle
			t.idle = i.IdleTime
		},
		WroteRequest: func(i httptrace.WroteRequestInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.written = i.Err == nil
			if i.Err == nil {
				t.stage = "wait_response_headers"
			}
		},
		GotFirstResponseByte: func() { t.mu.Lock(); defer t.mu.Unlock(); t.firstByte = true; t.stage = "read_response_headers" },
	}
	return httptrace.WithClientTrace(ctx, trace), t
}
func (t *HTTPTrace) Failed(err error) (error, slog.Value) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Stage(t.stage, err), slog.GroupValue(slog.Bool("reused", t.reused), slog.Bool("was_idle", t.wasIdle), slog.Int64("idle_ms", t.idle.Milliseconds()), slog.Bool("request_written", t.written), slog.Bool("response_started", t.firstByte), slog.Int64("duration_ms", time.Since(t.started).Milliseconds()))
}
