package logging

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unicode/utf8"

	"github.com/gorilla/websocket"
)

type stageError struct {
	stage    string
	err      error
	location string
}

func (e *stageError) Error() string { return e.err.Error() }
func (e *stageError) Unwrap() error { return e.err }

// Stage carries a code-owned phase, never a URL, command or remote message.
func Stage(stage string, err error) error {
	if err == nil {
		return nil
	}
	_, file, line, _ := runtime.Caller(1)
	return &stageError{stage: stage, err: err, location: fmt.Sprintf("%s:%d", filepath.Base(file), line)}
}

type HTTPStatusError int

func (e HTTPStatusError) HTTPStatusCode() int { return int(e) }

func (e HTTPStatusError) Error() string { return fmt.Sprintf("HTTP status %d", int(e)) }

// Cause retains typed diagnostics and a bounded, redacted explanation.
func Cause(err error) slog.Value {
	if err == nil {
		return slog.GroupValue(slog.String("code", "none"))
	}
	attrs := []slog.Attr{slog.String("code", causeCode(err)), slog.String("type", fmt.Sprintf("%T", err)), slog.String("message", causeMessage(err))}
	var phase *stageError
	if errors.As(err, &phase) {
		attrs = append(attrs, slog.String("stage", phase.stage), slog.String("location", phase.location))
	}
	var status interface{ HTTPStatusCode() int }
	if errors.As(err, &status) {
		attrs = append(attrs, slog.Int("http_status", status.HTTPStatusCode()))
	}
	var closed *websocket.CloseError
	if errors.As(err, &closed) {
		attrs = append(attrs, slog.Int("ws_close_code", closed.Code))
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		attrs = append(attrs, slog.Int("exit_code", exit.ExitCode()))
	}
	var sqliteErr interface{ Code() int }
	if errors.As(err, &sqliteErr) {
		attrs = append(attrs, slog.Int("sqlite_code", sqliteErr.Code()))
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		attrs = append(attrs, slog.Uint64("errno", uint64(errno)))
	}
	var pathError *os.PathError
	if errors.As(err, &pathError) {
		// Only fixed asset names are safe: arbitrary paths can contain credentials.
		file := "referenced_file"
		switch filepath.Base(pathError.Path) {
		case "geoip.dat":
			file = "geoip.dat"
		case "geosite.dat", "state.json", "usage.db", "warp.json", "config.yml", "fake-site.json", "shion-agent.log", "xray-error.log", "xray-access.log":
			file = filepath.Base(pathError.Path)
		}
		attrs = append(attrs, slog.String("file", file))
	}
	var syntax *json.SyntaxError
	if errors.As(err, &syntax) {
		attrs = append(attrs, slog.Int64("json_offset", syntax.Offset))
	}
	var mismatch *json.UnmarshalTypeError
	if errors.As(err, &mismatch) {
		attrs = append(attrs, slog.Int64("json_offset", mismatch.Offset))
		if mismatch.Type != nil {
			attrs = append(attrs, slog.String("expected_type", mismatch.Type.String()))
		}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		attrs = append(attrs, slog.Bool("dns_not_found", dns.IsNotFound), slog.Bool("dns_timeout", dns.IsTimeout))
	}
	var network *net.OpError
	if errors.As(err, &network) {
		switch network.Op {
		case "dial", "read", "write", "listen", "accept":
			attrs = append(attrs, slog.String("network_operation", network.Op))
		}
	}
	var cert x509.CertificateInvalidError
	if errors.As(err, &cert) {
		attrs = append(attrs, slog.Int("certificate_reason", int(cert.Reason)))
	}
	attrs = append(attrs, slog.Any("chain", errorChain(err)))
	return slog.GroupValue(attrs...)
}

// Result keeps successful user operations at INFO and failures visible at WARN.
func Result(ctx context.Context, message string, err error, attrs ...any) {
	level := slog.LevelInfo
	if err != nil {
		level = slog.LevelWarn
	}
	slog.Log(ctx, level, message, append(attrs, "success", err == nil, "cause", Cause(err))...)
}

func causeCode(err error) string {
	for _, item := range []struct {
		err  error
		code string
	}{
		{context.Canceled, "cancelled"}, {context.DeadlineExceeded, "deadline_exceeded"},
		{os.ErrPermission, "permission_denied"}, {os.ErrNotExist, "file_missing"},
		{syscall.ENOSPC, "disk_full"}, {syscall.EROFS, "read_only_filesystem"},
		{syscall.EIO, "io_error"}, {syscall.EMFILE, "open_files_limit"},
		{syscall.EADDRINUSE, "address_in_use"}, {syscall.ECONNREFUSED, "connection_refused"},
		{syscall.ECONNRESET, "connection_reset"}, {syscall.ENETUNREACH, "network_unreachable"},
		{syscall.EHOSTUNREACH, "host_unreachable"}, {net.ErrClosed, "connection_closed"},
		{io.ErrUnexpectedEOF, "unexpected_eof"}, {io.EOF, "eof"},
	} {
		if errors.Is(err, item.err) {
			return item.code
		}
	}
	// Prefer stable SQLite result codes to driver-specific text.
	var sqliteErr interface{ Code() int }
	if errors.As(err, &sqliteErr) {
		switch sqliteErr.Code() & 0xff {
		case 5, 6:
			return "sqlite_busy"
		case 8:
			return "sqlite_read_only"
		case 10:
			return "sqlite_io_error"
		case 11, 26:
			return "sqlite_corrupt"
		case 13:
			return "sqlite_disk_full"
		case 14:
			return "sqlite_cannot_open"
		case 19:
			return "sqlite_constraint"
		default:
			return "sqlite_error"
		}
	}
	var dns *net.DNSError
	var netErr net.Error
	var unknownCA x509.UnknownAuthorityError
	var cert x509.CertificateInvalidError
	var host x509.HostnameError
	var syntax *json.SyntaxError
	var mismatch *json.UnmarshalTypeError
	var status interface{ HTTPStatusCode() int }
	var closed *websocket.CloseError
	var exit *exec.ExitError
	switch {
	case errors.As(err, &dns):
		return "dns_failed"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &unknownCA):
		return "tls_untrusted_certificate"
	case errors.As(err, &cert):
		return "tls_invalid_certificate"
	case errors.As(err, &host):
		return "tls_hostname_mismatch"
	case errors.As(err, &syntax):
		return "invalid_json"
	case errors.As(err, &mismatch):
		return "invalid_json_type"
	case errors.As(err, &status):
		return "http_status"
	case errors.As(err, &closed):
		return "websocket_closed"
	case errors.As(err, &exit):
		return "process_exit"
	}
	return "unclassified_error"
}

func causeMessage(err error) string {
	message := Redact(err.Error())
	if len(message) > 240 {
		message = message[:240]
		for !utf8.ValidString(message) {
			message = message[:len(message)-1]
		}
	}
	return message
}

// Bound joined/wrapped error traversal. Never serialize Error(), paths or payloads.
func errorChain(err error) []map[string]any {
	result := []map[string]any{}
	var visit func(error, int, int)
	visit = func(e error, depth, parent int) {
		if e == nil || depth >= 8 || len(result) >= 16 {
			return
		}
		index := len(result)
		item := map[string]any{"parent": parent, "depth": depth, "type": fmt.Sprintf("%T", e), "code": causeCode(e)}
		if phase, ok := e.(*stageError); ok {
			item["stage"], item["location"] = phase.stage, phase.location
		}
		result = append(result, item)
		if joined, ok := e.(interface{ Unwrap() []error }); ok {
			for _, child := range joined.Unwrap() {
				visit(child, depth+1, index)
			}
		} else {
			visit(errors.Unwrap(e), depth+1, index)
		}
	}
	visit(err, 0, -1)
	return result
}
