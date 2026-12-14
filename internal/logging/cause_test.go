package logging

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"

	"github.com/gorilla/websocket"
)

func causeFields(err error) map[string]slog.Value {
	fields := make(map[string]slog.Value)
	for _, attr := range Cause(err).Group() {
		fields[attr.Key] = attr.Value
	}
	return fields
}
func TestCauseRedactsAndTruncatesMessage(t *testing.T) {
	const secret = "registered-secret-for-cause-test"
	RegisterSecrets(secret)
	err := errors.New("backend rejected " + secret + " " + strings.Repeat("错误详情", 100))
	fields := causeFields(Stage("sync", err))
	message := fields["message"].String()
	if len(message) > 240 || len(message) < 230 || !utf8.ValidString(message) {
		t.Fatalf("invalid truncation: %d %q", len(message), message)
	}
	if strings.Contains(message, secret) || !strings.Contains(message, "backend rejected") {
		t.Fatalf("unsafe/unhelpful message %q", message)
	}
	if fields["code"].String() != "unclassified_error" || fields["stage"].String() != "sync" || !strings.Contains(fields["location"].String(), "cause_test.go:") {
		t.Fatal(fields)
	}
}
func TestCausePreservesTypedDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		err   error
		field string
		value int64
	}{
		{HTTPStatusError(503), "http_status", 503},
		{&websocket.CloseError{Code: 1006, Text: "connection lost"}, "ws_close_code", 1006},
	} {
		fields := causeFields(fmt.Errorf("operation failed: %w", tc.err))
		if fields[tc.field].Int64() != tc.value || fields["message"].String() == "" {
			t.Fatal(fields)
		}
	}
	if got := causeFields(syscall.ECONNRESET)["errno"].Uint64(); got != uint64(syscall.ECONNRESET) {
		t.Fatal(got)
	}
}

func TestTruncateResetsRotatingWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	if err := os.Chmod(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	writer, err := NewWriter(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	for name, mode := range map[string]os.FileMode{filepath.Dir(path): 0755, path: 0600} {
		if info, err := os.Stat(name); err != nil || info.Mode().Perm() != mode {
			t.Fatal(name, info, err)
		}
	}
	_, _ = writer.Write([]byte("old record\n"))
	if err := Truncate(context.Background(), path); err != nil {
		t.Fatal(err)
	}
	_, _ = writer.Write([]byte("new record\n"))
	if err := Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "new record\n" {
		t.Fatal(string(data), err)
	}
}

func TestConfigSecretsIgnoresSocksAuthModeAndPreservesCredentialRedaction(t *testing.T) {
	t.Cleanup(func() {
		ConfigSecrets([]byte(`{}`))
		CommitConfigSecrets()
		ConfigSecrets([]byte(`{}`))
		CommitConfigSecrets()
	})
	ConfigSecrets([]byte(`{"inbounds":[{"protocol":"mixed","settings":{"auth":"password","accounts":[{"user":"u","pass":"super-pass-123"}]}}]}`))
	CommitConfigSecrets()
	got := Redact("password=topsecret super-pass-123")
	if strings.Contains(got, "topsecret") || strings.Contains(got, "super-pass-123") || !strings.Contains(got, "password=[redacted]") {
		t.Fatalf("unexpected redaction result: %q", got)
	}
}
