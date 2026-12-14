// Package logging owns bounded, redacted, rotating diagnostic output.
package logging

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/natefinch/lumberjack.v2"
)

var credentials = regexp.MustCompile(`(?i)\b(authorization|bearer|token|password|passwd|secret|private[_-]?key|auth)["']?\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s,;]+)`)
var bearer = regexp.MustCompile(`(?i)\bbearer\s+[^\s,;"']+`)
var urls = regexp.MustCompile(`(?i)(https?|wss?|socks5?|vless|vmess|trojan|ss)://[^\s"<>]+`)
var pem = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----`)
var secretsMu sync.RWMutex
var secrets = map[string]bool{}
var activeSecrets = map[string]bool{}
var previousSecrets = map[string]bool{}
var candidateSecrets = map[string]bool{}
var redactions *strings.Replacer // immutable snapshot, replaced under secretsMu

func rebuildRedactions() {
	unique := map[string]bool{}
	for _, values := range []map[string]bool{secrets, activeSecrets, previousSecrets, candidateSecrets} {
		for secret := range values {
			unique[secret] = true
			escaped := strconv.Quote(secret)
			unique[escaped[1:len(escaped)-1]] = true
		}
	}
	patterns := make([]string, 0, len(unique))
	for value := range unique {
		patterns = append(patterns, value)
	}
	sort.Slice(patterns, func(i, j int) bool { return len(patterns[i]) > len(patterns[j]) })
	pairs := make([]string, 0, 2*len(patterns))
	for _, pattern := range patterns {
		pairs = append(pairs, pattern, "[redacted]")
	}
	redactions = strings.NewReplacer(pairs...)
}

func RegisterSecrets(values ...string) {
	secretsMu.Lock()
	defer secretsMu.Unlock()
	for _, v := range values {
		if len(v) >= 4 {
			secrets[v] = true
		}
	}
	rebuildRedactions()
}
func ConfigSecrets(data []byte) {
	var document any
	if json.Unmarshal(data, &document) != nil {
		return
	}
	found := map[string]bool{}
	var visit func(any)
	visit = func(v any) {
		switch node := v.(type) {
		case map[string]any:
			for k, v := range node {
				key := strings.ToLower(k)
				if key == "id" || key == "password" || key == "privatekey" || key == "secretkey" || key == "auth" || key == "secret" || key == "pass" {
					if text, ok := v.(string); ok {
						if len(text) >= 4 && !(key == "auth" && (strings.EqualFold(text, "password") || strings.EqualFold(text, "noauth"))) {
							found[text] = true
						}
					}
				}
				visit(v)
			}
		case []any:
			for _, v := range node {
				visit(v)
			}
		}
	}
	visit(document)
	secretsMu.Lock()
	candidateSecrets = found
	rebuildRedactions()
	secretsMu.Unlock()
}
func CommitConfigSecrets() {
	secretsMu.Lock()
	previousSecrets = activeSecrets
	activeSecrets = candidateSecrets
	rebuildRedactions()
	secretsMu.Unlock()
}
func Redact(value string) string {
	value = pem.ReplaceAllString(value, "[private key redacted]")
	value = urls.ReplaceAllString(value, "[URL redacted]")
	value = bearer.ReplaceAllString(value, "Bearer [redacted]")
	value = credentials.ReplaceAllString(value, "$1=[redacted]")
	secretsMu.RLock()
	registered := redactions
	secretsMu.RUnlock()
	if registered != nil {
		value = registered.Replace(value)
	}
	return value
}

type Writer struct {
	mu      sync.RWMutex
	closed  bool
	queue   chan logRecord
	done    chan struct{}
	file    *lumberjack.Logger
	console bool
	dropped atomic.Uint64
}

func NewWriter(path string, console bool) (*Writer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, os.ErrPermission
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	err = f.Chmod(0600)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	w := &Writer{queue: make(chan logRecord, 512), done: make(chan struct{}), file: &lumberjack.Logger{Filename: path, MaxSize: 50, MaxBackups: 1}, console: console}
	go func() {
		defer close(w.done)
		var storageWarning time.Time
		var writeFailures uint64
		write := func(data []byte) {
			if _, err := w.file.Write(data); err != nil {
				writeFailures++
				if time.Since(storageWarning) >= time.Minute {
					// Never recurse into slog when its own sink is failing.
					_, _ = os.Stderr.Write([]byte("time=" + time.Now().UTC().Format(time.RFC3339Nano) + " level=ERROR event=logs.storage source=" + strconv.Quote(filepath.Base(path)) + " error_code=" + causeCode(err) + " failed_records=" + strconv.FormatUint(writeFailures, 10) + "\n"))
					storageWarning = time.Now()
				}
			} else if writeFailures > 0 {
				_, _ = os.Stderr.Write([]byte("time=" + time.Now().UTC().Format(time.RFC3339Nano) + " level=INFO event=logs.storage_recovered source=" + strconv.Quote(filepath.Base(path)) + " lost_records=" + strconv.FormatUint(writeFailures, 10) + "\n"))
				writeFailures = 0
				storageWarning = time.Time{}
			}
			if w.console {
				_, _ = os.Stdout.Write(data)
			}
		}
		reportDropped := func() {
			if n := w.dropped.Swap(0); n > 0 {
				write([]byte("time=" + time.Now().UTC().Format(time.RFC3339Nano) + " level=WARN event=logs.overflow source=" + strconv.Quote(filepath.Base(path)) + " dropped=" + strconv.FormatUint(n, 10) + "\n"))
			}
		}
		for record := range w.queue {
			if record.action != nil {
				record.result <- record.action()
			}
			reportDropped()
			if record.data != nil {
				write(record.data)
			}
			if record.ack != nil {
				close(record.ack)
			}
		}
		reportDropped()
	}()
	writersMu.Lock()
	writers = append(writers, w)
	writersMu.Unlock()
	return w, nil
}
func (w *Writer) Write(data []byte) (int, error) { return w.write(data, false) }
func (w *Writer) write(data []byte, important bool) (int, error) {
	n := len(data)
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return n, io.ErrClosedPipe
	}
	if w.DropIfFull(important) {
		return n, nil
	}
	safe := []byte(Redact(string(data)))
	// Redact before truncating so a cut credential or PEM block cannot escape.
	if len(safe) > 32768 {
		const suffix = " [truncated]\n"
		safe = append(safe[:32768-len(suffix)], suffix...)
	}
	select {
	case w.queue <- logRecord{data: safe}:
	default:
		w.dropped.Add(1)
	}
	return n, nil
}

// Reserve queue space for errors. The writer aggregates overflow off the caller's path.
func (w *Writer) DropIfFull(important bool) bool {
	limit := cap(w.queue)
	if !important {
		limit -= 64
	}
	if len(w.queue) < limit {
		return false
	}
	w.dropped.Add(1)
	return true
}
func (w *Writer) Close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
	}
	w.mu.Unlock()
	<-w.done
	writersMu.Lock()
	for i, writer := range writers {
		if writer == w {
			writers = append(writers[:i], writers[i+1:]...)
			break
		}
	}
	writersMu.Unlock()
	return w.file.Close()
}
func Setup(path, level string) (io.Closer, error) {
	writer, err := NewWriter(path, true)
	if err != nil {
		return nil, err
	}
	levels := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}
	options := &slog.HandlerOptions{Level: levels[level], ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			a.Value = slog.TimeValue(a.Value.Time().UTC())
		}
		return a
	}}
	slog.SetDefault(slog.New(splitHandler{normal: slog.NewTextHandler(writer, options), important: slog.NewTextHandler(priorityWriter{writer}, options)}).With("process_id", fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())))
	return writer, nil
}

var failuresMu sync.Mutex
var failures = map[string]struct {
	at    time.Time
	since time.Time
	count int
	attrs []any
}{}

// event and attribute keys must be code-owned and bounded, never remote IDs.
// Callers supply Cause(err), safe counters and fixed phase/reason codes only.
func Failure(event string, attrs ...any) {
	failuresMu.Lock()
	defer failuresMu.Unlock()
	entry := failures[event]
	now := time.Now()
	if entry.since.IsZero() {
		entry.since = now
	}
	entry.count++
	entry.attrs = append([]any(nil), attrs...)
	fields := append([]any{"event", event, "attempts", entry.count, "failure_duration_ms", now.Sub(entry.since).Milliseconds()}, attrs...)
	// A persistent failure warns at most once a minute; repeats stay at debug level.
	if now.Sub(entry.at) >= time.Minute {
		slog.Warn("Operation unavailable", fields...)
		entry.at = now
	} else {
		slog.Debug("Operation attempt failed", fields...)
	}
	failures[event] = entry
}
func Recovered(event string) {
	failuresMu.Lock()
	defer failuresMu.Unlock()
	if e, ok := failures[event]; ok {
		slog.Info("Operation recovered", "event", event, "attempts", e.count, "failure_duration_ms", time.Since(e.since).Milliseconds(), slog.Group("last_failure", e.attrs...))
		delete(failures, event)
	}
}
