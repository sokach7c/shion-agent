package logging

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

type logRecord struct {
	action func() error
	result chan error
	data   []byte
	ack    chan struct{}
}

var writersMu sync.Mutex
var writers []*Writer

type priorityWriter struct{ *Writer }

func (w priorityWriter) Write(p []byte) (int, error) { return w.Writer.write(p, true) }

type splitHandler struct{ normal, important slog.Handler }

func (h splitHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.normal.Enabled(ctx, l)
}
func (h splitHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelInfo {
		return h.important.Handle(ctx, r)
	}
	return h.normal.Handle(ctx, r)
}
func (h splitHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return splitHandler{h.normal.WithAttrs(a), h.important.WithAttrs(a)}
}
func (h splitHandler) WithGroup(g string) slog.Handler {
	return splitHandler{h.normal.WithGroup(g), h.important.WithGroup(g)}
}

// Flush waits for records already queued, without closing a live logger.
// This drains the writer; it does not promise power-loss durability.
func Flush(ctx context.Context) error {
	writersMu.Lock()
	snapshot := append([]*Writer(nil), writers...)
	writersMu.Unlock()
	for _, w := range snapshot {
		ack := make(chan struct{})
		w.mu.RLock()
		if w.closed {
			w.mu.RUnlock()
			continue
		}
		select {
		case w.queue <- logRecord{ack: ack}:
			w.mu.RUnlock()
		case <-ctx.Done():
			w.mu.RUnlock()
			return ctx.Err()
		}
		select {
		case <-ack:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (w *Writer) WriteImportant(p []byte) (int, error) { return w.write(p, true) }

// Truncate serializes a reset with queued writes and resets lumberjack's cached
// size by closing its descriptor before truncating. The next write reopens it.
func Truncate(ctx context.Context, path string) error {
	writersMu.Lock()
	snapshot := append([]*Writer(nil), writers...)
	writersMu.Unlock()
	for _, w := range snapshot {
		if filepath.Clean(w.file.Filename) != filepath.Clean(path) {
			continue
		}
		w.mu.RLock()
		if w.closed {
			w.mu.RUnlock()
			continue
		}
		result := make(chan error, 1)
		action := func() error {
			if err := w.file.Close(); err != nil {
				return err
			}
			return os.Truncate(path, 0)
		}
		select {
		case w.queue <- logRecord{action: action, result: result}:
			w.mu.RUnlock()
		case <-ctx.Done():
			w.mu.RUnlock()
			return ctx.Err()
		}
		select {
		case err := <-result:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return os.Truncate(path, 0)
}
