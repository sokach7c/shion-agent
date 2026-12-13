package managed

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
)

type requestError struct{ error }

const maxJobs = 64

type job struct {
	digest [32]byte
	result json.RawMessage
}

// unconfirmed is the receipt of an operation whose outcome is unknown.
var unconfirmed = json.RawMessage(`{"status":"unknown","error_code":"operation_unconfirmed"}`)

func isFailureReceipt(raw json.RawMessage) bool {
	var body struct {
		Status string `json:"status"`
	}
	return json.Unmarshal(raw, &body) == nil && (body.Status == "failed" || body.Status == "unknown")
}

// Dispatch acknowledges long operations quickly; durable receipts remain authoritative.
// Only running and unread finished jobs are held in memory.
func (s *Service) Dispatch(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	op, err := s.parse(raw)
	if err != nil {
		return nil, requestError{err}
	}
	if !op.mutating && !op.receipt {
		return s.execute(ctx, op)
	}
	s.jobsMu.Lock()
	if existing := s.jobs[op.key]; existing != nil {
		if op.mutating && existing.digest != op.digest {
			s.jobsMu.Unlock()
			return nil, fmt.Errorf("operation conflict")
		}
		result := existing.result
		if result != nil {
			delete(s.jobs, op.key)
		}
		s.jobsMu.Unlock()
		if result != nil {
			if (op.liveReceipt || op.kind == "fake_site" && op.mutating) && !isFailureReceipt(result) {
				return s.execute(ctx, op)
			}
			return result, nil
		}
		return running()
	}
	if !op.mutating {
		s.jobsMu.Unlock()
		return s.execute(ctx, op)
	}
	defer s.jobsMu.Unlock()
	if s.closing || s.deps.Gate == nil || s.deps.Root == nil || s.deps.Root.Err() != nil {
		return nil, fmt.Errorf("maintenance unavailable")
	}
	if len(s.jobs) >= maxJobs {
		for key, entry := range s.jobs {
			if entry.result != nil {
				delete(s.jobs, key)
			}
		}
		if len(s.jobs) >= maxJobs {
			return nil, fmt.Errorf("operation capacity reached")
		}
	}
	entry := &job{digest: op.digest}
	s.jobs[op.key] = entry
	s.work.Add(1)
	if err := s.deps.Gate.Begin(func() { s.runJob(op, entry) }); err != nil {
		delete(s.jobs, op.key)
		s.work.Done()
		return nil, err
	}
	return running()
}

func (s *Service) runJob(op operation, entry *job) {
	defer s.work.Done()
	started := time.Now()
	attrs := []any{"event", "managed.finish", "kind", op.kind, "action", logging.Label(op.action), "operation_id", op.id}
	result := unconfirmed
	defer func() {
		if recovered := recover(); recovered != nil {
			logging.Panic("managed.panic", append(attrs, "summary", logging.PanicSummary(recovered))...)
			result = unconfirmed
		}
		s.jobsMu.Lock()
		entry.result = result
		s.jobsMu.Unlock()
	}()
	slog.Info("Managed operation started", "event", "managed.start", "kind", op.kind, "action", logging.Label(op.action), "operation_id", op.id)
	output, err := s.execute(s.deps.Root, op)
	attrs = append(attrs, "duration_ms", time.Since(started).Milliseconds())
	if err != nil {
		slog.Warn("Managed operation outcome unconfirmed", append(attrs, "cause", logging.Cause(err))...)
		return
	}
	result = output
	slog.Info("Managed operation finished", attrs...)
}

func running() (json.RawMessage, error) { return json.RawMessage(`{"status":"running"}`), nil }

func (s *Service) Wait() {
	s.jobsMu.Lock()
	s.closing = true
	s.jobsMu.Unlock()
	if s.Tools != nil {
		s.Tools.Wait()
	}
	s.work.Wait()
}
