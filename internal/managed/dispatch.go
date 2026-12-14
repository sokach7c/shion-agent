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

// Dispatch returns the live result in the same RPC except for certificate jobs.
func (s *Service) Dispatch(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	op, err := s.parse(raw)
	if err != nil {
		return nil, requestError{err}
	}
	if !op.mutating && !op.receipt {
		return s.execute(ctx, op)
	}
	s.jobsMu.Lock()
	if op.mutating && (s.closing || s.deps.Gate == nil || s.deps.Root == nil || s.deps.Root.Err() != nil) {
		s.jobsMu.Unlock()
		return nil, fmt.Errorf("maintenance unavailable")
	}
	if op.mutating && op.kind != "certificate" {
		s.work.Add(1)
		s.jobsMu.Unlock()
		defer s.work.Done()
		release, err := s.deps.Gate.Acquire()
		if err != nil {
			return nil, err
		}
		defer release()
		return s.execute(ctx, op)
	}
	if existing := s.jobs[op.id]; existing != nil {
		if op.mutating && existing.digest != op.digest {
			s.jobsMu.Unlock()
			return nil, fmt.Errorf("operation conflict")
		}
		result := existing.result
		if result != nil {
			delete(s.jobs, op.id)
		}
		s.jobsMu.Unlock()
		if result != nil {
			return result, nil
		}
		return running()
	}
	if !op.mutating {
		s.jobsMu.Unlock()
		return s.execute(ctx, op)
	}
	defer s.jobsMu.Unlock()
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
	s.jobs[op.id] = entry
	s.work.Add(1)
	if err := s.deps.Gate.Begin(func() { s.runJob(op, entry) }); err != nil {
		delete(s.jobs, op.id)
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
