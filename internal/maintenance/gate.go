// Package maintenance serializes Agent maintenance operations and the restart
// that may follow an upgrade or controller migration.
package maintenance

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrBusy           = errors.New("maintenance in progress")
	ErrRestartPending = errors.New("restart pending")
)

// Gate admits one maintenance operation at a time. Once a restart has been
// requested no further operation is admitted until the process restarts.
type Gate struct {
	mu             sync.Mutex
	restartPending atomic.Bool
}

// TryLock takes the gate without checking for a pending restart; callers that
// must answer idempotent retries after a committed restart use it directly.
func (g *Gate) TryLock() bool { return g.mu.TryLock() }
func (g *Gate) Unlock()       { g.mu.Unlock() }

// Acquire takes the gate for a new operation and returns its release function.
func (g *Gate) Acquire() (func(), error) {
	if !g.mu.TryLock() {
		return nil, ErrBusy
	}
	if g.restartPending.Load() {
		g.mu.Unlock()
		return nil, ErrRestartPending
	}
	return g.mu.Unlock, nil
}

// AcquireWait tolerates brief contention without leaving a blocked goroutine behind.
func (g *Gate) AcquireWait(ctx context.Context, timeout time.Duration) (func(), error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	retry := time.NewTicker(50 * time.Millisecond)
	defer retry.Stop()
	for {
		if g.RestartPending() {
			return nil, ErrRestartPending
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if release, err := g.Acquire(); err != ErrBusy {
			return release, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, ErrBusy
		case <-retry.C:
		}
	}
}

// Run executes fn synchronously while holding the gate.
func (g *Gate) Run(fn func() error) error {
	release, err := g.Acquire()
	if err != nil {
		return err
	}
	defer release()
	return fn()
}

// Begin starts fn in the background; the gate is held until fn returns.
func (g *Gate) Begin(fn func()) error {
	release, err := g.Acquire()
	if err != nil {
		return err
	}
	go func() {
		defer release()
		fn()
	}()
	return nil
}

// RequestRestart is called while holding the gate, after the change that
// requires a restart has been committed.
func (g *Gate) RequestRestart()      { g.restartPending.Store(true) }
func (g *Gate) RestartPending() bool { return g.restartPending.Load() }
