package xray

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/sokach7c/shion-agent/internal/logging"
)

// RetirePublication fences late deliveries without changing the running core,
// cached configuration, manual stop, grants or ledger. The watermark is durable
// and survives a later start/stop/restart or authorization confirmation.
func (m *Manager) RetirePublication(ctx context.Context, id string) (Status, error) {
	target, err := revision(id)
	if err != nil {
		return Status{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return m.status(), err
	}
	if m.closing {
		return m.status(), fmt.Errorf("shutting down")
	}
	previous := m.state.Retired
	retired, _ := revision(previous)
	if target > retired {
		m.state.Retired = id
	}
	// Always persist, including retry after a previous ambiguous disk failure.
	if err := m.save(); err != nil {
		m.state.Retired = previous
		return m.status(), logging.Stage("retire_publication", err)
	}
	slog.Info("Publication retirement persisted", "event", "xray.retire", "revision", id, "retired_revision", m.state.Retired, "applied_revision", m.applied)
	return m.status(), nil
}
