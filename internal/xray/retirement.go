package xray

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
)

// RetirePublication fences late deliveries without changing the running core,
// cached configuration, manual stop, grants or ledger. The watermark is durable
// and survives a later start/stop/restart or authorization confirmation.
func (m *Manager) RetirePublication(ctx context.Context, id string) (Status, error) {
	defer m.syncGeodataDemand()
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
	previous := m.state
	retired, _ := revision(previous.Retired)
	if target > retired {
		m.state.Retired = id
		retired = target
	}
	if pending := m.state.Pending; pending != nil {
		pendingID, _ := revision(pending.Revision)
		if pendingID <= retired && m.state.PendingStage != "failed" {
			m.state.Pending, m.state.PendingStage, m.state.PendingSince = nil, "retired", time.Time{}
		}
	}
	// Always persist, including retry after a previous ambiguous disk failure.
	if err := m.save(); err != nil {
		m.state = previous
		return m.status(), logging.Stage("retire_publication", err)
	}
	if m.notice != nil {
		queued, _ := revision(m.notice.Revision)
		if queued <= retired {
			m.notice = nil
		}
	}
	slog.Info("Publication retirement persisted", "event", "xray.retire", "revision", id, "retired_revision", m.state.Retired, "applied_revision", m.applied)
	return m.status(), nil
}
