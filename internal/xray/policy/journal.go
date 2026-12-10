package policy

import (
	"fmt"
	"log/slog"
	"maps"
	"strconv"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
)

// batch is one durable ledger transaction: changed records plus ledger metadata.
type batch struct {
	Traffic          TrafficDays
	Generation       string
	Sequence         uint64
	Records          map[string]Usage
	RecoveryID       string
	RecoveryDigest   string
	RecoveredStopped bool
}

func (m *PolicyManager) runWriter() {
	defer close(m.done)
	defer func() {
		if m.store != nil {
			if err := m.store.close(); err != nil {
				slog.Error("Usage database close failed", "event", "billing.storage", "stage", "close", "cause", logging.Cause(err))
			}
		}
	}()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	lastCheckpoint := time.Now()
	for {
		closing := false
		select {
		case <-m.stop:
			closing = true
		case <-ticker.C:
		}
		if !m.fault.Load() {
			if err := m.flush(time.Since(lastCheckpoint) >= 5*time.Minute); err != nil {
				m.fault.Store(true)
				slog.Error("Usage persistence failed; managed traffic blocked", "event", "billing.storage", "stage", "flush", "cause", logging.Cause(err), "closing", closing)
				m.mu.RLock()
				for _, a := range m.accounts {
					a.mu.Lock()
					a.revoke()
					a.mu.Unlock()
				}
				m.mu.RUnlock()
			} else if time.Since(lastCheckpoint) >= 5*time.Minute {
				lastCheckpoint = time.Now()
			}
		}
		if closing {
			return
		}
	}
}
func (m *PolicyManager) flush(checkpoint bool) error {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	m.mu.RLock()
	accounts := make(map[string]*account, len(m.accounts))
	for k, a := range m.accounts {
		accounts[k] = a
	}
	m.mu.RUnlock()
	changed := map[string]Usage{}
	now := time.Now().UTC()
	trafficAllowed := m.allowClientTraffic()
	for k, a := range accounts {
		a.mu.Lock()
		if a.active {
			a.advance(now)
			if a.state(now) != "active" || !trafficAllowed {
				a.revoke()
			}
		}
		if a.dirty || a.usage.Connections != len(a.sessions) || a.usage.State != a.state(now) {
			u := a.usage
			u.Connections = len(a.sessions)
			u.State = a.state(now)
			changed[k] = u
			a.usage.Connections = u.Connections
			a.usage.State = u.State
			a.dirty = false
		}
		a.mu.Unlock()
	}
	m.traffic.mu.Lock()
	var traffic TrafficDays
	snapshot := m.traffic.snapshotLocked()
	if !maps.Equal(snapshot, m.durableTraffic) {
		traffic = snapshot
	}
	m.traffic.mu.Unlock()
	if len(changed) == 0 && traffic == nil && m.sequence > 0 {
		if checkpoint {
			m.store.checkpoint()
		}
		m.markPersisted()
		return nil
	}

	if m.store == nil || m.sequence >= 1<<63-1 {
		return fmt.Errorf("ledger unavailable")
	}
	b := batch{Traffic: traffic, Generation: m.generation, Sequence: m.sequence + 1, Records: changed, RecoveryID: m.recoveryID, RecoveryDigest: m.recoveryDigest, RecoveredStopped: m.recoveredStopped}
	if err := m.store.commit(b, m.sequence); err != nil {
		return err
	}
	// Reports advance only after the whole SQLite transaction commits.
	m.durableMu.Lock()
	for k, u := range changed {
		m.durable[k] = u
	}
	if traffic != nil {
		m.durableTraffic = traffic
	}
	m.sequence = b.Sequence
	m.durableMu.Unlock()
	m.markPersisted()
	slog.Debug("Usage batch committed", "event", "billing.commit", "storage", "sqlite", "sequence", strconv.FormatUint(m.sequence, 10), "records", len(changed))
	if checkpoint {
		m.store.checkpoint()
	}
	return nil
}
func (m *PolicyManager) Report() map[string]any {
	m.durableMu.RLock()
	defer m.durableMu.RUnlock()
	rows := make([]Usage, 0, len(m.durable))
	for _, u := range m.durable {
		rows = append(rows, u)
	}
	days := m.durableTraffic
	if days == nil {
		days = TrafficDays{}
	}
	return map[string]any{"client_traffic_days": days, "generation": m.generation, "sequence": strconv.FormatUint(m.sequence, 10), "records": rows, "storage_error": !m.Healthy(), "ledger_protocol": 1, "ip_policy_version": 1, "source_geoip": true, "recovery_id": m.recoveryID}
}
