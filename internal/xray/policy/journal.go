package policy

import (
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
)

type batch struct {
	RemovedDays []int64
	Traffic     TrafficDays
	Records     map[string]Usage
}

func (m *PolicyManager) runWriter() {
	defer close(m.done)
	defer func() {
		if m.store != nil {
			if err := m.store.close(); err != nil {
				m.stopErr = errors.Join(m.stopErr, err)
				slog.Error("Usage database close failed", "event", "billing.storage", "stage", "close", "cause", logging.Cause(err))
			}
		}
	}()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var retryAt time.Time
	backoff := 5 * time.Second
	for {
		closing := false
		select {
		case <-m.stop:
			closing = true
		case <-ticker.C:
		}
		now := time.Now()
		m.traffic.sample(now)
		if !closing && now.Before(retryAt) {
			continue
		}
		err := m.flush()
		m.writeError.Store(err != nil)
		if err != nil {
			slog.Warn("Usage persistence failed", "event", "billing.storage", "stage", "flush", "cause", logging.Cause(err), "closing", closing, "retry_after", backoff)
			retryAt = time.Now().Add(backoff)
			backoff = min(2*backoff, time.Minute)
		} else {
			backoff = 5 * time.Second
		}
		if closing {
			m.stopErr = err
			if err == nil {
				m.store.checkpoint()
			}
			return
		}
	}
}
func (m *PolicyManager) flush() error {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if m.fault.Load() {
		if err := m.loadLedger(); err != nil {
			return err
		}
	}
	m.mu.RLock()
	accounts := make(map[string]*account, len(m.accounts))
	for k, a := range m.accounts {
		accounts[k] = a
	}
	m.mu.RUnlock()
	changed := make(map[string]Usage)
	now := time.Now().UTC()
	trafficAllowed := m.allowClientTraffic()
	if !trafficAllowed {
		m.passthroughMu.Lock()
		for s := range m.passthrough {
			s.cancel()
		}
		m.passthroughMu.Unlock()
	}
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
	if len(changed) == 0 && traffic == nil {
		return nil
	}
	changes := batch{Records: changed}
	if traffic != nil {
		changes.Traffic = TrafficDays{}
		for day := range m.durableTraffic {
			if _, kept := traffic[day]; !kept {
				changes.RemovedDays = append(changes.RemovedDays, day)
			}
		}
		for day, count := range traffic {
			if old, ok := m.durableTraffic[day]; !ok || old != count {
				changes.Traffic[day] = count
			}
		}
	}
	if err := m.store.commit(changes); err != nil {
		return err
	}
	for identity, committed := range changed {
		account := accounts[identity]
		account.mu.Lock()
		account.usage.Connections, account.usage.State = committed.Connections, committed.State
		account.dirty = account.usage != committed || len(account.sessions) != committed.Connections || account.state(now) != committed.State
		account.mu.Unlock()
	}
	m.durableMu.Lock()
	maps.Copy(m.durable, changed)
	if traffic != nil {
		m.durableTraffic = traffic
	}
	m.durableMu.Unlock()
	return nil
}

// Active accounts always fit. Rotate through historical accounts within the frame budget.
func (m *PolicyManager) Report() map[string]any {
	m.durableMu.Lock()
	defer m.durableMu.Unlock()
	var active, revoked []string
	for id, usage := range m.durable {
		if usage.State == "revoked" {
			revoked = append(revoked, id)
		} else {
			active = append(active, id)
		}
	}
	slices.Sort(active)
	slices.Sort(revoked)
	offset, found := slices.BinarySearch(revoked, m.lastRevoked)
	if found {
		offset++
	}
	rows := make([]Usage, 0, min(4096, len(m.durable)))
	for _, id := range active {
		rows = append(rows, m.durable[id])
	}
	for i := 0; i < len(revoked) && len(rows) < 4096; i++ {
		id := revoked[(offset+i)%len(revoked)]
		rows = append(rows, m.durable[id])
		m.lastRevoked = id
	}
	m.traffic.mu.Lock()
	sampleError := m.traffic.sampleError
	m.traffic.mu.Unlock()
	return map[string]any{
		"ledger_protocol": 1, "records": rows, "storage_error": !m.Healthy() || m.writeError.Load(),
		"client_traffic_days": maps.Clone(m.durableTraffic), "client_traffic_sample_error": sampleError,
	}
}

func (m *PolicyManager) SyncReport() map[string]any {
	report := m.Report()
	records, _ := json.Marshal(report["records"])
	report["records"] = json.RawMessage(records)
	return report
}
