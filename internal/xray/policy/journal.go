package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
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
				m.stopErr = errors.Join(m.stopErr, err)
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
		m.traffic.sample(time.Now())
		if !m.fault.Load() {
			if err := m.flush(time.Since(lastCheckpoint) >= 5*time.Minute); err != nil {
				m.stopErr = err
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
			if m.fault.Load() && m.stopErr == nil {
				m.stopErr = errors.New("ledger unavailable at shutdown")
			}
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
	changed := make(map[string]Usage, len(m.archive))
	maps.Copy(changed, m.archive)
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
			u.archived = false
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
	m.archive = nil
	for identity, committed := range changed {
		account := accounts[identity]
		account.mu.Lock()
		account.usage.Connections, account.usage.State, account.usage.archived = committed.Connections, committed.State, committed.archived
		account.dirty = account.usage != committed || len(account.sessions) != committed.Connections || account.state(now) != committed.State
		account.mu.Unlock()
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
func (m *PolicyManager) reportRows() []Usage {
	var identities, revoked []string
	for identity, usage := range m.durable {
		if usage.archived {
			continue
		}
		if usage.State == "revoked" {
			revoked = append(revoked, identity)
		} else {
			identities = append(identities, identity)
		}
	}
	slices.Sort(identities)
	slices.Sort(revoked)
	identities = append(identities, revoked...)
	rows := make([]Usage, 0, min(len(identities), 4096))
	remaining := 2 << 20
	for _, identity := range identities {
		usage := m.durable[identity]
		encoded, _ := json.Marshal(usage)
		remaining -= len(encoded) + 1
		if remaining < 0 || len(rows) == 4096 {
			break
		}
		rows = append(rows, usage)
	}
	return rows
}

func (m *PolicyManager) Acknowledge(generation, sequence string) {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if m.generation != generation || sequence != strconv.FormatUint(m.sequence, 10) {
		return
	}
	m.archive = map[string]Usage{}
	for _, usage := range m.reportRows() {
		if usage.State == "revoked" {
			usage.archived = true
			m.archive[key(usage.UserUUID, usage.InboundID)] = usage
		}
	}
}

func (m *PolicyManager) Report() map[string]any {
	m.durableMu.RLock()
	defer m.durableMu.RUnlock()
	rows := m.reportRows()
	days := m.durableTraffic
	if days == nil {
		days = TrafficDays{}
	}
	m.traffic.mu.Lock()
	sampleError := m.traffic.sampleError
	m.traffic.mu.Unlock()
	report := map[string]any{"client_traffic_days": days, "generation": m.generation, "sequence": strconv.FormatUint(m.sequence, 10), "records": rows, "storage_error": !m.Healthy(), "client_traffic_source": "interface", "ledger_protocol": 1, "ip_policy_version": 1, "source_geoip": true, "inbound_ip_filter": true, "recovery_id": m.recoveryID, "client_traffic_sample_error": sampleError, "recovery_chunks": true, "recovery_digest": m.recoveryDigest}
	report["ledger_ack_supported"] = true
	if m.staging != nil {
		report["recovery_cursor"] = len(m.staging.Records)
		report["recovery_cursor_id"] = m.staging.ID
	}
	return report
}
