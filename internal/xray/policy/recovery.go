package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"strconv"

	"golang.org/x/time/rate"
)

// Recovery is an authenticated, immutable controller baseline for a fresh install.
// It does not renew an authorization lease or open any traffic gate.
type Recovery struct {
	Traffic    TrafficDays `json:"client_traffic_days,omitempty"`
	ID         string      `json:"id"`
	Generation string      `json:"generation"`
	Sequence   uint64      `json:"sequence,string"`
	Records    []Usage     `json:"records"`
	Stopped    bool        `json:"stopped"`
}

func (m *PolicyManager) RecoveredStopped() bool {
	m.durableMu.RLock()
	defer m.durableMu.RUnlock()
	return m.recoveredStopped
}

func (m *PolicyManager) MatchesLedger(generation, recoveryID string) bool {
	m.durableMu.RLock()
	defer m.durableMu.RUnlock()
	return generation != "" && generation == m.generation && recoveryID == m.recoveryID
}

func (m *PolicyManager) Recover(r Recovery) error {
	id, err := strconv.ParseUint(r.ID, 10, 63)
	if !r.Traffic.valid() || err != nil || id == 0 || strconv.FormatUint(id, 10) != r.ID || len(r.Generation) != 32 || r.Sequence < 2 || r.Sequence > 1<<63-1 || len(r.Records) > 4096 {
		return fmt.Errorf("invalid ledger recovery")
	}
	encoded, err := json.Marshal(r)
	if err != nil || len(encoded) > 2*1024*1024 {
		return fmt.Errorf("invalid ledger recovery")
	}
	sum := sha256.Sum256(encoded)
	digest := hex.EncodeToString(sum[:])
	rows := make(map[string]Usage, len(r.Records))
	for _, u := range r.Records {
		k := key(u.UserUUID, u.InboundID)
		_, duplicate := rows[k]
		if duplicate || validUsage(u) != nil || u.Connections != 0 || u.State != "revoked" {
			return fmt.Errorf("invalid ledger recovery")
		}
		rows[k] = u
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.durableMu.Lock()
	defer m.durableMu.Unlock()
	if !m.Healthy() || r.Generation != m.generation {
		return fmt.Errorf("ledger recovery conflict")
	}
	if m.recoveryID == r.ID && m.recoveryDigest == digest {
		return nil
	}
	if m.sequence != 1 || len(m.durable) != 0 || len(m.accounts) != 0 || m.recoveryID != "" || !m.LeaseExpired() {
		return fmt.Errorf("ledger recovery requires fresh installation")
	}
	baseline := batch{Traffic: r.Traffic, Generation: m.generation, Sequence: r.Sequence, Records: rows, RecoveryID: r.ID, RecoveryDigest: digest, RecoveredStopped: r.Stopped}
	if m.store == nil {
		return fmt.Errorf("ledger unavailable")
	}
	// Baseline counters, sequence and recovery receipt become durable together.
	if err = m.store.commit(baseline, m.sequence); err != nil {
		m.fault.Store(true)
		return err
	}
	for k, u := range rows {
		m.accounts[k] = &account{usage: u, bucket: rate.NewLimiter(rate.Inf, 65536), sessions: map[*Session]bool{}}
	}
	m.traffic.mu.Lock()
	maps.Copy(m.traffic.days, r.Traffic)
	m.traffic.mu.Unlock()
	m.durableTraffic = r.Traffic
	m.durable = rows
	m.sequence = r.Sequence
	m.recoveryID, m.recoveryDigest = r.ID, digest
	m.recoveredStopped = r.Stopped
	m.restored = true
	m.markPersisted()
	return nil
}
