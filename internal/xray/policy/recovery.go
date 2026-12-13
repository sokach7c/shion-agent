package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"golang.org/x/time/rate"
)

// Recovery is an authenticated, immutable controller baseline for a fresh install.
// It does not renew an authorization lease or open any traffic gate.
type Recovery struct {
	Offset     int         `json:"offset,omitempty"`
	Total      int         `json:"total,omitempty"`
	Digest     string      `json:"digest,omitempty"`
	Traffic    TrafficDays `json:"client_traffic_days,omitempty"`
	ID         string      `json:"id"`
	Generation string      `json:"generation"`
	Sequence   uint64      `json:"sequence,string"`
	Records    []Usage     `json:"records"`
	Stopped    bool        `json:"stopped"`
}

func baselineDigest(r Recovery) string {
	hash := sha256.New()
	encoder := json.NewEncoder(hash)
	_ = encoder.Encode([]any{r.ID, r.Generation, r.Sequence, r.Stopped})
	for _, day := range slices.Sorted(maps.Keys(r.Traffic)) {
		count := r.Traffic[day]
		_ = encoder.Encode([]int64{day, count.Rx, count.Tx, count.Legacy})
	}
	for _, usage := range r.Records {
		_ = encoder.Encode([]any{usage.UserUUID, usage.InboundID, usage.Uplink, usage.Downlink, usage.Billed, usage.Remainder, usage.PeriodStart.UnixMilli(), usage.NextReset.UnixMilli(), usage.ResetSequence, usage.Connections, usage.State})
	}
	return hex.EncodeToString(hash.Sum(nil))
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
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.durableMu.Lock()
	defer m.durableMu.Unlock()
	if !m.Healthy() || r.Generation != m.generation {
		return fmt.Errorf("ledger recovery conflict")
	}
	chunked := r.Digest != "" || r.Total != 0 || r.Offset != 0
	if chunked {
		if len(r.Digest) != 64 || r.Total <= 4096 || r.Total > 100000 || r.Offset < 0 || r.Offset%4096 != 0 || r.Offset >= r.Total || len(r.Records) != min(4096, r.Total-r.Offset) {
			return fmt.Errorf("invalid recovery chunk")
		}
		digest = r.Digest
	}
	if m.recoveryID == r.ID && m.recoveryDigest == digest {
		return nil
	}
	if m.sequence != 1 || len(m.durable) != 0 || len(m.accounts) != 0 || m.recoveryID != "" || !m.LeaseExpired() {
		return fmt.Errorf("ledger recovery requires fresh installation")
	}
	if chunked {
		if r.Offset == 0 {
			m.staging = &Recovery{ID: r.ID, Digest: digest, Total: r.Total, Sequence: r.Sequence, Stopped: r.Stopped, Traffic: maps.Clone(r.Traffic)}
		}
		stage := m.staging
		if stage == nil || stage.ID != r.ID || stage.Digest != digest || stage.Sequence != r.Sequence || stage.Total != r.Total || stage.Stopped != r.Stopped || !maps.Equal(stage.Traffic, r.Traffic) || len(stage.Records) != r.Offset {
			return fmt.Errorf("recovery cursor mismatch")
		}
		stage.Records = append(stage.Records, r.Records...)
		if len(stage.Records) < r.Total {
			return nil
		}
		r.Records = stage.Records
		m.staging = nil
		if baselineDigest(r) != digest {
			return fmt.Errorf("ledger recovery digest mismatch")
		}
	}
	rows := make(map[string]Usage, len(r.Records))
	for _, usage := range r.Records {
		identity := key(usage.UserUUID, usage.InboundID)
		_, duplicate := rows[identity]
		if duplicate || validUsage(usage) != nil || usage.Connections != 0 || usage.State != "revoked" {
			return fmt.Errorf("invalid ledger recovery")
		}
		usage.archived = chunked
		rows[identity] = usage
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
