package policy

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Observations are process-lifetime counters. Billing resets and baselines never
// alter these values; they are not persisted to or restored from the ledger.
type Observation struct {
	UserID, InboundID, Epoch string
	Uplink, Downlink         uint64
	Monotonic                int64
	Connections              int
	Valid                    bool
}

func (m *PolicyManager) initObservations() {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		m.observationEpoch = hex.EncodeToString(b[:])
	}
	m.observationStarted = time.Now()
}
func (m *PolicyManager) Observations() []Observation {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]Observation, 0, len(m.accounts))
	for _, a := range m.accounts {
		a.mu.Lock()
		// Emit the terminal interval once.
		if a.policy.UserID != "" && !a.finalObserved {
			a.finalObserved = !a.active && len(a.sessions) == 0
			result = append(result, Observation{UserID: a.policy.UserID, InboundID: a.policy.InboundID,
				Epoch: m.observationEpoch, Monotonic: time.Since(m.observationStarted).Milliseconds(),
				Uplink: a.observedUp, Downlink: a.observedDown, Connections: len(a.sessions),
				Valid: !a.observationOverflow && m.observationEpoch != "" && m.Healthy()})
		}
		a.mu.Unlock()
	}
	return result
}
