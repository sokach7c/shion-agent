package xray

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/sokach7c/shion-agent/internal/probe"
	"github.com/xtls/xray-core/features/stats"
)

func (m *Manager) resetMetricEpoch() {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		m.metricEpoch = ""
		return
	}
	m.metricEpoch = hex.EncodeToString(b[:])
	m.metricStarted = time.Now()
}

// metricsLockWait bounds how long a sample waits for an Apply or Control that
// holds the runtime lock (a core restart can take seconds).
const metricsLockWait = time.Second

// lockWithin acquires the runtime lock unless ctx ends or wait elapses first.
func (m *Manager) lockWithin(ctx context.Context, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for !m.mu.TryLock() {
		if ctx.Err() != nil || time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	return true
}

// inboundMetricIDs maps inbound tags to controller object IDs from the publication
// metadata, parsed once per publication instead of on every sample. Caller holds m.mu.
func (m *Manager) inboundMetricIDs() (map[string]string, bool) {
	publication := m.state.Publication
	if publication == nil {
		return nil, false
	}
	if m.metricIDsFor != publication {
		var document struct {
			Metadata struct {
				Metrics map[string]map[string]string `json:"metrics"`
			} `json:"_shion"`
		}
		m.metricIDsFor, m.metricIDs, m.metricIDsOK = publication, nil, false
		if json.Unmarshal([]byte(publication.Config), &document) == nil {
			m.metricIDs, m.metricIDsOK = document.Metadata.Metrics["inbound"], true
		}
	}
	return m.metricIDs, m.metricIDsOK
}

// ReadMetrics never resets core counters or reads/writes the billing ledger. While
// a publication or control action holds the core, the sample reports it unavailable
// instead of stalling the probe loop.
func (m *Manager) ReadMetrics(ctx context.Context, group string) probe.Snapshot {
	now := time.Now()
	result := probe.Snapshot{At: now.UTC(), Values: map[string][]probe.Point{}, Status: "unavailable", Error: "core_unavailable"}
	if !m.lockWithin(ctx, metricsLockWait) {
		return result
	}
	defer m.mu.Unlock()
	running := ctx.Err() == nil && m.instance != nil && m.state.Publication != nil && m.applied == m.state.Publication.Revision
	if group == "user_inbound" {
		for _, item := range m.policies.Observations() {
			tags := map[string]string{"object_id": item.InboundID, "user_id": item.UserID}
			for _, direction := range []string{"uplink", "downlink"} {
				monotonic := item.Monotonic
				point := probe.Point{Tags: tags, Status: "unavailable", CounterEpoch: item.Epoch, Monotonic: &monotonic}
				if running && item.Valid {
					counter := item.Uplink
					if direction == "downlink" {
						counter = item.Downlink
					}
					value := strconv.FormatUint(counter, 10)
					point.Value, point.Status = &value, "ok"
				}
				name := "xray.user_inbound." + direction + ".total"
				result.Values[name] = append(result.Values[name], point)
			}
			connections := probe.Point{Tags: tags, Status: "unavailable"}
			if running && item.Valid {
				value := strconv.Itoa(item.Connections)
				connections.Value, connections.Status = &value, "ok"
			}
			result.Values["xray.user_inbound.connections"] = append(result.Values["xray.user_inbound.connections"], connections)
		}
	} else if group == "xray_inbound" {
		inboundIDs, ok := m.inboundMetricIDs()
		if !ok {
			return result
		}
		var sm stats.Manager
		if running {
			sm, _ = m.instance.GetFeature(stats.ManagerType()).(stats.Manager)
			switch sm.(type) {
			case stats.NoopManager, *stats.NoopManager:
				sm = nil
			}
		}
		monotonic := time.Since(m.metricStarted).Milliseconds()
		for tag, id := range inboundIDs {
			tags := map[string]string{"object_id": id}
			for _, direction := range []string{"uplink", "downlink"} {
				point := probe.Point{Tags: tags, Status: "unavailable", CounterEpoch: m.metricEpoch}
				if m.metricEpoch != "" {
					point.Monotonic = &monotonic
				}
				if sm != nil && m.metricEpoch != "" {
					if counter := sm.GetCounter("inbound>>>" + tag + ">>>traffic>>>" + direction); counter != nil {
						if value := counter.Value(); value >= 0 {
							encoded := strconv.FormatInt(value, 10)
							point.Value, point.Status = &encoded, "ok"
						}
					}
				}
				name := "xray.inbound." + direction + ".total"
				result.Values[name] = append(result.Values[name], point)
			}
			// Core exposes traffic totals, not a complete per-inbound connection count.
			result.Values["xray.inbound.connections"] = append(result.Values["xray.inbound.connections"], probe.Point{Tags: tags, Status: "unavailable"})
		}
	} else {
		return result
	}
	if running && len(result.Values) > 0 {
		result.Status, result.Error = "ok", ""
	}
	if running && len(result.Values) == 0 {
		if group == "user_inbound" && !m.policies.Healthy() {
			result.Error = "ledger_unhealthy"
		} else {
			result.Error = "no_observations"
		}
	}
	return result
}
