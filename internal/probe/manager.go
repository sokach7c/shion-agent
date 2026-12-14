package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/strictjson"
)

type ExternalReader interface {
	ReadMetrics(context.Context, string) Snapshot
}
type Manager struct {
	groupStatus map[string]Reading
	queueErrors map[string]Reading
	external    ExternalReader
	ctx         context.Context
	opMu        sync.Mutex
	mu          sync.Mutex
	cancel      context.CancelFunc
	workers     sync.WaitGroup
	closed      bool
	config      Config
	epoch       string
	nextReport  time.Time
	last        sentReport
	queue       []batch
	queueBytes  int
	baselines   map[string]Point
	dirty       bool
}

func New(ctx context.Context, readers ...ExternalReader) *Manager {
	m := &Manager{ctx: ctx, groupStatus: map[string]Reading{}, queueErrors: map[string]Reading{}, baselines: map[string]Point{}}
	if len(readers) > 0 {
		m.external = readers[0]
	}
	return m
}
func (m *Manager) Capabilities() []string {
	return []string{"system", "network", "probe", "xray", "user_inbound"}
}
func (m *Manager) Stop() {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	m.closed = true
	cancel := m.cancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.workers.Wait()
}
func (m *Manager) ApplyConfig(cfg Config) error {
	if cfg.Version != ProtocolVersion || !validID(cfg.Revision) || !cfg.validIntervals() || (cfg.UserDetails && !cfg.Groups["xray"]) || len(cfg.Targets) > 3 || !validTargets(cfg) {
		return fmt.Errorf("invalid monitoring configuration")
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return fmt.Errorf("probe closed")
	}
	if cfg.Revision == m.config.Revision {
		if !sameSettings(cfg, m.config) {
			m.mu.Unlock()
			return fmt.Errorf("conflicting monitoring revision")
		}
		m.mu.Unlock()
		return nil
	}
	cancel := m.cancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.workers.Wait()
	m.mu.Lock()
	m.config = cfg
	m.groupStatus = map[string]Reading{}
	m.queueErrors = map[string]Reading{}
	m.queue = nil
	m.queueBytes = 0
	m.baselines = map[string]Point{}
	m.epoch = uuid()
	m.last = sentReport{}
	// Even an all-disabled configuration needs one report to confirm application.
	m.dirty = true
	m.nextReport = time.Time{}
	if cfg.Groups["system"] || cfg.Groups["network"] || cfg.Groups["probe"] || cfg.Groups["xray"] {
		period := time.Duration(cfg.ReportIntervalSeconds) * time.Second
		m.nextReport = time.Now().Add(time.Duration(rand.Int64N(int64(period))))
	}
	ctx, stop := context.WithCancel(m.ctx)
	m.cancel = stop
	m.mu.Unlock()
	// Each collector owns its sampler. Slow probes never block CPU/network samples.
	jobs := map[string]int{}
	if cfg.Groups["system"] {
		for _, g := range []string{"cpu", "memory", "load", "uptime", "processes"} {
			jobs[g] = cfg.SystemIntervalSeconds
		}
		jobs["disk"] = max(60, cfg.SystemIntervalSeconds)
	}
	if cfg.Groups["network"] {
		jobs["network"] = cfg.SpeedIntervalSeconds
	}
	if cfg.Groups["probe"] && len(cfg.Targets) > 0 {
		jobs["probe"] = cfg.ProbeIntervalSeconds
	}
	if cfg.Groups["xray"] {
		jobs["xray_inbound"] = cfg.SpeedIntervalSeconds
		if cfg.UserDetails {
			jobs["user_inbound"] = cfg.SpeedIntervalSeconds
		}
	}
	if cfg.Groups["probe"] && len(cfg.Targets) == 0 {
		m.mu.Lock()
		m.groupStatus["probe"] = Reading{At: time.Now().UTC().Format(time.RFC3339Nano), Status: "unavailable", Error: "no_targets"}
		m.dirty = true
		m.mu.Unlock()
	}
	for group, seconds := range jobs {
		m.workers.Add(1)
		go func(group string, seconds int) {
			defer m.workers.Done()
			m.collectLoop(ctx, cfg, group, time.Duration(seconds)*time.Second)
		}(group, seconds)
	}
	return nil
}
func (m *Manager) collectLoop(ctx context.Context, cfg Config, group string, period time.Duration) {
	sampler := newSampler()
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for ctx.Err() == nil {
		var snapshot Snapshot
		if group == "xray_inbound" || group == "user_inbound" {
			snapshot = Snapshot{At: time.Now().UTC(), Status: "unavailable", Error: "collector_unavailable"}
			if m.external != nil {
				snapshot = m.external.ReadMetrics(ctx, group)
			}
		} else {
			snapshot = sampler.collect(ctx, group, cfg.Targets)
		}
		if ctx.Err() == nil {
			code := snapshot.Error
			if code == "" {
				for _, points := range snapshot.Values {
					for _, p := range points {
						if p.Status == "error" || p.Status == "unsupported" {
							code = p.Error
							break
						}
					}
					if code != "" {
						break
					}
				}
			}
			if group == "probe" {
				// External probe reachability/DNS issues are expected and already reported in metric points.
				if code != "" {
					slog.Debug("Probe collection unavailable", "event", "probe.collect."+group, "error_code", code, "revision", cfg.Revision)
				}
			} else if (group == "xray_inbound" || group == "user_inbound") && code == "no_observations" {
				// Running Xray with zero inbounds or zero authorized users is idle, not a collector failure.
				logging.Recovered("probe.collect." + group)
				slog.Debug("Probe collection idle", "event", "probe.collect."+group, "error_code", code, "revision", cfg.Revision)
			} else if code != "" {
				logging.Failure("probe.collect."+group, "error_code", code, "revision", cfg.Revision)
			} else {
				logging.Recovered("probe.collect." + group)
			}
		}
		m.mu.Lock()
		if ctx.Err() == nil {
			m.record(group, snapshot)
		}
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func logicalGroup(group string) string {
	switch group {
	case "network":
		return "network"
	case "xray_inbound":
		return "xray"
	case "user_inbound", "probe":
		return group
	default:
		return "system"
	}
}
func (m *Manager) record(group string, snapshot Snapshot) {
	m.dirty = true
	at := snapshot.At.UTC().Format(time.RFC3339Nano)
	if group == "network" || group == "xray_inbound" || group == "user_inbound" || group == "probe" {
		state := snapshot.Status
		if state == "" {
			state = "ok"
			if len(snapshot.Values) == 0 {
				state = "unavailable"
			}
		}
		m.groupStatus[logicalGroup(group)] = Reading{At: at, Status: state, Error: snapshot.Error}
	}
	objects := map[string][]Point{}
	seen := map[string]bool{}
	for _, name := range sortedKeys(snapshot.Values) {
		for _, point := range snapshot.Values[name] {
			point.Name = name
			if point.At == "" {
				point.At = at
			}
			if point.Tags == nil {
				point.Tags = map[string]string{}
			}
			if point.Status != "ok" {
				point.Value = nil
				point.WindowMS = nil
			}
			tags, _ := json.Marshal(point.Tags)
			key := string(tags)
			if strings.HasSuffix(name, ".total") && (group == "network" || group == "xray_inbound" || group == "user_inbound") {
				if point.CounterEpoch == "" {
					point.CounterEpoch = "unavailable"
				}
				if point.Monotonic == nil {
					value := int64(0)
					point.Monotonic = &value
				}
				seen[pointKey(point)] = true
				objects[key] = append(objects[key], m.ratePoint(point))
			}
			objects[key] = append(objects[key], point)
		}
	}
	// Disappeared objects must not retain an unbounded local speed baseline.
	for key, point := range m.baselines {
		if collectors[point.Name] == group && !seen[key] {
			delete(m.baselines, key)
		}
	}
	if len(objects) > 4096 {
		m.capacityError(logicalGroup(group), "object_limit")
		for key, point := range m.baselines {
			if collectors[point.Name] == group {
				delete(m.baselines, key)
			}
		}
		return
	}
	for _, key := range sortedKeys(objects) {
		points := objects[key]
		encoded, err := json.Marshal(points)
		if err != nil || len(encoded) > MaxReportBytes-4096 || len(points) > MaxReportPoints {
			m.capacityError(logicalGroup(group), "object_limit")
			continue
		}
		m.queue = append(m.queue, batch{Points: points, Bytes: len(encoded), At: time.Now(), Group: logicalGroup(group)})
		m.queueBytes += len(encoded)
	}
	m.expireQueue()
}
func (m *Manager) capacityError(group, code string) {
	m.queueErrors[group] = Reading{At: time.Now().UTC().Format(time.RFC3339Nano), Status: "error", Error: code}
	m.dirty = true
	logging.Failure("probe.capacity", "error_code", code)
}
func (m *Manager) expireQueue() {
	now := time.Now()
	if len(m.queue) == 0 || m.queueBytes <= maxQueueBytes && now.Sub(m.queue[0].At) <= maxQueueAge {
		return
	}
	// Reserve up to 64 KiB of recent samples for each host group under user churn.
	const reserve = 64 << 10
	remaining := map[string]int{"system": 0, "network": 0, "probe": 0}
	for _, item := range m.queue {
		if _, ok := remaining[item.Group]; ok {
			remaining[item.Group] += item.Bytes
		}
	}
	kept := m.queue[:0]
	dropped := map[string]bool{}
	for _, item := range m.queue {
		size, host := remaining[item.Group]
		if host {
			remaining[item.Group] -= item.Bytes
		}
		if now.Sub(item.At) > maxQueueAge || m.queueBytes > maxQueueBytes && (!host || size > reserve) {
			m.queueBytes -= item.Bytes
			dropped[item.Group] = true
			continue
		}
		kept = append(kept, item)
	}
	for group := range dropped {
		m.capacityError(group, "buffer_overflow")
	}
	clear(m.queue[len(kept):])
	m.queue = kept
	if len(m.queue) == 0 {
		m.queue = nil
	}
}

// NextReport runs on the WebSocket upload tick. A missing reply never blocks newer samples.
func (m *Manager) NextReport() json.RawMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.closed || m.epoch == "" || now.Before(m.nextReport) {
		return nil
	}
	m.expireQueue()
	if m.last.payload != nil && !now.Before(m.last.expires) {
		m.last = sentReport{}
		m.dirty = true
	}
	if m.last.payload != nil && !now.Before(m.last.retryAt) {
		m.last.retryAt = now.Add(retryDelay)
		return m.last.payload
	}
	if !m.dirty && len(m.queue) == 0 {
		return nil
	}
	groups := map[string]Reading{}
	for group, reading := range m.groupStatus {
		at, err := time.Parse(time.RFC3339Nano, reading.At)
		if err == nil && time.Since(at) <= maxQueueAge {
			groups[group] = reading
		}
	}
	for group, reading := range m.queueErrors {
		groups[group] = reading
	}
	report := Report{Version: ProtocolVersion, RequestID: uuid(), Epoch: m.epoch, Revision: m.config.Revision, Groups: groups, Points: []Point{}}
	count, size := 0, 4096
	for _, item := range m.queue {
		if len(report.Points)+len(item.Points) > MaxReportPoints || size+item.Bytes > MaxReportBytes {
			break
		}
		report.Points = append(report.Points, item.Points...)
		size += item.Bytes
		count++
	}
	encoded, err := json.Marshal(report)
	if err != nil || len(encoded) > MaxReportBytes {
		m.capacityError("system", "report_limit")
		return nil
	}
	oldest := now
	if count > 0 {
		oldest = m.queue[0].At
	}
	m.last = sentReport{id: report.RequestID, payload: encoded, retryAt: now.Add(retryDelay), expires: oldest.Add(maxQueueAge)}
	for i := 0; i < count; i++ {
		m.queueBytes -= m.queue[i].Bytes
		m.queue[i] = batch{}
	}
	m.queue = m.queue[count:]
	if len(m.queue) == 0 {
		m.queue = nil
		// Keep the sampling cadence independent of jitter in the WebSocket upload tick.
		period := time.Duration(m.config.ReportIntervalSeconds) * time.Second
		m.nextReport = m.nextReport.Add(period)
		if !m.nextReport.After(now) {
			m.nextReport = now.Add(period)
		}
	}
	m.dirty = false
	m.queueErrors = map[string]Reading{}
	logging.Recovered("probe.capacity")
	return encoded
}

// HandleResult requests a configuration refresh only for the current report.
func (m *Manager) HandleResult(data json.RawMessage) (refresh bool) {
	var r struct {
		Version int    `json:"version"`
		ID      string `json:"request_id"`
		Result  string `json:"result"`
		Error   string `json:"error"`
	}
	if strictjson.Unmarshal(data, &r) != nil || r.Version != ProtocolVersion || r.ID == "" {
		logging.Failure("probe.ack_invalid", "error_code", "invalid_ack_envelope")
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.ID != m.last.id {
		return false
	}
	switch r.Result {
	case "accepted":
		logging.Recovered("probe.ack")
		logging.Recovered("probe.backpressure")
	case "config_stale", "rejected":
		logging.Failure("probe.ack", "error_code", r.Result)
		refresh = r.Result == "config_stale"
	case "backpressure":
		logging.Failure("probe.backpressure", "error_code", "controller_backpressure")
		m.last.retryAt = time.Now().Add(retryDelay)
		m.nextReport = m.last.retryAt
		return false
	default:
		logging.Failure("probe.ack_invalid", "error_code", "unknown_ack_result")
		return false
	}
	logging.Recovered("probe.ack_invalid")
	m.last = sentReport{}
	return refresh
}
