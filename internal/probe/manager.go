package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sokach7c/shion-agent/internal/httpapi"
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
	registered  bool
	sequence    uint64
	messages    map[string]*pending
	held        string
	queue       []batch
	queueBytes  int
	baselines   map[string]Point
	dirty       bool
	lastError   string
}

func New(ctx context.Context, readers ...ExternalReader) *Manager {
	m := &Manager{ctx: ctx, messages: map[string]*pending{}, groupStatus: map[string]Reading{}, queueErrors: map[string]Reading{}, baselines: map[string]Point{}}
	if len(readers) > 0 {
		m.external = readers[0]
	}
	return m
}
func (m *Manager) Capabilities() []string {
	return []string{"system", "network", "probe", "xray", "user_inbound"}
}
func (m *Manager) AckTimeout() time.Duration { return ackTimeout }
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
func (m *Manager) enqueue(action string, value map[string]any) string {
	data, err := json.Marshal(value)
	if err != nil {
		m.lastError = "encode_failed"
		return ""
	}
	id, _ := value["request_id"].(string)
	m.messages[id] = &pending{Message: Message{Action: action, Payload: data}}
	return id
}
func (m *Manager) beginEpoch(expected *string) {
	m.messages = map[string]*pending{}
	m.held = ""
	m.sequence = 0
	m.epoch = uuid()
	m.registered = false
	m.enqueue("epoch", map[string]any{"version": ProtocolVersion, "request_id": uuid(), "report_epoch": m.epoch, "expected_epoch": expected})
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
		// A restarted controller can retain the same config but lose the stream epoch.
		if m.registered && (cfg.Epoch == nil || *cfg.Epoch != m.epoch) {
			m.beginEpoch(cfg.Epoch)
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
	m.dirty = false
	m.beginEpoch(cfg.Epoch)
	m.enqueue("applied", map[string]any{"version": ProtocolVersion, "request_id": uuid(), "config_revision": cfg.Revision, "status": "applied"})
	ctx, stop := context.WithCancel(m.ctx)
	m.cancel = stop
	m.mu.Unlock()
	// Each collector owns its sampler. Slow probes never block CPU/network samples.
	jobs := map[string]int{}
	if cfg.Groups["system"] {
		for _, g := range []string{"cpu", "memory"} {
			jobs[g] = cfg.SystemIntervalSeconds
		}
		for _, g := range []string{"load", "uptime", "processes"} {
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
	if len(jobs) == 0 && !cfg.Groups["probe"] {
		return nil
	}
	for group, seconds := range jobs {
		m.workers.Add(1)
		go func(group string, seconds int) {
			defer m.workers.Done()
			m.collectLoop(ctx, cfg, group, time.Duration(seconds)*time.Second)
		}(group, seconds)
	}
	m.workers.Add(1)
	go func() {
		defer m.workers.Done()
		period := time.Duration(cfg.ReportIntervalSeconds) * time.Second
		// Spread report phases across clients without changing sampling windows.
		phase := time.NewTimer(time.Duration(rand.Int64N(int64(period))))
		defer phase.Stop()
		select {
		case <-ctx.Done():
			return
		case <-phase.C:
		}
		tick := time.NewTicker(period)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				m.freeze()
			}
		}
	}()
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
				if point.Error != "" {
					m.lastError = point.Error
				}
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
	m.lastError = code
	m.queueErrors[group] = Reading{At: time.Now().UTC().Format(time.RFC3339Nano), Status: "error", Error: code}
	m.dirty = true
	logging.Failure("probe.capacity", "error_code", code)
}
func (m *Manager) expireQueue() {
	now := time.Now()
	count := 0
	for count < len(m.queue) && (m.queueBytes > maxQueueBytes || now.Sub(m.queue[count].At) > maxQueueAge) {
		item := m.queue[count]
		m.queueBytes -= item.Bytes
		m.capacityError(item.Group, "buffer_overflow")
		m.queue[count] = batch{}
		count++
	}
	m.queue = m.queue[count:]
	if len(m.queue) == 0 {
		m.queue = nil
	}
}
func (m *Manager) freeze() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.registered || m.held != "" || m.closed {
		return
	}
	m.expireQueue()
	if !m.dirty && len(m.queue) == 0 {
		return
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
	report := Report{Version: ProtocolVersion, RequestID: uuid(), Epoch: m.epoch, Sequence: strconv.FormatUint(m.sequence+1, 10), Revision: m.config.Revision, Groups: groups, Points: []Point{}}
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
		return
	}
	m.messages[report.RequestID] = &pending{Message: Message{Action: "report", Payload: encoded}}
	m.held = report.RequestID
	m.sequence++
	for i := 0; i < count; i++ {
		m.queueBytes -= m.queue[i].Bytes
		m.queue[i] = batch{}
	}
	m.queue = m.queue[count:]
	if len(m.queue) == 0 {
		m.queue = nil
	}
	m.dirty = false
	m.queueErrors = map[string]Reading{}
	logging.Recovered("probe.capacity")
}
func (m *Manager) Pending(mark bool) []Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := []Message{}
	now := time.Now()
	for _, id := range sortedKeys(m.messages) {
		p := m.messages[id]
		if now.Before(p.Next) {
			continue
		}
		result = append(result, p.Message)
		if mark {
			if !p.Next.IsZero() {
				logging.Failure("probe.ack_wait."+p.Action, "error_code", "ack_pending", "action", p.Action, "epoch", m.epoch, "sequence", strconv.FormatUint(m.sequence, 10), "revision", m.config.Revision)
			}
			p.Next = now.Add(ackTimeout)
		}
	}
	return result
}
func (m *Manager) HandleResult(data json.RawMessage) {
	var r struct {
		Version  int    `json:"version"`
		ID       string `json:"request_id"`
		Result   string `json:"result"`
		Epoch    string `json:"report_epoch"`
		Sequence string `json:"sequence"`
		Error    string `json:"error"`
	}
	if strictjson.Unmarshal(data, &r) != nil || r.Version != ProtocolVersion {
		logging.Failure("probe.ack_invalid", "error_code", "invalid_ack_envelope")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.messages[r.ID]
	if p == nil {
		slog.Debug("Unmatched monitoring acknowledgement ignored", "event", "probe.ack_ignored", "reason", "unknown_request")
		return
	}
	if p.Action == "epoch" && r.Result == "registered" && r.Epoch != m.epoch {
		logging.Failure("probe.ack_invalid", "error_code", "ack_epoch_mismatch", "epoch", m.epoch)
		return
	}
	if p.Action == "report" && (r.Result == "accepted" || r.Result == "duplicate") && (r.Epoch != m.epoch || r.Sequence != strconv.FormatUint(m.sequence, 10)) {
		logging.Failure("probe.ack_invalid", "error_code", "ack_stream_mismatch", "epoch", m.epoch, "sequence", strconv.FormatUint(m.sequence, 10), "revision", m.config.Revision)
		return
	}
	switch r.Result {
	case "registered", "accepted", "duplicate", "epoch_conflict", "config_stale", "rejected", "backpressure":
	default:
		logging.Failure("probe.ack_invalid", "error_code", "unknown_ack_result")
		return
	}
	validResult := p.Action == "epoch" && (r.Result == "registered" || r.Result == "epoch_conflict") || p.Action == "applied" && (r.Result == "accepted" || r.Result == "config_stale") || p.Action == "report" && r.Result != "registered"
	if !validResult {
		logging.Failure("probe.ack_invalid", "error_code", "ack_action_mismatch")
		return
	}
	logging.Recovered("probe.ack_invalid")
	if p.Action == "epoch" {
		if r.Result == "registered" && r.Epoch == m.epoch {
			m.registered = true
			logging.Recovered("probe.epoch")
			logging.Recovered("probe.ack_wait." + p.Action)
			delete(m.messages, r.ID)
		} else if r.Result == "epoch_conflict" {
			m.lastError = "epoch_conflict"
			logging.Failure("probe.epoch", "error_code", "epoch_conflict")
			m.registered = false
			delete(m.messages, r.ID)
			m.config.Revision = ""
		}
	} else if p.Action == "applied" {
		if r.Result == "config_stale" {
			m.config.Revision, m.registered, m.lastError = "", false, r.Result
		}
		logging.Recovered("probe.ack_wait." + p.Action)
		delete(m.messages, r.ID)
	} else if p.Action == "report" {
		if (r.Result == "accepted" || r.Result == "duplicate") && r.Epoch == m.epoch && r.Sequence == strconv.FormatUint(m.sequence, 10) {
			delete(m.messages, r.ID)
			m.held = ""
			m.lastError = ""
			logging.Recovered("probe.ack")
			logging.Recovered("probe.ack_wait." + p.Action)
			logging.Recovered("probe.backpressure")
		} else if r.Result == "config_stale" || r.Result == "epoch_conflict" || r.Result == "rejected" {
			m.lastError = r.Result
			logging.Failure("probe.ack", "error_code", r.Result)
			m.registered = false
			m.config.Revision = ""
			delete(m.messages, r.ID)
		} else if r.Result == "backpressure" {
			logging.Failure("probe.backpressure", "error_code", "controller_backpressure")
		}
	}
}
func (m *Manager) State() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return map[string]any{"version": ProtocolVersion, "revision": m.config.Revision, "report_epoch": m.epoch, "sequence": strconv.FormatUint(m.sequence, 10), "registered": m.registered, "error_code": m.lastError}
}

// Routes serve the Pull fallback of the probe stream; WebSocket delivers the same messages.
func (m *Manager) Routes() []httpapi.Route {
	return []httpapi.Route{
		{Method: http.MethodGet, Path: "/api/v1/probe", Handler: m.handleState},
		{Method: http.MethodPost, Path: "/api/v1/probe", Handler: m.handleMessage},
	}
}

func (m *Manager) handleState(w http.ResponseWriter, _ *http.Request) {
	httpapi.JSON(w, http.StatusOK, map[string]any{"capabilities": m.Capabilities(), "pending": m.Pending(false), "state": m.State()})
}

func (m *Manager) handleMessage(w http.ResponseWriter, r *http.Request) {
	var message Message
	if strictjson.Decode(r.Body, 2*1024*1024, &message) != nil {
		httpapi.Error(w, 400, "invalid request")
		return
	}
	if message.Action == "config" {
		cfg, err := DecodeConfig(message.Payload)
		if err != nil || m.ApplyConfig(cfg) != nil {
			httpapi.Error(w, 400, "invalid config")
			return
		}
	} else if message.Action == "epoch_result" || message.Action == "applied_result" || message.Action == "report_result" {
		m.HandleResult(message.Payload)
	} else {
		httpapi.Error(w, 400, "unknown probe action")
		return
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{})
}
