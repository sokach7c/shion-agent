package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
)

func TestLocalDialFailureAndStaleConfig(t *testing.T) {
	for cause, want := range map[error]string{syscall.EMFILE: "socket_failed", syscall.ENOBUFS: "socket_failed", syscall.EPERM: "permission_denied", context.Canceled: "round_timeout", syscall.ETIMEDOUT: ""} {
		if got := tcpFailure(&net.OpError{Op: "dial", Err: cause}); got != want {
			t.Fatal(cause, got)
		}
	}
	manager := testManager(t)
	if err := manager.ApplyConfig(testConfig()); err != nil {
		t.Fatal(err)
	}
	register(t, manager)
	manager.HandleResult(encode(t, resultFor(t, messageFor(t, manager, "applied"), "config_stale")))
	if manager.State()["revision"] != "" || manager.State()["registered"] != false || len(manager.Pending(false)) != 0 {
		t.Fatal(manager.State())
	}
}

func testConfig() Config {
	return Config{
		Version: ProtocolVersion, Revision: "101", RequestID: "config-request",
		Groups:               map[string]bool{"system": false, "network": false, "probe": false, "xray": false},
		SpeedIntervalSeconds: 1, ReportIntervalSeconds: 5, SystemIntervalSeconds: 3, ProbeIntervalSeconds: 10,
		Targets: []Target{},
	}
}

func testManager(t *testing.T) *Manager {
	t.Helper()
	m := New(context.Background())
	t.Cleanup(m.Stop)
	return m
}

func encode(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func messageFor(t *testing.T, m *Manager, action string) Message {
	t.Helper()
	for _, message := range m.Pending(false) {
		if message.Action == action {
			return message
		}
	}
	t.Fatalf("missing pending %s: %+v", action, m.Pending(false))
	return Message{}
}

func resultFor(t *testing.T, message Message, result string) map[string]any {
	t.Helper()
	var data map[string]any
	if err := json.Unmarshal(message.Payload, &data); err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"version": ProtocolVersion, "request_id": data["request_id"], "result": result,
		"report_epoch": data["report_epoch"], "sequence": data["sequence"],
	}
}

func register(t *testing.T, m *Manager) {
	t.Helper()
	m.HandleResult(encode(t, resultFor(t, messageFor(t, m, "epoch"), "registered")))
	if m.State()["registered"] != true {
		t.Fatalf("epoch not registered: %v", m.State())
	}
}

func readyManager(t *testing.T) *Manager {
	t.Helper()
	m := testManager(t)
	if err := m.ApplyConfig(testConfig()); err != nil {
		t.Fatal(err)
	}
	register(t, m)
	m.HandleResult(encode(t, resultFor(t, messageFor(t, m, "applied"), "accepted")))
	return m
}

func sample(t *testing.T, m *Manager) Message {
	t.Helper()
	m.mu.Lock()
	m.record("memory", Snapshot{At: time.Now(), Values: map[string][]Point{"memory.used": {good("42", nil)}}})
	m.mu.Unlock()
	m.freeze()
	return messageFor(t, m, "report")
}

func TestConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"version", func(c *Config) { c.Version-- }},
		{"revision_zero", func(c *Config) { c.Revision = "0" }},
		{"revision_noncanonical", func(c *Config) { c.Revision = "0101" }},
		{"speed_zero", func(c *Config) { c.SpeedIntervalSeconds = 0 }},
		{"speed_high", func(c *Config) { c.SpeedIntervalSeconds = 61 }},
		{"report_before_sample", func(c *Config) { c.SpeedIntervalSeconds = 6 }},
		{"report_high", func(c *Config) { c.ReportIntervalSeconds = 61 }},
		{"system_low", func(c *Config) { c.SystemIntervalSeconds = 2 }},
		{"system_high", func(c *Config) { c.SystemIntervalSeconds = 301 }},
		{"probe_low", func(c *Config) { c.ProbeIntervalSeconds = 9 }},
		{"probe_high", func(c *Config) { c.ProbeIntervalSeconds = 301 }},
		{"missing_group", func(c *Config) { delete(c.Groups, "system") }},
		{"extra_group", func(c *Config) { c.Groups["unknown"] = false }},
		{"user_without_xray", func(c *Config) { c.UserDetails = true }},
		{"invalid_epoch", func(c *Config) { value := "invalid"; c.Epoch = &value }},
		{"one_target", func(c *Config) { c.Groups["probe"] = true; c.Targets = probeTargetsFixture()[:1] }},
		{"four_targets", func(c *Config) {
			c.Groups["probe"] = true
			c.Targets = append(probeTargetsFixture(), probeTargetsFixture()[0])
		}},
		{"disabled_targets", func(c *Config) { c.Targets = probeTargetsFixture() }},
		{"target_host", func(c *Config) {
			c.Groups["probe"] = true
			c.Targets = probeTargetsFixture()
			c.Targets[0].Host = "localhost"
		}},
		{"duplicate_operator", func(c *Config) {
			c.Groups["probe"] = true
			c.Targets = probeTargetsFixture()
			c.Targets[1] = c.Targets[0]
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := testManager(t)
			cfg := testConfig()
			tc.mutate(&cfg)
			if err := m.ApplyConfig(cfg); err == nil {
				t.Fatal("invalid configuration accepted")
			}
			if m.State()["revision"] != "" || len(m.Pending(false)) != 0 {
				t.Fatal("invalid configuration mutated stream")
			}
		})
	}
	// A cancelled parent permits validation of enabled targets without network IO.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := New(ctx)
	t.Cleanup(m.Stop)
	cfg := testConfig()
	cfg.Groups["probe"], cfg.Targets = true, probeTargetsFixture()
	if err := m.ApplyConfig(cfg); err != nil {
		t.Fatalf("valid targets rejected: %v", err)
	}
}

func probeTargetsFixture() []Target {
	var targets []Target
	for _, operator := range []string{"ct", "cu", "cm"} {
		targets = append(targets, Target{
			Host: "sh-" + operator + "-v4.ip.zstaticcdn.com", Port: 80,
			Tags: map[string]string{"province": "sh", "operator": operator, "engine": "tcp_connect", "target_revision": "1"},
		})
	}
	return targets
}

func TestDecodeConfigRejectsUnknownAndTrailingData(t *testing.T) {
	valid := string(encode(t, testConfig()))
	if _, err := DecodeConfig([]byte(valid)); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"{", valid + "{}", strings.TrimSuffix(valid, "}") + `,"extra":true}`} {
		if _, err := DecodeConfig([]byte(data)); err == nil {
			t.Errorf("accepted invalid config: %s", data)
		}
	}
}

func TestRevisionReuseConflictAndControllerEpochRecovery(t *testing.T) {
	for _, missing := range []bool{true, false} {
		name := "changed_epoch"
		if missing {
			name = "missing_epoch"
		}
		t.Run(name, func(t *testing.T) {
			m := readyManager(t)
			report := sample(t, m)
			before := m.State()
			epoch := before["report_epoch"].(string)
			cfg := testConfig()
			cfg.RequestID, cfg.Epoch = "new-config-request", &epoch
			if err := m.ApplyConfig(cfg); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, m.State()) || !reflect.DeepEqual(report, messageFor(t, m, "report")) {
				t.Fatal("identical revision reset pending report")
			}
			cfg.SystemIntervalSeconds++
			if err := m.ApplyConfig(cfg); err == nil {
				t.Fatal("conflicting revision accepted")
			}
			if !reflect.DeepEqual(before, m.State()) {
				t.Fatal("conflict mutated stream")
			}
			cfg.SystemIntervalSeconds--
			other := "00000000-0000-4000-8000-000000000001"
			cfg.Epoch = &other
			if missing {
				cfg.Epoch = nil
			}
			if err := m.ApplyConfig(cfg); err != nil {
				t.Fatal(err)
			}
			state := m.State()
			if state["report_epoch"] == epoch || state["registered"] != false || state["sequence"] != "0" || state["revision"] != cfg.Revision {
				t.Fatalf("stream was not renewed: %v", state)
			}
			if m.held != "" || len(m.Pending(false)) != 1 {
				t.Fatal("old in-flight report survived renewal")
			}
			var request struct {
				Expected *string `json:"expected_epoch"`
			}
			if err := json.Unmarshal(messageFor(t, m, "epoch").Payload, &request); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(request.Expected, cfg.Epoch) {
				t.Fatalf("wrong compare-and-set epoch: %+v", request)
			}
			register(t, m)
		})
	}
}

func TestEpochRegistrationAndConflict(t *testing.T) {
	m := testManager(t)
	if err := m.ApplyConfig(testConfig()); err != nil {
		t.Fatal(err)
	}
	message := messageFor(t, m, "epoch")
	ack := resultFor(t, message, "registered")
	ack["report_epoch"] = "wrong"
	m.HandleResult(encode(t, ack))
	if m.State()["registered"] != false || len(m.Pending(false)) != 2 {
		t.Fatal("wrong epoch registered")
	}
	m.HandleResult(encode(t, resultFor(t, message, "epoch_conflict")))
	if state := m.State(); state["revision"] != "" || state["error_code"] != "epoch_conflict" || state["registered"] != false {
		t.Fatalf("epoch conflict did not invalidate configuration: %v", state)
	}
	oldEpoch := m.State()["report_epoch"]
	if err := m.ApplyConfig(testConfig()); err != nil {
		t.Fatal(err)
	}
	if m.State()["report_epoch"] == oldEpoch {
		t.Fatal("epoch was reused after conflict")
	}
	register(t, m)
}

func TestReportAcknowledgements(t *testing.T) {
	for _, result := range []string{"accepted", "duplicate", "backpressure", "config_stale", "epoch_conflict", "rejected"} {
		t.Run(result, func(t *testing.T) {
			m := readyManager(t)
			report := sample(t, m)
			m.freeze()
			if len(m.Pending(false)) != 1 || m.State()["sequence"] != "1" {
				t.Fatal("more than one in-flight report")
			}
			m.HandleResult(encode(t, resultFor(t, report, result)))
			switch result {
			case "accepted", "duplicate":
				if m.held != "" || len(m.Pending(false)) != 0 || m.State()["registered"] != true {
					t.Fatal("ACK did not release report")
				}
				ack := resultFor(t, sample(t, m), "accepted")
				if ack["sequence"] != "2" {
					t.Fatalf("sequence did not advance: %v", ack)
				}
				m.HandleResult(encode(t, resultFor(t, report, result)))
				if len(m.Pending(false)) != 1 {
					t.Fatal("old ACK removed new report")
				}
			case "backpressure":
				if !reflect.DeepEqual(report, messageFor(t, m, "report")) || m.State()["sequence"] != "1" || m.State()["registered"] != true {
					t.Fatal("backpressure discarded or changed report")
				}
				m.HandleResult(encode(t, resultFor(t, report, "accepted")))
				if m.held != "" {
					t.Fatal("report could not be acknowledged after backpressure")
				}
			default:
				if state := m.State(); state["revision"] != "" || state["registered"] != false || state["error_code"] != result || len(m.Pending(false)) != 0 {
					t.Fatalf("stream not invalidated: %v", state)
				}
				m.freeze()
				if len(m.Pending(false)) != 0 {
					t.Fatal("invalidated stream emitted another report")
				}
				if err := m.ApplyConfig(testConfig()); err != nil {
					t.Fatal(err)
				}
				register(t, m)
				if m.State()["sequence"] != "0" || m.held != "" {
					t.Fatal("reconfiguration did not reset report state")
				}
			}
		})
	}
}

func TestInvalidReportEnvelopesLeavePendingReportIntact(t *testing.T) {
	m := readyManager(t)
	report := sample(t, m)
	for _, change := range []map[string]any{
		{"version": 4}, {"version": "5"}, {"request_id": "unknown"}, {"result": "nonsense"},
		{"result": "registered"}, {"report_epoch": "wrong"}, {"sequence": "0"}, {"sequence": "01"},
	} {
		t.Run(string(encode(t, change)), func(t *testing.T) {
			ack := resultFor(t, report, "accepted")
			for key, value := range change {
				ack[key] = value
			}
			m.HandleResult(encode(t, ack))
			if !reflect.DeepEqual(report, messageFor(t, m, "report")) || m.State()["sequence"] != "1" {
				t.Fatal("invalid ACK changed pending report")
			}
		})
	}
	m.HandleResult(json.RawMessage(`{`))
	if !reflect.DeepEqual(report, messageFor(t, m, "report")) {
		t.Fatal("malformed JSON removed report")
	}
}

func TestPendingRetransmissionKeepsEnvelopeAndSequence(t *testing.T) {
	m := readyManager(t)
	report := sample(t, m)
	if len(m.Pending(true)) != 1 || len(m.Pending(false)) != 0 {
		t.Fatal("ACK wait did not throttle transmission")
	}
	m.mu.Lock()
	m.messages[m.held].Next = time.Now().Add(-time.Second)
	m.mu.Unlock()
	if retry := m.Pending(true); len(retry) != 1 || !reflect.DeepEqual(retry[0], report) {
		t.Fatalf("retry envelope changed: %+v", retry)
	}
	if m.State()["sequence"] != "1" || m.AckTimeout() != 20*time.Second {
		t.Fatal("retry advanced sequence or changed ACK timeout")
	}
}

func TestQueueOverflowEvictsOldestAndReportsLoss(t *testing.T) {
	for _, reason := range []string{"bytes", "age", "all_expired"} {
		t.Run(reason, func(t *testing.T) {
			m := readyManager(t)
			now := time.Now()
			old := batch{Bytes: 100, At: now, Group: "network", Points: []Point{{Name: "network.rx.total"}}}
			fresh := batch{Bytes: 50, At: now, Group: "xray", Points: []Point{{Name: "xray.inbound.connections"}}}
			if reason == "bytes" {
				old.Bytes = maxQueueBytes
			} else {
				old.At = now.Add(-maxQueueAge - time.Second)
			}
			if reason == "all_expired" {
				fresh.At = old.At
			}
			m.queue, m.queueBytes = []batch{old, fresh}, old.Bytes+fresh.Bytes
			m.expireQueue()
			if reason == "all_expired" {
				if m.queue != nil || m.queueBytes != 0 {
					t.Fatal("expired queue retained memory or byte accounting")
				}
			} else if len(m.queue) != 1 || m.queueBytes != fresh.Bytes || m.queue[0].Group != "xray" {
				t.Fatalf("incorrect FIFO eviction: %+v (%d bytes)", m.queue, m.queueBytes)
			}
			if m.lastError != "buffer_overflow" || m.queueErrors["network"].Error != "buffer_overflow" || !m.dirty {
				t.Fatal("overflow not surfaced")
			}
			m.freeze()
			var report Report
			if err := json.Unmarshal(messageFor(t, m, "report").Payload, &report); err != nil {
				t.Fatal(err)
			}
			if report.Groups["network"].Error != "buffer_overflow" {
				t.Fatal("overflow missing from wire report")
			}
			if reason == "all_expired" {
				if len(report.Points) != 0 || report.Groups["xray"].Error != "buffer_overflow" {
					t.Fatal("lost groups or points incorrectly reported")
				}
			} else if len(report.Points) != 1 || report.Points[0].Name != "xray.inbound.connections" {
				t.Fatalf("evicted sample leaked into report: %+v", report.Points)
			}
			if m.queueBytes != 0 || len(m.queueErrors) != 0 {
				t.Fatal("report did not drain queue accounting")
			}
		})
	}
}

func counter(value string, tags map[string]string) Point {
	point := good(value, tags)
	clock := int64(1000)
	point.CounterEpoch, point.Monotonic = "counter-epoch", &clock
	return point
}

func TestDisappearingObjectsClearOnlyTheirCollectorBaselines(t *testing.T) {
	m := readyManager(t)
	first := counter("100", map[string]string{"interface_id": "eth0"})
	second := counter("200", map[string]string{"interface_id": "eth1"})
	xray := counter("300", map[string]string{"inbound_id": "1"})
	at := time.Now()
	m.record("network", Snapshot{At: at, Values: map[string][]Point{"network.rx.total": {first, second}}})
	m.record("xray_inbound", Snapshot{At: at, Values: map[string][]Point{"xray.inbound.uplink.total": {xray}}})
	if len(m.baselines) != 3 {
		t.Fatalf("expected three object baselines: %v", m.baselines)
	}
	m.record("network", Snapshot{At: at, Values: map[string][]Point{"network.rx.total": {first}}})
	if len(m.baselines) != 2 {
		t.Fatal("disappeared interface baseline was retained")
	}
	for _, point := range m.baselines {
		if point.Tags["interface_id"] == "eth1" {
			t.Fatal("removed interface retained")
		}
	}
	m.record("network", Snapshot{At: at, Status: "unavailable"})
	if len(m.baselines) != 1 {
		t.Fatal("empty network snapshot retained stale baselines")
	}
	for _, point := range m.baselines {
		if point.Name != "xray.inbound.uplink.total" {
			t.Fatal("cleanup removed another collector's baseline")
		}
	}
	m.record("network", Snapshot{At: at, Values: map[string][]Point{"network.rx.total": {first}}})
	points := m.queue[len(m.queue)-1].Points
	if points[0].Name != "network.rx.rate" || points[0].Status != "unavailable" || points[0].Value != nil {
		t.Fatalf("returning interface reused stale baseline: %+v", points)
	}
}

func serve(m *Manager, method string, body []byte) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	for _, route := range m.Routes() {
		mux.HandleFunc(route.Method+" "+route.Path, route.Handler)
	}
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, httptest.NewRequest(method, "/api/v1/probe", strings.NewReader(string(body))))
	return recorder
}

func postMessage(t *testing.T, m *Manager, action string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	return serve(m, http.MethodPost, encode(t, Message{Action: action, Payload: encode(t, payload)}))
}

func TestServeHTTPConfigurationAndAcknowledgementFlow(t *testing.T) {
	m := testManager(t)
	response := serve(m, http.MethodGet, nil)
	var view struct {
		Capabilities []string       `json:"capabilities"`
		Pending      []Message      `json:"pending"`
		State        map[string]any `json:"state"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if response.Code != 200 || response.Header().Get("Content-Type") != "application/json" || !reflect.DeepEqual(view.Capabilities, []string{"system", "network", "probe", "xray", "user_inbound"}) || len(view.Pending) != 0 || view.State["registered"] != false {
		t.Fatalf("invalid GET response: %s", response.Body.String())
	}
	if response = postMessage(t, m, "config", testConfig()); response.Code != 200 || strings.TrimSpace(response.Body.String()) != "{}" {
		t.Fatalf("config failed: %d %s", response.Code, response.Body.String())
	}
	for _, step := range []struct{ action, result string }{{"epoch", "registered"}, {"applied", "accepted"}} {
		response = postMessage(t, m, step.action+"_result", resultFor(t, messageFor(t, m, step.action), step.result))
		if response.Code != 200 {
			t.Fatalf("%s: %d %s", step.action, response.Code, response.Body.String())
		}
	}
	report := sample(t, m)
	response = serve(m, http.MethodGet, nil)
	if err := json.Unmarshal(response.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Pending) != 1 || view.Pending[0].Action != "report" || view.State["sequence"] != "1" || len(m.Pending(false)) != 1 {
		t.Fatal("GET omitted or consumed pending report")
	}
	response = postMessage(t, m, "report_result", resultFor(t, report, "accepted"))
	if response.Code != 200 || len(m.Pending(false)) != 0 || m.held != "" {
		t.Fatalf("report ACK failed: %d %s", response.Code, response.Body.String())
	}
}

func TestServeHTTPRejectsInvalidInputAndMethods(t *testing.T) {
	m := testManager(t)
	badConfig := testConfig()
	badConfig.ReportIntervalSeconds = 0
	for _, body := range [][]byte{
		[]byte("{"), []byte("[]"), []byte(strings.Repeat(" ", 2*1024*1024) + "{}"),
		encode(t, Message{Action: "unknown", Payload: json.RawMessage(`{}`)}),
		encode(t, Message{Action: "config", Payload: encode(t, badConfig)}),
		encode(t, Message{Action: "config", Payload: json.RawMessage(`{"unknown":1}`)}),
	} {
		response := serve(m, http.MethodPost, body)
		if response.Code != 400 {
			t.Fatalf("bad input returned %d: %s", response.Code, response.Body.String())
		}
		var failure map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil || failure["error"] == nil || failure["code"] == nil {
			t.Fatalf("missing error envelope: %s", response.Body.String())
		}
	}
	// HEAD is answered by the GET route, as for any Go ServeMux pattern.
	for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		if response := serve(m, method, nil); response.Code != 405 {
			t.Errorf("%s returned %d", method, response.Code)
		}
	}
}

type externalReaderFunc func(context.Context, string) Snapshot

func (f externalReaderFunc) ReadMetrics(ctx context.Context, group string) Snapshot {
	return f(ctx, group)
}

func TestExternalReaderMetricsReachReportAndStopCleanly(t *testing.T) {
	m := New(context.Background(), externalReaderFunc(func(_ context.Context, group string) Snapshot {
		name := "xray.inbound.uplink.total"
		tags := map[string]string{"inbound_id": "1"}
		if group == "user_inbound" {
			name = "xray.user_inbound.uplink.total"
			tags["user_id"] = "2"
		}
		return Snapshot{At: time.Now(), Status: "ok", Values: map[string][]Point{name: {counter("123", tags)}}}
	}))
	t.Cleanup(m.Stop)
	cfg := testConfig()
	cfg.Groups["xray"], cfg.UserDetails = true, true
	if err := m.ApplyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	register(t, m)
	deadline := time.Now().Add(3 * time.Second)
	for {
		m.mu.Lock()
		ready := len(m.baselines) == 2
		m.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("external collectors did not publish samples")
		}
		time.Sleep(time.Millisecond)
	}
	m.freeze()
	var report Report
	if err := json.Unmarshal(messageFor(t, m, "report").Payload, &report); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, point := range report.Points {
		if strings.HasSuffix(point.Name, ".total") {
			if point.Value == nil || *point.Value != "123" || point.Tags["inbound_id"] != "1" {
				t.Fatalf("external sample changed: %+v", point)
			}
			found[point.Name] = true
		}
	}
	if !found["xray.inbound.uplink.total"] || !found["xray.user_inbound.uplink.total"] || report.Groups["xray"].Status != "ok" || report.Groups["user_inbound"].Status != "ok" {
		t.Fatalf("external metrics missing: %+v", report)
	}
	m.Stop()
	if err := m.ApplyConfig(cfg); err == nil {
		t.Fatal("closed manager restarted collectors")
	}
}

func TestStopCancelsBlockedExternalReader(t *testing.T) {
	started, exited := make(chan struct{}), make(chan struct{})
	m := New(context.Background(), externalReaderFunc(func(ctx context.Context, _ string) Snapshot {
		close(started)
		<-ctx.Done()
		close(exited)
		return Snapshot{}
	}))
	t.Cleanup(m.Stop)
	cfg := testConfig()
	cfg.Groups["xray"] = true
	if err := m.ApplyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("reader did not start")
	}
	stopped := make(chan struct{})
	go func() { m.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop failed to cancel collector")
	}
	select {
	case <-exited:
	default:
		t.Fatal("Stop returned before reader exited")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.queue) != 0 {
		t.Fatal("cancelled reader committed a sample")
	}
}

type syncedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestNoObservationsDoesNotWarnAndClearsPriorFailure(t *testing.T) {
	previous := slog.Default()
	var logs syncedBuffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() {
		slog.SetDefault(previous)
		logging.Recovered("probe.collect.user_inbound")
		logging.Recovered("probe.collect.xray_inbound")
	})

	logging.Failure("probe.collect.user_inbound", "error_code", "core_unavailable")
	if !strings.Contains(logs.String(), "Operation unavailable") {
		t.Fatalf("expected prior failure warning, got %q", logs.String())
	}

	m := New(context.Background(), externalReaderFunc(func(_ context.Context, _ string) Snapshot {
		return Snapshot{At: time.Now().UTC(), Status: "unavailable", Error: "no_observations", Values: map[string][]Point{}}
	}))
	t.Cleanup(m.Stop)
	cfg := testConfig()
	cfg.Groups["xray"], cfg.UserDetails = true, true
	if err := m.ApplyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		m.mu.Lock()
		u, uOK := m.groupStatus["user_inbound"]
		x, xOK := m.groupStatus["xray"]
		m.mu.Unlock()
		if uOK && xOK && u.Error == "no_observations" && x.Error == "no_observations" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("idle group status not recorded: user=%+v xray=%+v", u, x)
		}
		time.Sleep(time.Millisecond)
	}
	m.Stop()

	out := logs.String()
	if strings.Contains(out, "error_code=no_observations") {
		t.Fatalf("no_observations logged at info/warn level: %s", out)
	}
	if !strings.Contains(out, "Operation recovered") {
		t.Fatalf("prior failure was not recovered on idle transition: %s", out)
	}
}
