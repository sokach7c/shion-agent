package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
)

func TestLocalDialFailure(t *testing.T) {
	for cause, want := range map[error]string{syscall.EMFILE: "socket_failed", syscall.ENOBUFS: "socket_failed", syscall.EPERM: "permission_denied", context.Canceled: "round_timeout", syscall.ETIMEDOUT: ""} {
		if got := tcpFailure(&net.OpError{Op: "dial", Err: cause}); got != want {
			t.Fatal(cause, got)
		}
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

func readReport(t *testing.T, data json.RawMessage) Report {
	t.Helper()
	var report Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Epoch == "" || report.RequestID == "" || bytes.Contains(data, []byte(`"sequence"`)) {
		t.Fatal("invalid report envelope", string(data))
	}
	return report
}

func resultFor(t *testing.T, report Report, result string) json.RawMessage {
	t.Helper()
	return encode(t, map[string]any{"version": ProtocolVersion, "request_id": report.RequestID, "result": result})
}

func readyManager(t *testing.T) *Manager {
	t.Helper()
	m := testManager(t)
	if err := m.ApplyConfig(testConfig()); err != nil {
		t.Fatal(err)
	}
	return m
}

func recordSample(m *Manager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.record("memory", Snapshot{At: time.Now(), Values: map[string][]Point{"memory.used": {good("42", nil)}}})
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
			if m.NextReport() != nil || m.epoch != "" {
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

func TestNewRevisionStartsReportingWithoutRegistration(t *testing.T) {
	m := readyManager(t)
	first := readReport(t, m.NextReport())
	if first.Revision != "101" || len(first.Points) != 0 {
		t.Fatal("disabled groups did not confirm configuration", first)
	}
	cfg := testConfig()
	cfg.RequestID = "another-request"
	if err := m.ApplyConfig(cfg); err != nil || m.epoch != first.Epoch || m.NextReport() != nil {
		t.Fatal("identical config started a new epoch", err)
	}
	cfg.ReportIntervalSeconds++
	if err := m.ApplyConfig(cfg); err == nil || m.epoch != first.Epoch {
		t.Fatal("conflicting revision accepted")
	}
	cfg.Revision = "102"
	if err := m.ApplyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	second := readReport(t, m.NextReport())
	if second.Epoch == first.Epoch || second.Revision != "102" {
		t.Fatal(second)
	}
	if m.HandleResult(resultFor(t, first, "config_stale")) || !m.HandleResult(resultFor(t, second, "config_stale")) {
		t.Fatal("only the current stale report should request a refresh")
	}
}

func TestBackpressureRetriesFreshReportAndExpiresOldBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := readyManager(t)
		recordSample(m)
		first := m.NextReport()
		report := readReport(t, first)
		for range 2 {
			m.HandleResult(resultFor(t, report, "backpressure"))
			time.Sleep(retryDelay - time.Second)
			if m.NextReport() != nil {
				t.Fatal("ignored backpressure")
			}
			time.Sleep(time.Second)
			if !bytes.Equal(m.NextReport(), first) {
				t.Fatal("retry lost samples")
			}
		}
		m.HandleResult(resultFor(t, report, "backpressure"))
		time.Sleep(retryDelay)
		recordSample(m)
		next := readReport(t, m.NextReport())
		if next.RequestID == report.RequestID || len(next.Points) != 1 || next.Points[0].At == report.Points[0].At {
			t.Fatal("old batch retained after expiry", next)
		}
	})
}

func TestLostAndMalformedRepliesDoNotBlockSampling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := readyManager(t)
		recordSample(m)
		first := readReport(t, m.NextReport())
		for _, invalid := range []json.RawMessage{json.RawMessage(`{`), resultFor(t, first, "unexpected"), json.RawMessage(`{"version":5,"request_id":"other","result":"config_stale"}`)} {
			if m.HandleResult(invalid) {
				t.Fatal("invalid reply requested configuration")
			}
		}
		time.Sleep(5 * time.Second)
		recordSample(m)
		second := readReport(t, m.NextReport())
		if second.RequestID == first.RequestID || second.Epoch != first.Epoch || len(second.Points) != 1 {
			t.Fatal("new samples blocked", second)
		}
		m.HandleResult(resultFor(t, first, "backpressure"))
		m.HandleResult(resultFor(t, second, "accepted"))
		time.Sleep(retryDelay)
		if m.NextReport() != nil {
			t.Fatal("accepted report was retried")
		}
	})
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
			if m.queueErrors["network"].Error != "buffer_overflow" || !m.dirty {
				t.Fatal("overflow not surfaced")
			}
			report := readReport(t, m.NextReport())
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
	m.mu.Lock()
	m.nextReport = time.Time{}
	m.mu.Unlock()
	report := readReport(t, m.NextReport())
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

func TestReportBacklogDrainsWithoutWaitingForReply(t *testing.T) {
	m := readyManager(t)
	for range 2 {
		m.queue = append(m.queue, batch{At: time.Now(), Points: []Point{good("1", nil)}, Bytes: MaxReportBytes / 2})
		m.queueBytes += MaxReportBytes / 2
	}
	first := readReport(t, m.NextReport())
	second := readReport(t, m.NextReport())
	if first.RequestID == second.RequestID || len(first.Points) != 1 || len(second.Points) != 1 || m.queueBytes != 0 {
		t.Fatal("backlog did not drain")
	}
}

func TestUserChurnPreservesHostSamples(t *testing.T) {
	m := readyManager(t)
	for _, group := range []string{"system", "network", "probe"} {
		m.queue = append(m.queue, batch{At: time.Now(), Bytes: 256, Group: group})
		m.queueBytes += 256
	}
	for range 8 {
		m.queue = append(m.queue, batch{At: time.Now(), Bytes: 1 << 20, Group: "user_inbound"})
		m.queueBytes += 1 << 20
	}
	m.expireQueue()
	if len(m.queue) != 10 || m.queueBytes > maxQueueBytes || len(m.queueErrors) != 1 || m.queueErrors["user_inbound"].Error != "buffer_overflow" {
		t.Fatal(m.queueBytes, m.queueErrors)
	}
}
