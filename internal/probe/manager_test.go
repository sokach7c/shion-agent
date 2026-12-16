package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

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

func TestNewRevisionStartsReportingWithoutRegistration(t *testing.T) {
	m := readyManager(t)
	first := readReport(t, m.NextReport())
	if first.Revision != "101" || len(first.Points) != 0 {
		t.Fatal("disabled groups did not confirm configuration", first)
	}
	cfg := testConfig()
	cfg.RequestID = "another-request"
	if err := m.ApplyConfig(cfg); err != nil || m.NextReport() != nil {
		t.Fatal("identical config started a new epoch", err)
	}
	cfg.ReportIntervalSeconds++
	if err := m.ApplyConfig(cfg); err == nil {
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

func counter(value string, tags map[string]string) Point {
	point := good(value, tags)
	clock := int64(1000)
	point.CounterEpoch, point.Monotonic = "counter-epoch", &clock
	return point
}

type externalReaderFunc func(context.Context, string) Snapshot

func (f externalReaderFunc) ReadMetrics(ctx context.Context, group string) Snapshot {
	return f(ctx, group)
}

func TestExternalReaderMetricsReachReportAndStopCleanly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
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
		time.Sleep(time.Duration(cfg.ReportIntervalSeconds) * time.Second)
		synctest.Wait()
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
	})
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

}
