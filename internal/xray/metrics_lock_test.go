package xray

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// A publication holding the runtime lock must not stall the probe loop.
func TestReadMetricsDoesNotWaitOutLongApply(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "state.json"))
	t.Cleanup(func() { _ = m.Close() })
	m.mu.Lock()
	started := time.Now()
	snapshot := m.ReadMetrics(context.Background(), "xray_inbound")
	elapsed := time.Since(started)
	m.mu.Unlock()
	if snapshot.Status != "unavailable" || elapsed < metricsLockWait || elapsed > metricsLockWait+time.Second {
		t.Fatal("busy core sample", snapshot.Status, elapsed)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.mu.Lock()
	started = time.Now()
	_ = m.ReadMetrics(ctx, "xray_inbound")
	m.mu.Unlock()
	if time.Since(started) > 100*time.Millisecond {
		t.Fatal("cancelled sample kept waiting")
	}
	// Once the lock is free, sampling proceeds normally.
	if snapshot := m.ReadMetrics(context.Background(), "xray_inbound"); snapshot.At.IsZero() {
		t.Fatal("sample not produced")
	}
}

func TestInboundMetricIDsParsedOncePerPublication(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "state.json"))
	t.Cleanup(func() { _ = m.Close() })
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.inboundMetricIDs(); ok {
		t.Fatal("metrics without publication")
	}
	p := &Publication{Config: `{"_shion":{"metrics":{"inbound":{"in-a":"11"}}}}`}
	m.state.Publication = p
	ids, ok := m.inboundMetricIDs()
	if !ok || ids["in-a"] != "11" {
		t.Fatal(ids, ok)
	}
	p.Config = "not json" // cached for this publication; a new publication is reparsed
	if ids, ok := m.inboundMetricIDs(); !ok || ids["in-a"] != "11" {
		t.Fatal("cache not reused", ids, ok)
	}
	m.state.Publication = &Publication{Config: "not json"}
	if _, ok := m.inboundMetricIDs(); ok {
		t.Fatal("invalid publication accepted")
	}
}
