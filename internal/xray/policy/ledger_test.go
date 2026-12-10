package policy

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestSQLiteLedgerPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	m := New(path)
	t.Cleanup(m.Stop)
	initial := m.Report()
	generation := initial["generation"].(string)
	if bytes, err := hex.DecodeString(generation); err != nil || len(bytes) != 16 {
		t.Fatal("invalid generation", generation, err)
	}
	if initial["sequence"] != "1" || initial["storage_error"] != false || initial["ledger_protocol"] != 1 || len(initial["records"].([]Usage)) != 0 {
		t.Fatal(initial)
	}
	p := testPolicy()
	authorize(t, m, p)
	s := openSession(t, m, p)
	if err := s.Charge(100, true); err != nil {
		t.Fatal(err)
	}
	if err := s.Charge(50, false); err != nil {
		t.Fatal(err)
	}
	m.traffic.record(150)
	rows := flushUsage(t, m)
	sequence := reportSequence(t, m)
	if sequence <= 1 || len(rows) != 1 || rows[0].Uplink != 100 || rows[0].Downlink != 50 || rows[0].Billed != 150 || rows[0].Connections != 1 {
		t.Fatal(sequence, rows)
	}
	rows[0].Uplink = 999 // Report must not expose the stored usage row for mutation.
	if m.Report()["records"].([]Usage)[0].Uplink != 100 {
		t.Fatal("report aliases durable usage")
	}
	if err := s.Charge(25, true); err != nil {
		t.Fatal(err)
	}
	m.traffic.record(25)
	if reportSequence(t, m) != sequence || m.Report()["records"].([]Usage)[0].Uplink != 100 {
		t.Fatal("report exposed uncommitted usage")
	}
	s.Close()
	m.Stop() // Shutdown, not a test-only flush, must persist the final bytes.
	committed := m.Report()
	finalSequence := reportSequence(t, m)
	if finalSequence <= sequence {
		t.Fatal("shutdown did not advance sequence")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) < 16 || string(raw[:16]) != "SQLite format 3\x00" {
		t.Fatal("not a SQLite ledger", err)
	}
	reopened := New(path)
	t.Cleanup(reopened.Stop)
	report := reopened.Report()
	if !reopened.Healthy() || report["generation"] != generation || reportSequence(t, reopened) != finalSequence {
		t.Fatal(report)
	}
	if !reflect.DeepEqual(report["records"], committed["records"]) || !reflect.DeepEqual(report["client_traffic_days"], committed["client_traffic_days"]) {
		t.Fatal("reopened ledger lost counters", report)
	}
	usage := report["records"].([]Usage)[0]
	if usage.Uplink != 125 || usage.Downlink != 50 || usage.Billed != 175 || usage.Connections != 0 {
		t.Fatal(usage)
	}
	if !reopened.LeaseExpired() {
		t.Fatal("ledger restored an authorization lease")
	}
	authorize(t, reopened, p)
	openSession(t, reopened, p).Close()
	flushUsage(t, reopened)
	if reportSequence(t, reopened) <= finalSequence {
		t.Fatal("reopened sequence did not advance")
	}
	stable := reportSequence(t, reopened)
	flushUsage(t, reopened)
	if reportSequence(t, reopened) != stable {
		t.Fatal("unchanged snapshot advanced sequence")
	}
}

func baseline(m *PolicyManager) Recovery {
	return Recovery{ID: "42", Generation: m.Report()["generation"].(string), Sequence: 100, Stopped: true,
		Traffic: TrafficDays{time.Now().Unix() / 86400: {Bytes: 250}},
		Records: []Usage{{UserUUID: "test-user", InboundID: "2", Uplink: 80, Downlink: 40, Billed: 150, Remainder: 5000, PeriodStart: time.Now().UTC().Add(-time.Hour), ResetSequence: "7", State: "revoked"}},
	}
}
func TestRecoverFreshLedgerPersistsAtomicBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	m := New(path)
	t.Cleanup(m.Stop)
	r := baseline(m)
	if err := m.Recover(r); err != nil {
		t.Fatal(err)
	}
	if err := m.Recover(r); err != nil {
		t.Fatal("identical recovery was not idempotent", err)
	}
	report := m.Report()
	if report["generation"] != r.Generation || report["sequence"] != "100" || report["recovery_id"] != r.ID || !m.RecoveredStopped() || !m.MatchesLedger(r.Generation, r.ID) {
		t.Fatal(report)
	}
	if !reflect.DeepEqual(report["records"], r.Records) || !reflect.DeepEqual(report["client_traffic_days"], r.Traffic) {
		t.Fatal("baseline counters changed", report)
	}
	if !m.LeaseExpired() {
		t.Fatal("recovery renewed the lease")
	}
	conflict := r
	conflict.Stopped = false
	if err := m.Recover(conflict); err == nil {
		t.Fatal("changed recovery accepted")
	}
	m.Stop()
	reopened := New(path)
	t.Cleanup(reopened.Stop)
	if !reopened.Healthy() || !reopened.RecoveredStopped() || !reopened.MatchesLedger(r.Generation, r.ID) || !reflect.DeepEqual(reopened.Report(), report) {
		t.Fatal("baseline did not persist", reopened.Report())
	}
	if err := reopened.Recover(r); err != nil {
		t.Fatal("recovery receipt lost after reopen", err)
	}
}
func TestRecoverRejectsNonFreshLedger(t *testing.T) {
	for _, kind := range []string{"authorized", "used", "live lease", "generation mismatch"} {
		t.Run(kind, func(t *testing.T) {
			m := testManager(t)
			r := baseline(m)
			p := testPolicy()
			switch kind {
			case "authorized":
				if err := m.ApplyAuthorization([]Policy{p}, nil); err != nil {
					t.Fatal(err)
				}
			case "used":
				authorize(t, m, p)
				s := openSession(t, m, p)
				if err := s.Charge(1, true); err != nil {
					t.Fatal(err)
				}
				s.Close()
				flushUsage(t, m)
				m.SetLease(time.Time{})
			case "live lease":
				m.SetLease(time.Now().Add(time.Hour))
			case "generation mismatch":
				r.Generation = "00000000000000000000000000000000"
			}
			before := m.Report()
			if err := m.Recover(r); err == nil {
				t.Fatal("non-fresh recovery accepted")
			}
			if !reflect.DeepEqual(m.Report(), before) || m.RecoveredStopped() {
				t.Fatal("rejected recovery changed ledger")
			}
		})
	}
}
