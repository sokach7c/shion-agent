package policy

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/securechan"
)

func TestLargeRecoveryAuthorizationAndArchive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	manager := New(path)
	recovery := baseline(manager)
	for index := 1; index < 18000; index++ {
		usage := recovery.Records[0]
		usage.UserUUID = fmt.Sprintf("00000000-0000-4000-8000-%012d", index)
		recovery.Records = append(recovery.Records, usage)
	}
	recovery.Total, recovery.Digest = len(recovery.Records), baselineDigest(recovery)
	chunk := recovery
	chunk.Records = recovery.Records[:4095]
	if manager.Recover(chunk) == nil {
		t.Fatal("short non-final page")
	}
	for offset := 0; offset < recovery.Total; offset += 4096 {
		chunk.Offset, chunk.Records = offset, recovery.Records[offset:min(offset+4096, recovery.Total)]
		if err := manager.Recover(chunk); err != nil {
			t.Fatal(err)
		}
	}
	for cycle := range 2 {
		if cycle > 0 {
			manager = New(path)
		}
		authorize(t, manager, testPolicy())
		rows := flushUsage(t, manager)
		body, err := json.Marshal(map[string]any{"type": "xray_sync", "payload": map[string]any{"data": map[string]any{"usage": manager.Report()}}})
		if err != nil || len(rows) != 1 || rows[0].Billed != 150 || len(body)+securechan.EnvelopeOverhead > 4<<20 {
			t.Fatal(len(rows), len(body), err)
		}
		if cycle > 0 {
			if err := manager.ApplyAuthorization(nil, nil); err != nil {
				t.Fatal(err)
			}
			if len(flushUsage(t, manager)) != 1 {
				t.Fatal("unconfirmed revocation lost")
			}
			manager.Acknowledge(recovery.Generation, manager.Report()["sequence"].(string))
			if len(flushUsage(t, manager)) != 0 {
				t.Fatal("revocation not archived")
			}
		}
		if err := manager.Stop(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNormalReportFrameBudgetAndStablePaging(t *testing.T) {
	manager := testManager(t)
	usage := baseline(manager).Records[0]
	manager.durableMu.Lock()
	for index := range 18000 {
		usage.UserUUID = fmt.Sprintf("00000000-0000-4000-8000-%012d", index)
		manager.durable[key(usage.UserUUID, usage.InboundID)] = usage
	}
	usage.UserUUID, usage.State = "zz-active", "active"
	manager.durable[key(usage.UserUUID, usage.InboundID)] = usage
	manager.durableMu.Unlock()
	rows := manager.Report()["records"].([]Usage)
	if len(rows) != 4096 || rows[0].UserUUID != "zz-active" || !reflect.DeepEqual(rows, manager.Report()["records"]) {
		t.Fatal("unstable report page")
	}
	body, err := json.Marshal(map[string]any{"type": "xray_sync", "payload": map[string]any{"data": map[string]any{"usage": manager.Report()}}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := securechan.DeriveSession(make([]byte, 32), make([]byte, 32), make([]byte, 32), false)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := session.Encrypt(body)
	if err != nil || len(frame) > 4<<20 {
		t.Fatal(len(frame), err)
	}
}

func TestAcknowledgedPageAdvancesWithMaximumActiveAccounts(t *testing.T) {
	manager := testManager(t)
	policies := make([]Policy, 1024)
	for batch := range 5 {
		for index := range policies {
			grant := testPolicy()
			grant.UserUUID = fmt.Sprintf("00000000-0000-4000-8000-%012d", batch*len(policies)+index)
			grant.Email = "shion:" + grant.UserUUID
			policies[index] = grant
		}
		if err := manager.ApplyAuthorization(policies, nil); err != nil {
			t.Fatal(err)
		}
	}
	first := flushUsage(t, manager)
	report := manager.Report()
	manager.Acknowledge(report["generation"].(string), report["sequence"].(string))
	second := flushUsage(t, manager)
	seen := map[string]bool{}
	for _, usage := range append(first, second...) {
		seen[usage.UserUUID] = true
	}
	if len(first) != 4096 || len(second) != 2048 || len(seen) != 5*len(policies) {
		t.Fatal("accounts missing from report", len(first), len(second), len(seen))
	}
}

func TestFinalCommitFailureRetainsDirtyUsage(t *testing.T) {
	manager := testManager(t)
	authorize(t, manager, testPolicy())
	if err := manager.store.db.Close(); err != nil {
		t.Fatal(err)
	}
	if manager.Stop() == nil || manager.Stop() == nil || !manager.accounts["test-user:2"].dirty {
		t.Fatal("lost commit fault or dirty usage")
	}
	faulted := testManager(t)
	faulted.fault.Store(true)
	if faulted.Stop() == nil {
		t.Fatal("silent fault")
	}
}

func TestRecoveredFutureResetDayChangesWithoutCounterLoss(t *testing.T) {
	manager := testManager(t)
	recovery := baseline(manager)
	now := time.Now().UTC()
	recovery.Records[0].NextReset = nextMonthly(now, 15)
	if err := manager.Recover(recovery); err != nil {
		t.Fatal(err)
	}
	grant := testPolicy()
	grant.MonthlyReset = true
	authorize(t, manager, grant)
	usage := flushUsage(t, manager)[0]
	if usage.Billed != 150 || !usage.NextReset.Equal(nextMonthly(now, 1)) {
		t.Fatal(usage)
	}
	offline := testManager(t)
	prior := baseline(offline)
	prior.Records[0].PeriodStart = now.AddDate(0, -3, 0)
	prior.Records[0].NextReset = now.AddDate(0, -2, 0)
	if err := offline.Recover(prior); err != nil {
		t.Fatal(err)
	}
	authorize(t, offline, grant)
	if reset := flushUsage(t, offline)[0]; reset.Billed != 0 || reset.Remainder != 0 || !reset.NextReset.Equal(nextMonthly(now, 1)) {
		t.Fatal(reset)
	}
	for _, year := range []int{2024, 2025} {
		last := time.Date(year, 3, 0, 0, 0, 0, 0, time.UTC)
		for day := 28; day <= 31; day++ {
			if nextMonthly(last.AddDate(0, 0, -27), day).Day() != min(day, last.Day()) {
				t.Fatal(year, day)
			}
		}
	}
}

func TestLegacySQLiteTrafficUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	manager := New(path)
	manager.Stop()
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	day := time.Now().Unix() / 86400
	if _, err = database.Exec(`ALTER TABLE usage_accounts DROP COLUMN archived; PRAGMA user_version=1; UPDATE ledger_meta SET sequence=9, traffic_days=?`, fmt.Sprintf(`{"%d":{"bytes":"123"}}`, day)); err != nil {
		t.Fatal(err)
	}
	if err = database.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		upgraded := New(path)
		report := upgraded.Report()
		upgraded.Stop()
		if report["sequence"] != "10" || report["storage_error"] != false || report["client_traffic_days"].(TrafficDays)[day].Legacy != 123 {
			t.Fatal(report)
		}
	}
}

func TestSamplingFailureAndFinalFlush(t *testing.T) {
	manager := testManager(t)
	manager.SetClientTraffic(ClientTrafficPolicy{Limit: 1000, ResetDay: 1, Percent: 100})
	manager.traffic.mu.Lock()
	manager.traffic.read = func() (map[string][2]uint64, error) { return nil, nil }
	manager.traffic.mu.Unlock()
	manager.traffic.sample(time.Now())
	if manager.allowClientTraffic() || manager.Report()["client_traffic_sample_error"] != true {
		t.Fatal("empty sample admitted")
	}
	manager.traffic.mu.Lock()
	manager.traffic.read = func() (map[string][2]uint64, error) { return nil, os.ErrPermission }
	manager.traffic.mu.Unlock()
	manager.traffic.sample(time.Now())
	if manager.allowClientTraffic() {
		t.Fatal("failed sample admitted")
	}
	manager.traffic.mu.Lock()
	manager.traffic.read = func() (map[string][2]uint64, error) { return map[string][2]uint64{"test": {11, 22}}, nil }
	manager.traffic.mu.Unlock()
	manager.Stop()
	report := manager.Report()
	if report["client_traffic_sample_error"] != false || report["client_traffic_days"].(TrafficDays)[time.Now().Unix()/86400] != (DayTraffic{Rx: 11, Tx: 22}) {
		t.Fatal(report)
	}
}

func TestRecoveryChunksAreAtomicAndRestartable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	manager := New(path)
	t.Cleanup(func() { manager.Stop() })
	recovery := baseline(manager)
	for index := 1; index < 4097; index++ {
		usage := recovery.Records[0]
		usage.UserUUID = fmt.Sprintf("user-%d", index)
		recovery.Records = append(recovery.Records, usage)
	}
	recovery.Total = len(recovery.Records)
	recovery.Digest = baselineDigest(recovery)
	first, last := recovery, recovery
	first.Records = recovery.Records[:4096]
	last.Offset, last.Records = 4096, recovery.Records[4096:]
	if manager.Recover(last) == nil {
		t.Fatal("accepted missing first chunk")
	}
	if err := manager.Recover(first); err != nil {
		t.Fatal(err)
	}
	if manager.Report()["recovery_cursor"] != 4096 || manager.Report()["sequence"] != "1" {
		t.Fatal("partial commit")
	}
	last.Records[0].Billed++
	if manager.Recover(last) == nil || manager.Report()["sequence"] != "1" {
		t.Fatal("accepted corrupt baseline")
	}
	last.Records[0].Billed--
	if err := manager.Recover(first); err != nil {
		t.Fatal(err)
	}
	if err := manager.Recover(last); err != nil {
		t.Fatal(err)
	}
	manager.Stop()
	reopened := New(path)
	t.Cleanup(func() { reopened.Stop() })
	report := reopened.Report()
	if report["sequence"] != "100" || report["recovery_digest"] != recovery.Digest || len(report["records"].([]Usage)) != 0 || len(reopened.durable) != 4097 {
		t.Fatal("baseline not durable")
	}
}

func TestSQLiteLedgerPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	m := New(path)
	t.Cleanup(func() { m.Stop() })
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
	addTraffic(m, 100, 50)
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
	addTraffic(m, 25, 0)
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
	t.Cleanup(func() { reopened.Stop() })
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
		Traffic: TrafficDays{time.Now().Unix() / 86400: {Rx: 200, Tx: 50}},
		Records: []Usage{{UserUUID: "test-user", InboundID: "2", Uplink: 80, Downlink: 40, Billed: 150, Remainder: 5000, PeriodStart: time.Now().UTC().Add(-time.Hour), ResetSequence: "7", State: "revoked"}},
	}
}
func TestControllerBaselineDigest(t *testing.T) {
	recovery := baseline(testManager(t))
	recovery.Generation = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	recovery.Traffic = TrafficDays{20000: {Rx: 200, Tx: 50, Legacy: 123}}
	recovery.Records[0].PeriodStart = time.Date(2026, 1, 1, 0, 0, 0, 123000000, time.UTC)
	if got := baselineDigest(recovery); got != "1c88c03bc2655578accb849df0eb8eb9fa0f095b94e84ad72e85aaaeb927339b" {
		t.Fatal(got)
	}
}

func TestRecoverFreshLedgerPersistsAtomicBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	m := New(path)
	t.Cleanup(func() { m.Stop() })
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
	t.Cleanup(func() { reopened.Stop() })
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
