package policy

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"testing/synctest"
	"time"
)

func TestNormalReportFrameBudgetAndActivePriority(t *testing.T) {
	manager := testManager(t)
	usage := Usage{InboundID: "2", State: "revoked"}
	manager.durableMu.Lock()
	for index := range 18000 {
		usage.UserUUID = fmt.Sprintf("00000000-0000-4000-8000-%012d", index)
		manager.durable[key(usage.UserUUID, usage.InboundID)] = usage
	}
	usage.UserUUID, usage.State = "zz-active", "active"
	manager.durable[key(usage.UserUUID, usage.InboundID)] = usage
	manager.durableMu.Unlock()
	rows := manager.Report()["records"].([]Usage)
	if len(rows) != 4096 || rows[0].UserUUID != "zz-active" || reflect.DeepEqual(rows, manager.Report()["records"]) {
		t.Fatal("report failed to rotate history")
	}
	body, err := json.Marshal(map[string]any{"type": "xray_sync", "payload": map[string]any{"data": map[string]any{"usage": manager.Report()}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > 4<<20 {
		t.Fatal(len(body))
	}
}

func TestReportRotatesWithMaximumActiveAccounts(t *testing.T) {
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
	second := flushUsage(t, manager)
	seen := map[string]bool{}
	for _, usage := range append(first, second...) {
		seen[usage.UserUUID] = true
	}
	if len(first) != 4096 || len(second) != 4096 || len(seen) != 5*len(policies) {
		t.Fatal("accounts missing from report", len(first), len(second), len(seen))
	}
}

func TestWriterReopensAfterTransientStartupFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	owner := New(path)
	retry := New(path)
	defer retry.Stop()
	if retry.Healthy() || retry.Report()["storage_error"] != true {
		t.Fatal("concurrent database owner was ignored")
	}
	if err := owner.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := retry.flush(); err != nil || !retry.Healthy() {
		t.Fatal("writer failed to reopen", err)
	}
	authorize(t, retry, testPolicy())
	flushUsage(t, retry)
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
}

func TestBaselineRestoresAndRaisesCounters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	if err := os.WriteFile(path, []byte("corrupted database"), 0600); err != nil {
		t.Fatal(err)
	}
	m := New(path)
	defer m.Stop()
	p := testPolicy()
	p.BaselinePeriodStart = time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond).Format(time.RFC3339Nano)
	p.BaselineUplink, p.BaselineDownlink, p.BaselineBilled = 80, 40, 150
	authorize(t, m, p)
	session := openSession(t, m, p)
	if err := session.Charge(5, true); err != nil {
		t.Fatal(err)
	}
	p.BaselineDownlink = 48
	authorize(t, m, p)
	got := flushUsage(t, m)[0]
	if got.Uplink != 85 || got.Downlink != 48 || got.Billed != 155 || got.PeriodStart.Format(time.RFC3339Nano) != p.BaselinePeriodStart {
		t.Fatal(got)
	}
	p.ResetSequence, p.BaselineBilled, p.BaselineUplink, p.BaselineDownlink = "22", 1, 1, 0
	authorize(t, m, p)
	if got = flushUsage(t, m)[0]; got.Billed != 1 || got.Uplink != 1 || got.Downlink != 0 {
		t.Fatal(got)
	}
}

func TestTrafficDayRolloverSurvivesClockRollbackAndRestart(t *testing.T) {
	m := testManager(t)
	today := time.Now().Unix() / 86400
	baseline := TrafficDays{}
	for day := today - 30; day <= today; day++ {
		baseline[day] = DayTraffic{Rx: 1}
	}
	policy := ClientTrafficPolicy{ResetDay: 1, BaselineDays: baseline}
	m.SetClientTraffic(policy)
	flushUsage(t, m)

	// Cross UTC midnight, then refresh the policy and flush on the previous day.
	m.traffic.mu.Lock()
	m.traffic.addLocked(time.Unix((today+1)*86400, 0), 2, 0)
	m.traffic.mu.Unlock()
	m.SetClientTraffic(policy)
	if err := m.Stop(); err != nil {
		t.Fatal(err)
	}
	reopened := New(m.path)
	defer reopened.Stop()
	days := reopened.Report()["client_traffic_days"].(TrafficDays)
	if len(days) != 31 || days[today+1].Rx != 2 || days[today-29].Rx != 1 || days[today-30].Rx != 0 {
		t.Fatal("incorrect traffic retention after restart", days)
	}
}

func TestTrafficBaselineBlocksAfterReinstall(t *testing.T) {
	m := testManager(t)
	day := time.Now().Unix() / 86400
	policy := ClientTrafficPolicy{Limit: 100, Percent: 80, ResetDay: 1, CountMode: CountOneWay, BaselineDays: TrafficDays{day: {Rx: 75, Tx: 70}}}
	m.SetClientTraffic(policy)
	if !m.allowClientTraffic() {
		t.Fatal("one-way usage incorrectly summed")
	}
	addTraffic(m, 10, 0)
	policy.BaselineDays[day] = DayTraffic{Rx: 70, Tx: 73}
	m.SetClientTraffic(policy)
	flushUsage(t, m)
	if m.allowClientTraffic() || m.Report()["client_traffic_days"].(TrafficDays)[day] != (DayTraffic{Rx: 85, Tx: 73}) {
		t.Fatal(m.Report())
	}
}

func TestBaselineAheadOfAgentAtMonthlyBoundary(t *testing.T) {
	now := time.Date(2026, 1, 31, 23, 59, 59, 0, time.UTC)
	wantNext := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for _, skew := range []time.Duration{time.Second, 2 * time.Second} {
		start := now.Add(skew)
		a := newAccount(Usage{})
		a.policy = testPolicy()
		a.policy.MonthlyReset = true
		a.policy.BaselinePeriodStart = start.Format(time.RFC3339Nano)
		a.policy.BaselineBilled = 150
		a.alignBaseline(now)
		if !a.usage.PeriodStart.Equal(start) || !a.usage.NextReset.Equal(wantNext) {
			t.Fatalf("skew %s: unexpected monthly period %+v", skew, a.usage)
		}
		a.advance(start)
		if a.usage.Billed != 150 {
			t.Fatalf("skew %s: baseline reset when agent reached midnight", skew)
		}
	}
}

func TestBaselineMonthlyBoundaryAndResetDayChange(t *testing.T) {
	manager := testManager(t)
	now := time.Now().UTC()
	grant := testPolicy()
	grant.BaselinePeriodStart = now.Add(-time.Hour).Format(time.RFC3339Nano)
	grant.BaselineNextReset = nextMonthly(now, 15).Format(time.RFC3339Nano)
	grant.BaselineBilled = 150
	grant.MonthlyReset = true
	authorize(t, manager, grant)
	usage := flushUsage(t, manager)[0]
	if usage.Billed != 150 || !usage.NextReset.Equal(nextMonthly(now, 1)) {
		t.Fatal(usage)
	}
	offline := testManager(t)
	grant.BaselinePeriodStart = now.AddDate(0, -3, 0).Format(time.RFC3339Nano)
	grant.BaselineNextReset = now.AddDate(0, -2, 0).Format(time.RFC3339Nano)
	authorize(t, offline, grant)
	authorize(t, offline, grant)
	session := openSession(t, offline, grant)
	if err := session.Charge(3, true); err != nil {
		t.Fatal(err)
	}
	authorize(t, offline, grant)
	if reset := flushUsage(t, offline)[0]; reset.Billed != 3 || !reset.NextReset.Equal(nextMonthly(now, 1)) {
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

func TestSQLiteUpgradePreservesCountersAndSourceBindings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	day := time.Now().Unix() / 86400
	_, err = database.Exec(fmt.Sprintf(`PRAGMA application_id=%d; PRAGMA user_version=2;
        CREATE TABLE ledger_meta(traffic_days TEXT);
        INSERT INTO ledger_meta VALUES ('{"%d":{"rx":"45","tx":"23"}}');
        CREATE TABLE usage_accounts(user_uuid,inbound_id,uplink,downlink,billed_bytes,period_start,next_reset,reset_sequence,connections,state);
        INSERT INTO usage_accounts VALUES('test-user','2',3,4,7,'2025-01-01T00:00:00Z','0001-01-01T00:00:00Z','0',0,'active');
        %s INSERT INTO source_ips(user_id, inbound_id,address) VALUES ('1','2','192.0.2.1');`, ledgerApplicationID, day, sourceSchema))
	if err != nil {
		t.Fatal(err)
	}
	database.Close()
	for range 2 {
		m := New(path)
		report := m.Report()
		result, err := m.SourceBindings(t.Context(), SourceRequest{Action: "list", UserID: "1", InboundID: "2"})
		m.Stop()
		if err != nil || result["count"] != 1 || report["storage_error"] != false || report["client_traffic_days"].(TrafficDays)[day].Rx != 45 || report["records"].([]Usage)[0].Billed != 7 {
			t.Fatal(report, result, err)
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
	if !manager.allowClientTraffic() || manager.Report()["client_traffic_sample_error"] != true {
		t.Fatal("single failure should be reported without blocking traffic")
	}
	manager.SetClientTraffic(ClientTrafficPolicy{ResetDay: 1})
	if !manager.allowClientTraffic() {
		t.Fatal("sampling failure blocked unlimited traffic")
	}
	manager.SetClientTraffic(ClientTrafficPolicy{Limit: 1000, ResetDay: 1, Percent: 100})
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

func TestSQLiteLedgerPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	m := New(path)
	t.Cleanup(func() { m.Stop() })
	initial := m.Report()
	if initial["storage_error"] != false || initial["ledger_protocol"] != 1 || len(initial["records"].([]Usage)) != 0 {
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
	if len(rows) != 1 || rows[0].Uplink != 100 || rows[0].Downlink != 50 || rows[0].Billed != 150 || rows[0].Connections != 1 {
		t.Fatal(rows)
	}
	rows[0].Uplink = 999 // Report must not expose the stored usage row for mutation.
	if m.Report()["records"].([]Usage)[0].Uplink != 100 {
		t.Fatal("report aliases durable usage")
	}
	if err := s.Charge(25, true); err != nil {
		t.Fatal(err)
	}
	addTraffic(m, 25, 0)
	if m.Report()["records"].([]Usage)[0].Uplink != 100 {
		t.Fatal("report exposed uncommitted usage")
	}
	s.Finish()
	m.Stop() // Shutdown, not a test-only flush, must persist the final bytes.
	committed := m.Report()
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) < 16 || string(raw[:16]) != "SQLite format 3\x00" {
		t.Fatal("not a SQLite ledger", err)
	}
	reopened := New(path)
	t.Cleanup(func() { reopened.Stop() })
	report := reopened.Report()
	if !reopened.Healthy() {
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
	openSession(t, reopened, p).Finish()
	flushUsage(t, reopened)
}

func TestWriterRetriesWithoutDisconnecting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := testManager(t)
		p := testPolicy()
		authorize(t, m, p)
		s := openSession(t, m, p)
		if err := s.Charge(20, true); err != nil {
			t.Fatal(err)
		}
		// Let several real writer ticks fail, including the former 15-second cutoff.
		if _, err := m.store.db.Exec(`CREATE TEMP TRIGGER fail_write BEFORE INSERT ON usage_accounts BEGIN SELECT RAISE(ABORT,'temporary'); END`); err != nil {
			t.Fatal(err)
		}
		time.Sleep(16 * time.Second)
		synctest.Wait()
		if m.Report()["storage_error"] != true || len(m.Report()["records"].([]Usage)) != 0 || !s.account.dirty || s.ctx.Err() != nil {
			t.Fatal("transient failure blocked active user")
		}
		if _, err := m.store.db.Exec(`DROP TRIGGER fail_write`); err != nil {
			t.Fatal(err)
		}
		if err := s.Charge(30, false); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		rows := m.Report()["records"].([]Usage)
		if len(rows) != 1 || rows[0].Billed != 50 || rows[0].Connections != 1 || s.ctx.Err() != nil {
			t.Fatal(rows)
		}
		if err := m.Stop(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRevokedUsageSurvivesReauthorization(t *testing.T) {
	m := testManager(t)
	p, q := testPolicy(), testPolicy()
	q.UserUUID, q.Email, q.UserID = "other", "shion:other", "2"
	if err := m.ApplyAuthorization([]Policy{p, q}, nil); err != nil {
		t.Fatal(err)
	}
	m.SetLease(time.Now().Add(time.Hour))
	s := openSession(t, m, p)
	if err := s.Charge(7, true); err != nil {
		t.Fatal(err)
	}
	s.Finish()
	authorize(t, m, q)
	if len(m.Observations()) != 2 || len(m.Observations()) != 1 {
		t.Fatal("terminal observation must be emitted once")
	}
	flushUsage(t, m)
	authorize(t, m, p)
	if row := flushUsage(t, m)[0]; row.Billed != 7 {
		t.Fatal("lost usage", row)
	}
}
