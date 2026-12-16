package policy

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func testPolicy() Policy {
	now := time.Now().UTC()
	return Policy{UserID: "1", UserUUID: "test-user", InboundID: "2", Tag: "managed-in", Email: "shion:test-user", CredentialVersion: 1, StartsAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Multiplier: 10000, Direction: "total", ResetDay: 1, ResetSequence: "0"}
}
func testManager(t *testing.T) *PolicyManager {
	t.Helper()
	m := New(filepath.Join(t.TempDir(), "usage.db"))
	m.traffic.mu.Lock()
	m.traffic.read = func() (map[string][2]uint64, error) { return map[string][2]uint64{"test": {}}, nil }
	m.traffic.mu.Unlock()
	m.traffic.sample(time.Now())
	t.Cleanup(func() { m.Stop() })
	if !m.Healthy() {
		t.Fatal("ledger initialization failed", m.HealthReason())
	}
	return m
}
func authorize(t *testing.T, m *PolicyManager, p Policy) {
	t.Helper()
	if err := m.ApplyAuthorization([]Policy{p}, []InboundGuard{{Tag: p.Tag}}); err != nil {
		t.Fatal(err)
	}
	m.SetLease(time.Now().Add(time.Hour))
}
func openSession(t *testing.T, m *PolicyManager, p Policy) *Session {
	t.Helper()
	s, err := m.Open(context.Background(), p.Tag, p.Email, "192.0.2.1", func() {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Finish)
	return s
}
func flushUsage(t *testing.T, m *PolicyManager) []Usage {
	t.Helper()
	if err := m.flush(); err != nil {
		t.Fatal(err)
	}
	return m.Report()["records"].([]Usage)
}
func TestAuthorizationAdmission(t *testing.T) {
	for _, state := range []string{"active", "pending", "expired", "revoked", "exhausted"} {
		t.Run(state, func(t *testing.T) {
			m := testManager(t)
			p := testPolicy()
			switch state {
			case "pending":
				p.StartsAt = time.Now().Add(time.Hour)
				p.ExpiresAt = p.StartsAt.Add(time.Hour)
			case "expired":
				p.ExpiresAt = time.Now().Add(-time.Minute)
			case "exhausted":
				p.TrafficLimit = 10
			}
			authorize(t, m, p)
			if state == "revoked" || state == "exhausted" {
				s := openSession(t, m, p)
				if state == "revoked" {
					if err := m.ApplyAuthorization(nil, []InboundGuard{{Tag: p.Tag}}); err != nil {
						t.Fatal(err)
					}
				} else if err := s.Charge(10, true); err != nil {
					t.Fatal(err)
				}
				select {
				case <-s.ctx.Done():
				default:
					t.Fatal("existing session was not revoked")
				}
				s.Finish()
			}
			s, err := m.Open(context.Background(), p.Tag, p.Email, "192.0.2.1", func() {})
			if state == "active" {
				if err != nil {
					t.Fatal("valid user rejected", err)
				}
				s.Finish()
			} else if err == nil {
				s.Finish()
				t.Fatal("inactive user admitted")
			}
			rows := flushUsage(t, m)
			if len(rows) != 1 || rows[0].State != state {
				t.Fatal("reported admission state", rows)
			}
		})
	}
}
func TestConnectionLimitAndLease(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	p.ConnectionLimit = 1
	authorize(t, m, p)
	s := openSession(t, m, p)
	if extra, err := m.Open(context.Background(), p.Tag, p.Email, "192.0.2.1", func() {}); err == nil {
		extra.Finish()
		t.Fatal("connection limit ignored")
	}
	s.Finish()
	next := openSession(t, m, p)
	m.SetKeepOffline(false)
	m.SetLease(time.Now().Add(-time.Second))
	if err := next.Charge(1, true); err == nil {
		t.Fatal("expired lease allowed traffic")
	}
	if extra, err := m.Open(context.Background(), p.Tag, p.Email, "192.0.2.1", func() {}); err == nil {
		extra.Finish()
		t.Fatal("expired lease admitted session")
	}
}
func TestValidatePoliciesRejectsInvalidPolicies(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Policy)
	}{
		{"user ID", func(p *Policy) { p.UserID = "01" }},
		{"inbound ID", func(p *Policy) { p.InboundID = "0" }},
		{"missing UUID", func(p *Policy) { p.UserUUID = "" }},
		{"missing tag", func(p *Policy) { p.Tag = "" }},
		{"unmanaged identity", func(p *Policy) { p.Email = "anonymous" }},
		{"route identity", func(p *Policy) { p.Email = RouteIdentity }},
		{"invalid period", func(p *Policy) { p.ExpiresAt = p.StartsAt }},
		{"negative quota", func(p *Policy) { p.TrafficLimit = -1 }},
		{"negative speed", func(p *Policy) { p.SpeedLimit = -1 }},
		{"negative connections", func(p *Policy) { p.ConnectionLimit = -1 }},
		{"zero multiplier", func(p *Policy) { p.Multiplier = 0 }},
		{"large multiplier", func(p *Policy) { p.Multiplier = 100000001 }},
		{"direction", func(p *Policy) { p.Direction = "both" }},
		{"reset day", func(p *Policy) { p.ResetDay = 32 }},
		{"reset sequence", func(p *Policy) { p.ResetSequence = "invalid" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testPolicy()
			tc.edit(&p)
			if err := ValidatePolicies([]Policy{p}); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
	p := testPolicy()
	if err := ValidatePolicies([]Policy{p}); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePolicies([]Policy{p, p}); err == nil {
		t.Fatal("duplicate billing key accepted")
	}
	duplicate := p
	duplicate.UserUUID = "another-user"
	if err := ValidatePolicies([]Policy{p, duplicate}); err == nil {
		t.Fatal("duplicate identity accepted")
	}
	if err := ValidatePolicies(make([]Policy, 1025)); err == nil {
		t.Fatal("policy limit ignored")
	}
	m := testManager(t)
	authorize(t, m, p)
	invalid := p
	invalid.Multiplier = 0
	if err := m.ApplyAuthorization([]Policy{invalid}, nil); err == nil {
		t.Fatal("invalid authorization accepted")
	}
	openSession(t, m, p).Finish() // Rejected updates must preserve the valid authorization.
}
func TestCumulativeBillingAcrossSmallCharges(t *testing.T) {
	for _, tc := range []struct {
		direction          string
		multiplier, billed int64
	}{
		{"total", 30000, 21},
		{"upload", 15000, 4},
		{"download", 2500, 1},
	} {
		t.Run(tc.direction, func(t *testing.T) {
			m := testManager(t)
			p := testPolicy()
			p.Direction, p.Multiplier = tc.direction, tc.multiplier
			authorize(t, m, p)
			s := openSession(t, m, p)
			for range 3 {
				if err := s.Charge(1, true); err != nil {
					t.Fatal(err)
				}
			}
			for range 4 {
				if err := s.Charge(1, false); err != nil {
					t.Fatal(err)
				}
			}
			s.Finish()
			rows := flushUsage(t, m)
			if len(rows) != 1 {
				t.Fatal(rows)
			}
			u := rows[0]
			if u.Uplink != 3 || u.Downlink != 4 || u.Billed != tc.billed || u.Connections != 0 {
				t.Fatal(u)
			}
			observations := m.Observations()
			if len(observations) != 1 || observations[0].Uplink != 3 || observations[0].Downlink != 4 || !observations[0].Valid {
				t.Fatal(observations)
			}
		})
	}
}
func TestLargeSpeedBurstStopsAtQuota(t *testing.T) {
	for _, tc := range []struct {
		factor, limit, raw, billed int64
	}{
		{10000, 10, 10, 10},
		{2500, 10, 40, 10},
		{15000, 5, 4, 6},
		{100000000, 10001, 2, 20000},
	} {
		m := testManager(t)
		p := testPolicy()
		p.SpeedLimit, p.Multiplier, p.TrafficLimit = 125000000, tc.factor, tc.limit
		authorize(t, m, p)
		s := openSession(t, m, p)
		if err := s.Charge(1, true); err != nil {
			t.Fatal(err)
		}
		if err := s.Charge(1<<20, false); err == nil || s.ctx.Err() == nil {
			t.Fatal("oversized charge bypassed quota")
		}
		row := flushUsage(t, m)[0]
		if row.Uplink+row.Downlink != tc.raw || row.Billed != tc.billed {
			t.Fatalf("factor %d: unexpected quota boundary %+v", tc.factor, row)
		}
	}
}

func TestExplicitResetFollowsController(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	authorize(t, m, p)
	s := openSession(t, m, p)
	if err := s.Charge(10, true); err != nil {
		t.Fatal(err)
	}
	s.Finish()
	p.ResetSequence = "1"
	authorize(t, m, p)
	rows := flushUsage(t, m)
	if rows[0].Billed != 0 || rows[0].Uplink != 0 || rows[0].ResetSequence != "1" {
		t.Fatal(rows)
	}
	s = openSession(t, m, p)
	if err := s.Charge(5, true); err != nil {
		t.Fatal(err)
	}
	s.Finish()
	p.ResetSequence = "0"
	authorize(t, m, p)
	rows = flushUsage(t, m)
	if rows[0].Billed != 0 || rows[0].ResetSequence != "0" {
		t.Fatal("controller reset was ignored", rows)
	}
}
func TestSourceAdmissionDoesNotHoldPolicyOrAccountLocks(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	p.IPLimit = 2
	authorize(t, m, p)
	tx, err := m.store.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		s, err := m.Open(ctx, p.Tag, p.Email, "192.0.2.1", func() {})
		if s != nil {
			s.Finish()
		}
		done <- err
	}()
	// Wait until admission is queued behind the single SQLite connection.
	deadline := time.Now().Add(time.Second)
	for m.store.db.Stats().WaitCount == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if m.store.db.Stats().WaitCount == 0 {
		t.Fatal("admission did not reach DB")
	}
	if !m.mu.TryLock() {
		t.Fatal("manager lock held while waiting for SQLite")
	}
	a := m.lookup[identity(p.Tag, p.Email)]
	if !a.mu.TryLock() {
		m.mu.Unlock()
		t.Fatal("account lock held while waiting for SQLite")
	}
	a.mu.Unlock()
	m.mu.Unlock()
	if err := m.ApplyAuthorization(nil, []InboundGuard{{Tag: p.Tag}}); err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback()
	if err := <-done; err == nil {
		t.Fatal("revoked admission passed revision recheck")
	}
	result, err := m.SourceBindings(ctx, SourceRequest{Action: "list", UserID: p.UserID, InboundID: p.InboundID})
	if err != nil || result["count"] != 0 {
		t.Fatal("rejected source persisted", result, err)
	}
}

func TestClientLimitClosesExistingSessions(t *testing.T) {
	for _, trigger := range []string{"charge", "flush"} {
		t.Run(trigger, func(t *testing.T) {
			m := testManager(t)
			p := testPolicy()
			authorize(t, m, p)
			m.SetClientTraffic(ClientTrafficPolicy{Limit: 10, Percent: 100, ResetDay: 1})
			session := openSession(t, m, p)
			addTraffic(m, 6, 5)
			if trigger == "charge" {
				if err := session.Charge(1, true); err == nil {
					t.Fatal("over-limit traffic admitted")
				}
			} else {
				if err := m.flush(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-session.ctx.Done():
			case <-time.After(time.Second):
				t.Fatal("session remained active")
			}
		})
	}
}

func TestBoundSourceBypassesBusyDatabase(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	p.IPLimit = 1
	authorize(t, m, p)
	openSession(t, m, p).Finish()
	tx, err := m.store.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	s, err := m.Open(ctx, p.Tag, p.Email, "::ffff:192.0.2.1", func() {})
	if err != nil {
		t.Fatal(err)
	}
	s.Finish()
	waits := m.store.db.Stats().WaitCount
	if _, err := m.Open(ctx, p.Tag, p.Email, "192.0.2.2", func() {}); err == nil || err.Error() != "source IP limit reached" || m.store.db.Stats().WaitCount != waits {
		t.Fatal("unknown address queued for SQLite despite a full binding cache", err)
	}
}

func TestTrafficSamplingDoesNotBlockAdmission(t *testing.T) {
	m := testManager(t)
	m.SetClientTraffic(ClientTrafficPolicy{Limit: 10, Percent: 100, ResetDay: 1})
	started, resume := make(chan struct{}), make(chan struct{})
	m.traffic.mu.Lock()
	m.traffic.read = func() (map[string][2]uint64, error) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-resume
		return map[string][2]uint64{"test": {12, 0}}, nil
	}
	m.traffic.mu.Unlock()
	done := make(chan struct{})
	go func() { defer close(done); m.traffic.sample(time.Now()) }()
	<-started
	result := make(chan bool, 1)
	go func() { result <- m.allowClientTraffic() }()
	select {
	case allowed := <-result:
		if !allowed {
			t.Error("lost previous decision")
		}
	case <-time.After(time.Second):
		t.Error("admission blocked on sampling")
	}
	close(resume)
	<-done
	if m.allowClientTraffic() {
		t.Fatal("sample was not published")
	}
}

func TestTrafficDecisionResetsAtUTCMonthBoundary(t *testing.T) {
	m := testManager(t)
	m.SetClientTraffic(ClientTrafficPolicy{Limit: 10, Percent: 100, ResetDay: 31})
	before := time.Date(2026, 2, 27, 23, 59, 59, 0, time.UTC)
	m.traffic.mu.Lock()
	defer m.traffic.mu.Unlock()
	m.traffic.addLocked(before, 11, 0)
	m.traffic.publishLocked(before)
	if d := m.traffic.decision.Load(); d.allowed || !d.resetTomorrow {
		t.Fatal(d)
	}
	m.traffic.publishLocked(before.Add(time.Second))
	if !m.allowClientTraffic() {
		t.Fatal("February reset was not applied")
	}
}

func TestUnlimitedChargingSkipsRateBucket(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	p.SpeedLimit = 1
	authorize(t, m, p)
	s := openSession(t, m, p)
	if s.account.limits.Load() == nil {
		t.Fatal("speed cap not installed")
	}
	p.SpeedLimit = 0
	authorize(t, m, p)
	if s.account.limits.Load() != nil {
		t.Fatal("unlimited account still has a bucket")
	}
	if err := s.Charge(1024, true); err != nil {
		t.Fatal(err)
	}
}

func TestShrinkAndReenableHistoricalBindings(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	p.IPLimit = 3
	authorize(t, m, p)
	open := func(address string) *Session {
		s, err := m.Open(t.Context(), p.Tag, p.Email, address, func() {})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Finish)
		return s
	}
	last := open("192.0.2.3")
	middle := open("192.0.2.2")
	first := open("::ffff:192.0.2.1")
	p.IPLimit = 1
	authorize(t, m, p)
	if first.ctx.Err() != nil || last.ctx.Err() == nil || middle.ctx.Err() == nil {
		t.Fatal("shrink did not keep exactly the first sorted IP")
	}
	if _, err := m.Open(t.Context(), p.Tag, p.Email, "192.0.2.2", func() {}); err == nil {
		t.Fatal("inactive historical address admitted")
	}
	p.IPLimit = 0
	authorize(t, m, p)
	extra := open("192.0.2.4")
	p.IPLimit = 1
	authorize(t, m, p)
	if first.ctx.Err() != nil || extra.ctx.Err() == nil {
		t.Fatal("reenable did not restore historical selection")
	}
	q := SourceRequest{Action: "list", UserID: p.UserID, InboundID: p.InboundID}
	result, err := m.SourceBindings(t.Context(), q)
	if err != nil || result["count"] != 3 {
		t.Fatal(result, err)
	}
	q.Action, q.Binding = "release", result["items"].([]map[string]string)[0]["binding"]
	if _, err = m.SourceBindings(t.Context(), q); err != nil {
		t.Fatal(err)
	}
	if first.ctx.Err() == nil {
		t.Fatal("released session still active")
	}
	open("192.0.2.2")
	if err = m.ApplyAuthorization(nil, nil); err != nil {
		t.Fatal(err)
	}
	authorize(t, m, p)
	if _, err = m.Open(t.Context(), p.Tag, p.Email, "192.0.2.3", func() {}); err == nil {
		t.Fatal("cold cache admitted excess historical address")
	}
	open("192.0.2.2")
	p.IPLimit = 2
	authorize(t, m, p)
	open("192.0.2.3")
}

func TestEnableIPLimitWithLiveSessionsAfterRestart(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	if _, err := m.store.db.Exec("INSERT INTO source_ips(user_id,inbound_id,address) VALUES (?,?,?)", p.UserID, p.InboundID, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	authorize(t, m, p)
	first, err := m.Open(t.Context(), p.Tag, p.Email, "192.0.2.1", func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Finish()
	second, err := m.Open(t.Context(), p.Tag, p.Email, "192.0.2.2", func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Finish()
	p.IPLimit = 1
	authorize(t, m, p)
	if first.ctx.Err() != nil || second.ctx.Err() == nil {
		t.Fatal("historical binding did not survive cold authorization")
	}
}

func TestDirectionalSpeedChangesAndInboundIsolation(t *testing.T) {
	if newSpeedLimits(1250).burst > 125 || newSpeedLimits(125000000).burst <= 65536 {
		t.Fatal("burst not scaled to rate")
	}
	for _, speed := range []int64{0, 12500000} {
		m := testManager(t)
		p := testPolicy()
		p.SpeedLimit, p.ConnectionLimit, p.TrafficLimit = 1, 1, 4
		other := p
		other.Tag, other.InboundID = "other", "3"
		apply := func() {
			if err := m.ApplyAuthorization([]Policy{p, other}, nil); err != nil {
				t.Fatal(err)
			}
			m.SetLease(time.Now().Add(time.Hour))
		}
		apply()
		s := openSession(t, m, p)
		peer := openSession(t, m, other)
		if _, err := m.Open(t.Context(), p.Tag, p.Email, "192.0.2.2", func() {}); err == nil {
			t.Fatal("connection limit ignored")
		}
		if err := s.Charge(1, false); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- s.Charge(2, false) }()
		deadline := time.Now().Add(500 * time.Millisecond)
		for s.account.limits.Load().down.Tokens() >= 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if s.account.limits.Load().down.Tokens() >= 0 {
			t.Fatal("download never waited")
		}
		if err := s.Charge(1, true); err != nil {
			t.Fatal(err)
		}
		if err := peer.Charge(1, false); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("independent direction or inbound starved")
		}
		p.SpeedLimit = speed
		apply()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("speed update left a waiter on the old epoch")
		}
		if s.ctx.Err() == nil || peer.ctx.Err() != nil {
			t.Fatal("quota not isolated")
		}
		rows := flushUsage(t, m)
		if len(rows) != 2 || rows[0].Billed != 4 || rows[1].Billed != 1 {
			t.Fatal(rows)
		}
	}
}

func TestSessionStopsAfterFuncBeforeNormalClose(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	authorize(t, m, p)
	s := openSession(t, m, p)
	stop := s.stop
	stopped := false
	s.stop = func() bool { stopped = stop(); return stopped }
	s.Finish()
	if !stopped || s.ctx.Err() == nil {
		t.Fatal("normal close did not unregister callback before cancellation")
	}
	parent, cancel := context.WithCancel(t.Context())
	closed := make(chan struct{})
	aborted, err := m.Open(parent, p.Tag, p.Email, "192.0.2.1", func() { close(closed) })
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("cancel did not abort connection")
	}
	aborted.Finish()
}
