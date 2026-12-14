package policy

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/platform"
)

func TestSourceFilterValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		filter SourceFilter
		limit  int64
		valid  bool
	}{
		{"off", SourceFilter{Mode: "off"}, 0, true},
		{"allow IPv4 and IPv6", SourceFilter{Mode: "allow", Entries: []string{"192.0.2.0/24", "2001:db8::/32"}}, 1, true},
		{"deny", SourceFilter{Mode: "deny", Entries: []string{"192.0.2.1/32"}}, 0, true},
		{"empty allow", SourceFilter{Mode: "allow"}, 0, false},
		{"invalid mode", SourceFilter{Mode: "block"}, 0, false},
		{"off with rules", SourceFilter{Mode: "off", Entries: []string{"192.0.2.0/24"}}, 0, false},
		{"bad CIDR", SourceFilter{Mode: "deny", Entries: []string{"192.0.2.0/33"}}, 0, false},
		{"negative IP limit", SourceFilter{}, -1, false},
		{"excessive IP limit", SourceFilter{}, 1000001, false},
		{"too many rules", SourceFilter{Mode: "deny", Entries: make([]string, 257)}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testPolicy()
			p.IPFilter, p.IPLimit = tc.filter, tc.limit
			if err := ValidatePolicies([]Policy{p}); (err == nil) != tc.valid {
				t.Fatal(err)
			}
		})
	}
}
func TestSourceFilterMatchesCIDRs(t *testing.T) {
	for _, mode := range []string{"allow", "deny"} {
		t.Run(mode, func(t *testing.T) {
			m := testManager(t)
			p := testPolicy()
			p.IPFilter = SourceFilter{Mode: mode, Entries: []string{"192.0.2.0/24", "2001:db8::/32"}}
			authorize(t, m, p)
			for _, tc := range []struct {
				source  string
				matches bool
			}{
				{"192.0.2.1", true}, {"::ffff:192.0.2.1", true}, {"2001:db8::1", true},
				{"198.51.100.1", false}, {"2001:db9::1", false},
			} {
				s, err := m.Open(context.Background(), p.Tag, p.Email, tc.source, func() {})
				allowed := tc.matches == (mode == "allow")
				if (err == nil) != allowed {
					t.Errorf("%s: allowed=%v error=%v", tc.source, allowed, err)
				}
				if s != nil {
					s.Finish()
				}
			}
			if s, err := m.Open(context.Background(), p.Tag, p.Email, "not-an-ip", func() {}); err == nil {
				s.Finish()
				t.Fatal("invalid source accepted")
			}
		})
	}
}
func TestSourceIPLimitBindingsAndRelease(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	p.IPLimit, p.ConnectionLimit = 2, 1
	authorize(t, m, p)
	first := openSession(t, m, p)
	if _, err := m.Open(context.Background(), p.Tag, p.Email, "192.0.2.2", func() {}); err == nil {
		t.Fatal("concurrent session accepted")
	}
	first.Finish()
	p.IPLimit = 1
	authorize(t, m, p)
	openSession(t, m, p).Finish() // The same address does not consume another slot.
	if s, err := m.Open(context.Background(), p.Tag, p.Email, "192.0.2.2", func() {}); err == nil {
		s.Finish()
		t.Fatal("source limit ignored")
	}
	q := SourceRequest{UserID: p.UserID, InboundID: p.InboundID, Action: "list"}
	result, err := m.SourceBindings(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	items := result["items"].([]map[string]string)
	if result["count"] != 1 || len(items) != 1 || items[0]["address"] != "192.0.2.1" {
		t.Fatal(result)
	}
	q.Action, q.Binding = "release", items[0]["binding"]
	if _, err := m.SourceBindings(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	s, err := m.Open(context.Background(), p.Tag, p.Email, "192.0.2.2", func() {})
	if err != nil {
		t.Fatal("released slot unavailable", err)
	}
	s.Finish()
	if stale, err := m.Open(t.Context(), p.Tag, p.Email, "192.0.2.1", func() {}); err == nil {
		stale.Finish()
		t.Fatal("released binding survived in the admission cache")
	}
}

// addTraffic adds interface bytes to today as a sample would.
func addTraffic(m *PolicyManager, rx, tx uint64) {
	m.traffic.mu.Lock()
	defer m.traffic.mu.Unlock()
	now := time.Now()
	m.traffic.addLocked(now, rx, tx)
	m.traffic.publishLocked(now)
}

func TestClientTrafficValidationAndGuard(t *testing.T) {
	for _, tc := range []struct {
		policy ClientTrafficPolicy
		valid  bool
	}{
		{ClientTrafficPolicy{ResetDay: 1}, true},
		{ClientTrafficPolicy{Limit: 100, Percent: 80, ResetDay: 31}, true},
		{ClientTrafficPolicy{Limit: 100, Percent: 150, ResetDay: 1, CountMode: CountOneWay}, true},
		{ClientTrafficPolicy{ResetDay: 1, CountMode: CountTwoWay}, true},
		{ClientTrafficPolicy{ResetDay: 1, CountMode: "both"}, false},
		{ClientTrafficPolicy{Limit: -1, ResetDay: 1}, false},
		{ClientTrafficPolicy{Limit: 100, Percent: -1, ResetDay: 1}, false},
		{ClientTrafficPolicy{Percent: 1, ResetDay: 1}, false},
		{ClientTrafficPolicy{ResetDay: 0}, false},
		{ClientTrafficPolicy{ResetDay: 32}, false},
	} {
		if err := tc.policy.Validate(); (err == nil) != tc.valid {
			t.Fatal(tc, err)
		}
	}
	m := testManager(t)
	p := testPolicy()
	authorize(t, m, p)
	// Two-way: 50 + 31 = 81 bytes exceeds 80% of 100.
	m.SetClientTraffic(ClientTrafficPolicy{Limit: 100, Percent: 80, ResetDay: 1, CountMode: CountTwoWay})
	addTraffic(m, 50, 30)
	openSession(t, m, p).Finish()
	addTraffic(m, 0, 1)
	if s, err := m.Open(context.Background(), p.Tag, p.Email, "192.0.2.1", func() {}); err == nil {
		s.Finish()
		t.Fatal("client traffic guard ignored")
	}
	// One-way counts only the larger direction (50), so the same usage is admitted.
	m.SetClientTraffic(ClientTrafficPolicy{Limit: 100, Percent: 80, ResetDay: 1, CountMode: CountOneWay})
	openSession(t, m, p).Finish()
	// Thresholds above 100% allow usage beyond the limit itself.
	m.SetClientTraffic(ClientTrafficPolicy{Limit: 50, Percent: 170, ResetDay: 1})
	openSession(t, m, p).Finish()
	m.SetClientTraffic(ClientTrafficPolicy{Limit: 50, Percent: 160, ResetDay: 1})
	if s, err := m.Open(context.Background(), p.Tag, p.Email, "192.0.2.1", func() {}); err == nil {
		s.Finish()
		t.Fatal("two-way default ignored")
	}
	m.SetClientTraffic(ClientTrafficPolicy{Limit: 100, Percent: 0, ResetDay: 1})
	openSession(t, m, p).Finish()
	flushUsage(t, m)
	var rx, tx int64
	for _, day := range m.Report()["client_traffic_days"].(TrafficDays) {
		rx, tx = rx+day.Rx, tx+day.Tx
	}
	if rx != 50 || tx != 31 {
		t.Fatal("client traffic count", rx, tx)
	}
}

func TestClientTrafficSamplesInterfaceDeltas(t *testing.T) {
	readings := []map[string][2]uint64{
		{"eth0": {1000, 2000}},
		{"eth0": {1500, 2600}, "eth1": {10, 10}}, // eth1 first seen: baseline only
		{"eth0": {100, 50}, "eth1": {30, 15}},    // eth0 counter reset (reboot / recreated)
		{"eth1": {40, 20}},                       // eth0 removed
	}
	var traffic clientTraffic
	next := 0
	traffic.read = func() (map[string][2]uint64, error) {
		reading := readings[next]
		next++
		return reading, nil
	}
	now := time.Now()
	traffic.sample(now) // no policy yet: baseline only
	traffic.policy = ClientTrafficPolicy{ResetDay: 1}
	for range readings[1:] {
		traffic.sample(now)
	}
	day := traffic.snapshotLocked()[now.Unix()/86400]
	if day.Rx != 500+100+20+10 || day.Tx != 600+50+5+5 {
		t.Fatal(day)
	}
}

func TestClientTrafficRecordPrunesOldDaysAndSaturates(t *testing.T) {
	now := time.Now()
	day := now.Unix() / 86400
	traffic := clientTraffic{days: TrafficDays{day - 32: {Rx: 1}, day - 1: {Rx: 2}}}
	traffic.addLocked(now, math.MaxUint64, 3)
	traffic.addLocked(now, 1, 4)
	snapshot := traffic.snapshotLocked()
	if len(snapshot) != 2 || snapshot[day].Rx != math.MaxInt64 || snapshot[day].Tx != 7 || snapshot[day-1].Rx != 2 {
		t.Fatal(traffic.days)
	}
}

func TestClockRollbackPreservesConfirmedDays(t *testing.T) {
	now := time.Now()
	day := now.Unix() / 86400
	traffic := clientTraffic{days: TrafficDays{day: {Tx: 8}}, policy: ClientTrafficPolicy{ResetDay: 1}, counters: map[string][2]uint64{"eth": {1, 1}}}
	traffic.read = func() (map[string][2]uint64, error) { return map[string][2]uint64{"eth": {4, 4}}, nil }
	traffic.sample(now.Add(-24 * time.Hour))
	if !traffic.sampleError || len(traffic.days) != 1 || traffic.days[day].Tx != 8 {
		t.Fatal(traffic.days)
	}
	traffic.sample(now)
	if traffic.sampleError || traffic.days[day].Tx != 11 {
		t.Fatal(traffic.days)
	}
}

func TestInboundSourceFilter(t *testing.T) {
	m := testManager(t)
	m.SetLease(time.Now().Add(time.Hour))
	p := testPolicy()
	guard := InboundGuard{Tag: p.Tag, Route: true}
	for _, mode := range []string{"allow", "deny"} {
		guard.IPFilter = SourceFilter{Mode: mode, Entries: []string{"192.0.2.0/24", "2001:db8::1/128"}}
		if err := m.ApplyAuthorization([]Policy{p}, []InboundGuard{guard}); err != nil {
			t.Fatal(err)
		}
		for _, email := range []string{p.Email, RouteIdentity} {
			for source, matched := range map[string]bool{
				"192.0.2.4": true, "::ffff:192.0.2.4": true, "2001:db8::1": true,
				"198.51.100.1": false, "2001:db8::2": false, "": false,
			} {
				s, err := m.Open(t.Context(), p.Tag, email, source, func() {})
				allowed := source != "" && matched == (mode == "allow")
				if (err == nil) != allowed {
					t.Errorf("%s %s %q: allowed=%v error=%v", mode, email, source, allowed, err)
				}
				if s != nil {
					s.Finish()
				}
			}
		}
	}
}

func TestInboundAndUserIntersectionBeforeIPLimit(t *testing.T) {
	m := testManager(t)
	m.SetLease(time.Now().Add(time.Hour))
	p := testPolicy()
	p.IPLimit = 1
	p.IPFilter = SourceFilter{Mode: "deny", Entries: []string{"192.0.2.2/32"}}
	guard := InboundGuard{Tag: p.Tag, IPFilter: SourceFilter{Mode: "allow", Entries: []string{"192.0.2.0/24"}}}
	if err := m.ApplyAuthorization([]Policy{p}, []InboundGuard{guard}); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"198.51.100.1", "192.0.2.2"} {
		if _, err := m.Open(t.Context(), p.Tag, p.Email, source, func() {}); err == nil || err.Error() != "source IP filtered" {
			t.Fatalf("%s: %v", source, err)
		}
	}
	openSession(t, m, p).Finish() // Rejections must leave the only IP slot available.
}

func TestInboundFilterUpdateRevokesSessions(t *testing.T) {
	m := testManager(t)
	m.SetLease(time.Now().Add(time.Hour))
	p := testPolicy()
	guard := InboundGuard{Tag: p.Tag, Route: true}
	if err := m.ApplyAuthorization([]Policy{p}, []InboundGuard{guard}); err != nil {
		t.Fatal(err)
	}
	kept := openSession(t, m, p)
	closed := make(chan string, 2)
	var sessions []*Session
	for _, email := range []string{p.Email, RouteIdentity} {
		s, err := m.Open(t.Context(), p.Tag, email, "::ffff:192.0.2.2", func() { closed <- email })
		if err != nil {
			t.Fatal(err)
		}
		sessions = append(sessions, s)
	}
	guard.IPFilter = SourceFilter{Mode: "deny", Entries: []string{"192.0.2.2/32"}}
	if err := m.ApplyAuthorization([]Policy{p}, []InboundGuard{guard}); err != nil {
		t.Fatal(err)
	}
	for _, s := range sessions {
		if s.ctx.Err() == nil || kept.ctx.Err() != nil {
			t.Fatal("incorrect session revocation", s.email)
		}
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("connection not closed")
		}
	}
}

func TestInboundGeoIPRetryAndMatching(t *testing.T) {
	root := t.TempDir()
	t.Setenv(platform.AssetLocation, root)
	m := testManager(t)
	m.SetLease(time.Now().Add(time.Hour))
	guard := InboundGuard{Tag: "in", Route: true, IPFilter: SourceFilter{Mode: "allow", Entries: []string{"192.0.2.1/32", "geoip:aa", "geoip:bb"}}}
	if err := m.ApplyAuthorization(nil, []InboundGuard{guard}); err != nil {
		t.Fatal(err)
	}
	if m.SourceGeoIPReady() {
		t.Fatal("unexpected GeoIP readiness")
	}
	if _, err := m.Open(t.Context(), guard.Tag, RouteIdentity, "192.0.2.1", func() {}); err == nil || err.Error() != "source GeoIP unavailable" {
		t.Fatal("missing GeoIP must block even a matching prefix", err)
	}
	// Minimal GeoIP DAT records for AA (1/8) and BB (2/8).
	dat := []byte{
		0x0a, 14, 0x0a, 2, 'A', 'A', 0x12, 8, 0x0a, 4, 1, 0, 0, 0, 0x10, 8,
		0x0a, 14, 0x0a, 2, 'B', 'B', 0x12, 8, 0x0a, 4, 2, 0, 0, 0, 0x10, 8,
	}
	if err := os.WriteFile(filepath.Join(root, "geoip.dat"), dat, 0600); err != nil {
		t.Fatal(err)
	}
	m.RetrySourceGeoIP()
	if !m.SourceGeoIPReady() {
		t.Fatal("inbound GeoIP did not recover")
	}
	for source, allowed := range map[string]bool{"1.1.1.1": true, "2.2.2.2": true, "192.0.2.1": true, "3.3.3.3": false} {
		s, err := m.Open(t.Context(), guard.Tag, RouteIdentity, source, func() {})
		if (err == nil) != allowed {
			t.Errorf("%s: allowed=%v error=%v", source, allowed, err)
		}
		if s != nil {
			s.Finish()
		}
	}
}
