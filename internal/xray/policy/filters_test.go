package policy

import (
	"context"
	"math"
	"testing"
	"time"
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
					s.Close()
				}
			}
			if s, err := m.Open(context.Background(), p.Tag, p.Email, "not-an-ip", func() {}); err == nil {
				s.Close()
				t.Fatal("invalid source accepted")
			}
		})
	}
}
func TestSourceIPLimitBindingsAndRelease(t *testing.T) {
	m := testManager(t)
	p := testPolicy()
	p.IPLimit = 1
	authorize(t, m, p)
	openSession(t, m, p).Close()
	openSession(t, m, p).Close() // The same address does not consume another slot.
	if s, err := m.Open(context.Background(), p.Tag, p.Email, "192.0.2.2", func() {}); err == nil {
		s.Close()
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
	s.Close()
}
func TestClientTrafficValidationAndGuard(t *testing.T) {
	for _, tc := range []struct {
		policy ClientTrafficPolicy
		valid  bool
	}{
		{ClientTrafficPolicy{ResetDay: 1}, true},
		{ClientTrafficPolicy{Limit: 100, Percent: 80, ResetDay: 31}, true},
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
	m.SetClientTraffic(ClientTrafficPolicy{Limit: 100, Percent: 80, ResetDay: 1})
	m.traffic.record(80)
	openSession(t, m, p).Close()
	m.traffic.record(-100)
	m.traffic.record(0) // Invalid sizes cannot refund usage.
	m.traffic.record(1)
	if s, err := m.Open(context.Background(), p.Tag, p.Email, "192.0.2.1", func() {}); err == nil {
		s.Close()
		t.Fatal("client traffic guard ignored")
	}
	m.SetClientTraffic(ClientTrafficPolicy{Limit: 100, Percent: 0, ResetDay: 1})
	openSession(t, m, p).Close()
	flushUsage(t, m)
	days := m.Report()["client_traffic_days"].(TrafficDays)
	var bytes int64
	for _, day := range days {
		bytes += day.Bytes
	}
	if bytes != 81 {
		t.Fatal("client traffic count", days)
	}
}
func TestClientTrafficRecordPrunesOldDaysAndSaturates(t *testing.T) {
	day := time.Now().Unix() / 86400
	traffic := clientTraffic{days: TrafficDays{day - 32: {Bytes: 1}, day + 1: {Bytes: 1}, day - 1: {Bytes: 2}}}
	traffic.record(math.MaxInt64)
	traffic.record(1)
	snapshot := traffic.snapshotLocked()
	if len(snapshot) != 2 || snapshot[day].Bytes != math.MaxInt64 || snapshot[day-1].Bytes != 2 {
		t.Fatal(traffic.days)
	}
}
