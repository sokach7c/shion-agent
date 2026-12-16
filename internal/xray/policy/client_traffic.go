package policy

import (
	"fmt"
	"log/slog"
	"maps"
	"math"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sokach7c/shion-agent/internal/systeminfo"
)

// Keep UTC days so changing the reset day can reselect the current cycle.
type TrafficDays map[int64]DayTraffic

// DayTraffic is one UTC day of host interface traffic, split by direction.
type DayTraffic struct {
	Rx int64 `json:"rx,string"`
	Tx int64 `json:"tx,string"`
}

const (
	CountOneWay = "one_way" // the larger of the cycle's received and transmitted totals
	CountTwoWay = "two_way" // received plus transmitted
)

type ClientTrafficPolicy struct {
	BaselineDays TrafficDays `json:"baseline_days"`
	Limit        int64       `json:"limit_bytes,string"`
	Percent      int32       `json:"block_percent"`
	ResetDay     int         `json:"reset_day"`
	CountMode    string      `json:"count_mode,omitempty"`
}

func (p ClientTrafficPolicy) Validate() error {
	if !p.BaselineDays.valid() || p.ResetDay < 1 || p.ResetDay > 31 || p.Percent < 0 || p.Limit < 0 || p.Percent > 0 && p.Limit == 0 ||
		p.CountMode != "" && p.CountMode != CountOneWay && p.CountMode != CountTwoWay {
		return fmt.Errorf("invalid client traffic policy")
	}
	return nil
}

// clientTraffic accounts host network interface counters (not Xray payload) per UTC day.
type clientTraffic struct {
	decision    atomic.Pointer[trafficDecision]
	mu          sync.Mutex
	policy      ClientTrafficPolicy
	days        TrafficDays
	counters    map[string][2]uint64 // last interface rx/tx readings
	read        func() (map[string][2]uint64, error)
	sampleError bool
	failures    int
}

func interfaceCounters() (map[string][2]uint64, error) {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	selected, err := systeminfo.TrafficInterfaces()
	if err != nil {
		return nil, err
	}
	return selectCounters(raw, selected), nil
}

func selectCounters(raw []byte, selected map[string]net.Interface) map[string][2]uint64 {
	out := map[string][2]uint64{}
	for _, line := range strings.Split(string(raw), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		fields := strings.Fields(rest)
		if _, found := selected[name]; !ok || !found || len(fields) < 16 {
			continue
		}
		rx, e1 := strconv.ParseUint(fields[0], 10, 64)
		tx, e2 := strconv.ParseUint(fields[8], 10, 64)
		if e1 == nil && e2 == nil {
			out[name] = [2]uint64{rx, tx}
		}
	}
	// Incomplete /proc read: retain the entire baseline until the next sample.
	if len(out) != len(selected) {
		return nil
	}
	return out
}

// sample adds interface traffic since the previous reading. The first reading of
// an interface is only a baseline; a counter that went backwards (reboot or a
// recreated device) restarted from zero.
func (t *clientTraffic) sample(now time.Time) {
	t.mu.Lock()
	read := t.read
	t.mu.Unlock()
	if read == nil {
		read = interfaceCounters
	}
	counters, err := read()
	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.publishLocked(now)
	failed := err != nil || len(counters) == 0
	for day := range t.days {
		if day > now.Unix()/86400 {
			failed = true
			break
		}
	}
	if failed && !t.sampleError {
		slog.Warn("Interface traffic sample unavailable", "event", "billing.sample")
	}
	t.sampleError = failed
	if failed {
		// Report the first failure, retain the last counters, and tolerate one tick.
		t.failures++
		return
	}
	t.failures = 0
	previous := t.counters
	t.counters = counters
	if t.policy.ResetDay == 0 || previous == nil {
		return
	}
	var rx, tx uint64
	for name, current := range counters {
		last, ok := previous[name]
		if !ok {
			continue
		}
		rx = saturatingAdd(rx, delta(last[0], current[0]))
		tx = saturatingAdd(tx, delta(last[1], current[1]))
	}
	t.addLocked(now, rx, tx)
}

func delta(last, current uint64) uint64 {
	if current >= last {
		return current - last
	}
	return current
}

func saturatingAdd(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

func addCount(old int64, value uint64) int64 {
	if value > uint64(math.MaxInt64-old) {
		return math.MaxInt64
	}
	return old + int64(value)
}

func (t *clientTraffic) addLocked(now time.Time, rx, tx uint64) {
	if t.days == nil {
		t.days = TrafficDays{}
	}
	day := now.Unix() / 86400
	for d := range t.days {
		if d <= day-31 {
			delete(t.days, d)
		}
	}
	if rx == 0 && tx == 0 {
		return
	}
	current := t.days[day]
	t.days[day] = DayTraffic{Rx: addCount(current.Rx, rx), Tx: addCount(current.Tx, tx)}
}

func (t *clientTraffic) snapshotLocked() TrafficDays {
	days := maps.Clone(t.days)
	if days == nil {
		days = TrafficDays{}
	}
	return days
}

func (m *PolicyManager) SetClientTraffic(p ClientTrafficPolicy) {
	m.traffic.mu.Lock()
	defer m.traffic.mu.Unlock()
	now := time.Now()
	today := now.Unix() / 86400
	// A backward clock step must not widen the retained window during a policy refresh.
	newest := today
	for day := range m.traffic.days {
		newest = max(newest, day)
	}
	m.traffic.addLocked(now, 0, 0)
	for day, baseline := range p.BaselineDays {
		if day > today || day <= newest-31 {
			continue
		}
		local := m.traffic.days[day]
		m.traffic.days[day] = DayTraffic{Rx: max(local.Rx, baseline.Rx), Tx: max(local.Tx, baseline.Tx)}
	}
	m.traffic.policy = p
	m.traffic.publishLocked(now)
}

type trafficDecision struct {
	enabled, allowed, resetTomorrow bool
	day                             int64
}

func (m *PolicyManager) allowClientTraffic() bool {
	d := m.traffic.decision.Load()
	if !d.enabled {
		return true
	}
	// The next sample may arrive a few seconds after the monthly boundary.
	return (d.allowed || d.resetTomorrow && time.Now().Unix()/86400 > d.day) && m.Healthy()
}

// The sampler refreshes the UTC cycle even on days with no traffic.
func (t *clientTraffic) publishLocked(now time.Time) {
	d := &trafficDecision{day: now.Unix() / 86400, enabled: t.policy.Percent != 0}
	d.allowed = !d.enabled || t.failures < 2 && t.withinLimit(now.UTC())
	if previous := t.decision.Load(); t.sampleError && previous != nil && previous.enabled && !previous.allowed && d.enabled {
		d.allowed = false
	}
	if !d.allowed && !t.sampleError {
		d.resetTomorrow = nextMonthly(now.UTC(), t.policy.ResetDay).Unix()/86400 == d.day+1
	}
	t.decision.Store(d)
}

func (t *clientTraffic) withinLimit(now time.Time) bool {
	p := t.policy
	next := nextMonthly(now, p.ResetDay)
	last := time.Date(next.Year(), next.Month(), 0, 0, 0, 0, 0, time.UTC)
	start := time.Date(last.Year(), last.Month(), min(p.ResetDay, last.Day()), 0, 0, 0, 0, time.UTC).Unix() / 86400
	var rx, tx, value big.Int
	for d, count := range t.days {
		if d >= start && d <= now.Unix()/86400 {
			rx.Add(&rx, value.SetInt64(count.Rx))
			tx.Add(&tx, value.SetInt64(count.Tx))
		}
	}
	used := new(big.Int)
	if p.CountMode == CountOneWay {
		if rx.Cmp(&tx) >= 0 {
			used.Set(&rx)
		} else {
			used.Set(&tx)
		}
	} else {
		used.Add(&rx, &tx)
	}
	used.Mul(used, value.SetInt64(100))
	limit := big.NewInt(p.Limit)
	limit.Mul(limit, value.SetInt64(int64(p.Percent)))
	return used.Cmp(limit) <= 0
}

func (days TrafficDays) valid() bool {
	if len(days) > 31 {
		return false
	}
	for d, v := range days {
		if d < 0 || d > 2932896 || v.Rx < 0 || v.Tx < 0 {
			return false
		}
	}
	return true
}
