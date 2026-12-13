package policy

import (
	"fmt"
	"maps"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Keep UTC days so changing the reset day can reselect the current cycle.
type TrafficDays map[int64]DayTraffic

// DayTraffic is one UTC day of host interface traffic, split by direction.
type DayTraffic struct {
	Rx     int64 `json:"rx,string"`
	Tx     int64 `json:"tx,string"`
	Legacy int64 `json:"legacy,string,omitempty"`
}

const (
	CountOneWay = "one_way" // the larger of the cycle's received and transmitted totals
	CountTwoWay = "two_way" // received plus transmitted
)

type ClientTrafficPolicy struct {
	Limit     int64  `json:"limit_bytes,string"`
	Percent   int32  `json:"block_percent"`
	ResetDay  int    `json:"reset_day"`
	CountMode string `json:"count_mode,omitempty"`
}

func (p ClientTrafficPolicy) Validate() error {
	if p.ResetDay < 1 || p.ResetDay > 31 || p.Percent < 0 || p.Limit < 0 || p.Percent > 0 && p.Limit == 0 ||
		p.CountMode != "" && p.CountMode != CountOneWay && p.CountMode != CountTwoWay {
		return fmt.Errorf("invalid client traffic policy")
	}
	return nil
}

// clientTraffic accounts host network interface counters (not Xray payload) per
// UTC day. Counting starts once an authorization supplies a policy so a
// recovered baseline stays identical until the controller confirms it.
type clientTraffic struct {
	mu          sync.Mutex
	policy      ClientTrafficPolicy
	days        TrafficDays
	counters    map[string][2]uint64 // last interface rx/tx readings
	read        func() (map[string][2]uint64, error)
	sampleError bool
}

// interfaceCounters reads cumulative rx/tx bytes of physical interfaces,
// skipping loopback and virtual devices (bridges, tunnels, veth, WARP).
func interfaceCounters() (map[string][2]uint64, error) {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	physical := map[string]bool{}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if _, err := os.Stat(filepath.Join("/sys/devices/virtual/net", iface.Name)); err == nil {
			continue
		}
		physical[iface.Name] = true
	}
	out := map[string][2]uint64{}
	for _, line := range strings.Split(string(raw), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		fields := strings.Fields(rest)
		if !ok || !physical[name] || len(fields) < 16 {
			continue
		}
		rx, e1 := strconv.ParseUint(fields[0], 10, 64)
		tx, e2 := strconv.ParseUint(fields[8], 10, 64)
		if e1 == nil && e2 == nil {
			out[name] = [2]uint64{rx, tx}
		}
	}
	return out, nil
}

// sample adds interface traffic since the previous reading. The first reading of
// an interface is only a baseline; a counter that went backwards (reboot or a
// recreated device) restarted from zero.
func (t *clientTraffic) sample(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	read := t.read
	if read == nil {
		read = interfaceCounters
	}
	counters, err := read()
	t.sampleError = err != nil || len(counters) == 0
	if t.sampleError {
		return
	}
	for day := range t.days {
		if day > now.Unix()/86400 {
			t.sampleError = true
			return
		}
	}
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
	t.days[day] = DayTraffic{Rx: addCount(current.Rx, rx), Tx: addCount(current.Tx, tx), Legacy: current.Legacy}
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
	m.traffic.policy = p
}

func (m *PolicyManager) allowClientTraffic() bool {
	t := &m.traffic
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.policy
	if p.Percent == 0 {
		return true
	}
	if t.sampleError || !m.Healthy() {
		return false
	}
	now := time.Now().UTC()
	next := nextMonthly(now, p.ResetDay)
	last := time.Date(next.Year(), next.Month(), 0, 0, 0, 0, 0, time.UTC)
	start := time.Date(last.Year(), last.Month(), min(p.ResetDay, last.Day()), 0, 0, 0, 0, time.UTC).Unix() / 86400
	var rx, tx, legacy, value big.Int
	for d, count := range t.days {
		if d >= start && d <= now.Unix()/86400 {
			rx.Add(&rx, value.SetInt64(count.Rx))
			tx.Add(&tx, value.SetInt64(count.Tx))
			legacy.Add(&legacy, value.SetInt64(count.Legacy))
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
	used.Add(used, &legacy).Mul(used, value.SetInt64(100))
	limit := big.NewInt(p.Limit)
	limit.Mul(limit, value.SetInt64(int64(p.Percent)))
	return used.Cmp(limit) <= 0
}

func (days TrafficDays) valid() bool {
	if len(days) > 31 {
		return false
	}
	for d, v := range days {
		if d < 0 || d > 2932896 || v.Rx < 0 || v.Tx < 0 || v.Legacy < 0 {
			return false
		}
	}
	return true
}
