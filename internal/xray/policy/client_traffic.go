package policy

import (
	"fmt"
	"maps"
	"math"
	"math/big"
	"sync"
	"sync/atomic"
	"time"
)

// Keep UTC days so changing the reset day can reselect the current cycle.
type TrafficDays map[int64]DayTraffic

type DayTraffic struct {
	Bytes int64 `json:"bytes,string"`
}

type ClientTrafficPolicy struct {
	Limit    int64 `json:"limit_bytes,string"`
	Percent  int32 `json:"block_percent"`
	ResetDay int   `json:"reset_day"`
}

func (p ClientTrafficPolicy) Validate() error {
	if p.ResetDay < 1 || p.ResetDay > 31 || p.Percent < 0 || p.Limit < 0 || p.Percent > 0 && p.Limit == 0 {
		return fmt.Errorf("invalid client traffic policy")
	}
	return nil
}

type clientTraffic struct {
	current  atomic.Pointer[trafficCounter]
	counters map[int64]*trafficCounter
	mu       sync.Mutex
	policy   ClientTrafficPolicy
	days     TrafficDays
}

type trafficCounter struct {
	day   int64
	bytes atomic.Int64
}

func (t *clientTraffic) record(size int64) {
	if size <= 0 {
		return
	}
	day := time.Now().Unix() / 86400
	counter := t.current.Load()
	if counter == nil || counter.day != day {
		t.mu.Lock()
		if t.counters == nil {
			t.counters = map[int64]*trafficCounter{}
		}
		counter = t.counters[day]
		if counter == nil {
			counter = &trafficCounter{day: day}
			t.counters[day] = counter
		}
		for d := range t.days {
			if d <= day-31 || d > day {
				delete(t.days, d)
			}
		}
		for d := range t.counters {
			if d <= day-31 || d > day {
				delete(t.counters, d)
			}
		}
		t.current.Store(counter)
		t.mu.Unlock()
	}
	for {
		old := counter.bytes.Load()
		if counter.bytes.CompareAndSwap(old, old+min(size, math.MaxInt64-old)) {
			return
		}
	}
}

// snapshotLocked retains atomic buckets so an in-flight increment during a day
// rollover is still included in subsequent durable snapshots.
func (t *clientTraffic) snapshotLocked() TrafficDays {
	days := maps.Clone(t.days)
	if days == nil {
		days = TrafficDays{}
	}
	for day, counter := range t.counters {
		old := days[day].Bytes
		days[day] = DayTraffic{Bytes: old + min(counter.bytes.Load(), math.MaxInt64-old)}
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
	if !m.Healthy() {
		return false
	}
	now := time.Now().UTC()
	next := nextMonthly(now, p.ResetDay)
	last := time.Date(next.Year(), next.Month(), 0, 0, 0, 0, 0, time.UTC)
	start := time.Date(last.Year(), last.Month(), min(p.ResetDay, last.Day()), 0, 0, 0, 0, time.UTC).Unix() / 86400
	var total, value big.Int
	for d, count := range t.snapshotLocked() {
		if d >= start && d <= now.Unix()/86400 {
			total.Add(&total, value.SetInt64(count.Bytes))
		}
	}
	total.Mul(&total, value.SetInt64(100))
	limit := big.NewInt(p.Limit)
	limit.Mul(limit, value.SetInt64(int64(p.Percent)))
	return total.Cmp(limit) <= 0
}

func (days TrafficDays) valid() bool {
	if len(days) > 31 {
		return false
	}
	for d, v := range days {
		if d < 0 || d > 2932896 || v.Bytes < 0 {
			return false
		}
	}
	return true
}
