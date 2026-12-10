package probe

import (
	"encoding/json"
	"math/big"
	"strconv"
	"strings"
	"time"
)

func (c Config) validIntervals() bool {
	return c.SpeedIntervalSeconds >= 1 && c.SpeedIntervalSeconds <= 60 &&
		c.ReportIntervalSeconds >= c.SpeedIntervalSeconds && c.ReportIntervalSeconds <= 60 &&
		c.SystemIntervalSeconds >= 3 && c.SystemIntervalSeconds <= 300 &&
		c.ProbeIntervalSeconds >= 10 && c.ProbeIntervalSeconds <= 300
}
func pointKey(point Point) string {
	tags, _ := json.Marshal(point.Tags)
	return point.Name + ":" + string(tags)
}

// ratePoint uses the last local sample, independently of reporting and ACKs.
func (m *Manager) ratePoint(point Point) Point {
	previous, ok := m.baselines[pointKey(point)]
	m.baselines[pointKey(point)] = point
	rate := Point{Name: strings.TrimSuffix(point.Name, ".total") + ".rate", Tags: point.Tags, At: point.At, Status: "unavailable"}
	if !ok || point.Status != "ok" || previous.Status != "ok" || point.CounterEpoch != previous.CounterEpoch || point.Monotonic == nil || previous.Monotonic == nil {
		return rate
	}
	elapsed := *point.Monotonic - *previous.Monotonic
	at, e1 := time.Parse(time.RFC3339Nano, point.At)
	before, e2 := time.Parse(time.RFC3339Nano, previous.At)
	wall := at.Sub(before).Milliseconds()
	if elapsed <= 0 || elapsed > int64(m.config.SpeedIntervalSeconds)*3000 || e1 != nil || e2 != nil || wall <= 0 || wall-elapsed > max(int64(1000), elapsed/10) || elapsed-wall > max(int64(1000), elapsed/10) {
		return rate
	}
	if value := sampledRate(point.Value, previous.Value, elapsed); value != nil {
		rate.Status, rate.Value, rate.WindowMS = "ok", value, &elapsed
	}
	return rate
}
func sampledRate(current, previous *string, elapsed int64) *string {
	if current == nil || previous == nil {
		return nil
	}
	now, e1 := strconv.ParseUint(*current, 10, 64)
	before, e2 := strconv.ParseUint(*previous, 10, 64)
	if e1 != nil || e2 != nil || now < before || elapsed <= 0 {
		return nil
	}
	numerator := new(big.Int).SetUint64(now - before)
	numerator.Mul(numerator, big.NewInt(1000))
	rate := new(big.Rat).SetFrac(numerator, big.NewInt(elapsed)).FloatString(6)
	return &rate
}
