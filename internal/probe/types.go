// Package probe owns metric collection and the authenticated v5 report stream.
package probe

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/sokach7c/shion-agent/internal/strictjson"
)

const (
	ProtocolVersion = 5
	MaxReportPoints = 16384
	MaxReportBytes  = 2 * 1024 * 1024
	maxQueueBytes   = 8 * 1024 * 1024
	maxQueueAge     = 60 * time.Second
	ackTimeout      = 20 * time.Second
)

type Target struct {
	Host string            `json:"host"`
	Port int               `json:"port"`
	Tags map[string]string `json:"tags"`
}
type Config struct {
	RequestID             string          `json:"request_id"`
	Version               int             `json:"version"`
	Revision              string          `json:"config_revision"`
	Epoch                 *string         `json:"report_epoch"`
	Groups                map[string]bool `json:"groups"`
	UserDetails           bool            `json:"user_details"`
	SpeedIntervalSeconds  int             `json:"speed_interval_seconds"`
	ReportIntervalSeconds int             `json:"report_interval_seconds"`
	SystemIntervalSeconds int             `json:"system_interval_seconds"`
	ProbeIntervalSeconds  int             `json:"probe_interval_seconds"`
	Targets               []Target        `json:"targets"`
}

func DecodeConfig(data []byte) (Config, error) {
	var cfg Config
	return cfg, strictjson.Unmarshal(data, &cfg)
}
func validID(value string) bool {
	number, err := strconv.ParseUint(value, 10, 63)
	return err == nil && number > 0 && strconv.FormatUint(number, 10) == value
}

type Reading struct {
	At     string `json:"sampled_at"`
	Status string `json:"status"`
	Error  string `json:"error_code,omitempty"`
}

// Point is the only metric wire shape. Local diagnostics never become labels.
type Point struct {
	Name         string            `json:"name"`
	Tags         map[string]string `json:"tags"`
	Labels       map[string]string `json:"labels,omitempty"`
	At           string            `json:"sampled_at"`
	Status       string            `json:"status"`
	Value        *string           `json:"value,omitempty"`
	WindowMS     *int64            `json:"window_ms,omitempty"`
	CounterEpoch string            `json:"counter_epoch,omitempty"`
	Monotonic    *int64            `json:"monotonic_ms,omitempty"`
	Error        string            `json:"-"`
}
type Snapshot struct {
	At     time.Time
	Values map[string][]Point
	Status string
	Error  string
}
type Report struct {
	Groups    map[string]Reading `json:"group_status"`
	Version   int                `json:"version"`
	RequestID string             `json:"request_id"`
	Epoch     string             `json:"report_epoch"`
	Sequence  string             `json:"sequence"`
	Revision  string             `json:"config_revision"`
	Points    []Point            `json:"points"`
}
type Message struct {
	Action  string          `json:"action"`
	Payload json.RawMessage `json:"payload"`
}
type pending struct {
	Message
	Next time.Time
}
type batch struct {
	Points []Point
	Bytes  int
	At     time.Time
	Group  string
}

func uuid() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("probe: random source unavailable")
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	s := hex.EncodeToString(b[:])
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}
func good(value string, tags map[string]string) Point {
	if tags == nil {
		tags = map[string]string{}
	}
	return Point{Tags: tags, Status: "ok", Value: &value}
}
func bad(status, code string, tags map[string]string) Point {
	if tags == nil {
		tags = map[string]string{}
	}
	return Point{Tags: tags, Status: status, Error: code}
}
func integer(v uint64) string { return strconv.FormatUint(v, 10) }

// Adding a collector metric does not require another report shape.
var collectors = map[string]string{
	"cpu.usage": "cpu", "memory.used": "memory", "memory.total": "memory", "memory.usage": "memory",
	"swap.used": "swap", "swap.total": "swap", "swap.usage": "swap",
	"disk.used": "disk", "disk.total": "disk", "disk.usage": "disk",
	"system.load": "load", "system.uptime": "uptime", "system.processes": "processes",
	"network.rx.total": "network", "network.tx.total": "network",
	"probe.sent": "probe", "probe.received": "probe", "probe.rtt": "probe",
	"xray.inbound.uplink.total": "xray_inbound", "xray.inbound.downlink.total": "xray_inbound",
	"xray.inbound.connections":       "xray_inbound",
	"xray.user_inbound.uplink.total": "user_inbound", "xray.user_inbound.downlink.total": "user_inbound",
	"xray.user_inbound.connections": "user_inbound",
}
