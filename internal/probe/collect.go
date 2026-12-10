package probe

import (
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"golang.org/x/sys/unix"
)

type sampler struct {
	cpuTotal, cpuIdle uint64
	cpuReady          bool
	interfaces        map[string]string
	indexes           map[string]int
	identities        map[string]string
	boot              string
}

func newSampler() *sampler {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return &sampler{interfaces: map[string]string{}, indexes: map[string]int{}, identities: map[string]string{}, boot: strings.TrimSpace(string(b))}
}
func readFields(path string) ([]string, error) {
	b, e := os.ReadFile(path)
	return strings.Fields(string(b)), e
}
func (s *sampler) collect(ctx context.Context, group string, targets []Target) Snapshot {
	out := Snapshot{At: time.Now().UTC(), Values: map[string][]Point{}}
	if group == "probe" {
		return probeTargets(ctx, targets)
	}
	fail := func(code string) Snapshot {
		out.Status, out.Error = "error", code
		out.Values = map[string][]Point{}
		if group == "network" {
			return out
		}
		for name, owner := range collectors {
			if owner != group && !(group == "memory" && owner == "swap") {
				continue
			}
			tags := []map[string]string{{}}
			if group == "load" {
				tags = []map[string]string{{"window": "1"}, {"window": "5"}, {"window": "15"}}
			}
			if group == "disk" {
				tags = []map[string]string{{"filesystem_id": "/"}}
			}
			for _, dimensions := range tags {
				out.Values[name] = append(out.Values[name], bad("error", code, dimensions))
			}
		}
		return out
	}
	if ctx.Err() != nil {
		return fail("cancelled")
	}
	switch group {
	case "cpu":
		b, e := os.ReadFile("/proc/stat")
		if e != nil {
			logging.Failure("probe.source."+group, "cause", logging.Cause(e))
			s.cpuReady = false
			return fail("read_failed")
		}
		f := strings.Fields(strings.SplitN(string(b), "\n", 2)[0])
		if len(f) < 5 {
			s.cpuReady = false
			return fail("parse_failed")
		}
		var total, idle uint64
		for i := 1; i < len(f) && i <= 8; i++ {
			v, e := strconv.ParseUint(f[i], 10, 64)
			if e != nil {
				s.cpuReady = false
				return fail("parse_failed")
			}
			total += v
			if i == 4 || i == 5 {
				idle += v
			}
		}
		p := bad("unavailable", "baseline", nil)
		if s.cpuReady && total > s.cpuTotal && idle >= s.cpuIdle && idle-s.cpuIdle <= total-s.cpuTotal {
			p = good(fmt.Sprintf("%.2f", 100*float64((total-s.cpuTotal)-(idle-s.cpuIdle))/float64(total-s.cpuTotal)), nil)
		}
		s.cpuTotal, s.cpuIdle, s.cpuReady = total, idle, true
		out.Values["cpu.usage"] = []Point{p}
	case "memory":
		b, e := os.ReadFile("/proc/meminfo")
		if e != nil {
			logging.Failure("probe.source."+group, "cause", logging.Cause(e))
			return fail("read_failed")
		}
		values := map[string]uint64{}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) != 3 || f[2] != "kB" {
				continue
			}
			v, e := strconv.ParseUint(f[1], 10, 64)
			if e == nil && v <= ^uint64(0)/1024 {
				values[strings.TrimSuffix(f[0], ":")] = v * 1024
			}
		}
		for _, metric := range []struct{ name, total, free string }{{"memory", "MemTotal", "MemAvailable"}, {"swap", "SwapTotal", "SwapFree"}} {
			total, tok := values[metric.total]
			free, fok := values[metric.free]
			if !tok || !fok || free > total {
				return fail("parse_failed")
			}
			addCapacity(out.Values, metric.name, total-free, total, nil)
		}
	case "disk":
		var st unix.Statfs_t
		if err := unix.Statfs("/", &st); err != nil || st.Bsize <= 0 || st.Blocks < st.Bfree || st.Blocks > ^uint64(0)/uint64(st.Bsize) {
			return fail("read_failed")
		}
		addCapacity(out.Values, "disk", (st.Blocks-st.Bfree)*uint64(st.Bsize), st.Blocks*uint64(st.Bsize), map[string]string{"filesystem_id": "/"})
	case "load":
		f, e := readFields("/proc/loadavg")
		if e != nil || len(f) < 3 {
			return fail("read_failed")
		}
		for i, window := range []string{"1", "5", "15"} {
			v, e := strconv.ParseFloat(f[i], 64)
			if e != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
				return fail("parse_failed")
			}
			out.Values["system.load"] = append(out.Values["system.load"], good(fmt.Sprintf("%.2f", v), map[string]string{"window": window}))
		}
	case "uptime":
		f, e := readFields("/proc/uptime")
		if e != nil || len(f) < 1 {
			return fail("read_failed")
		}
		v, e := strconv.ParseFloat(f[0], 64)
		if e != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return fail("parse_failed")
		}
		out.Values["system.uptime"] = []Point{good(integer(uint64(v)), nil)}
	case "processes":
		entries, e := os.ReadDir("/proc")
		if e != nil {
			logging.Failure("probe.source."+group, "cause", logging.Cause(e))
			return fail("read_failed")
		}
		var n uint64
		for _, entry := range entries {
			if _, e := strconv.ParseUint(entry.Name(), 10, 64); e == nil && entry.IsDir() {
				n++
			}
		}
		out.Values["system.processes"] = []Point{good(integer(n), nil)}
	case "network":
		interfaces, e := net.Interfaces()
		if e != nil {
			logging.Failure("probe.source."+group, "cause", logging.Cause(e))
			return fail("read_failed")
		}
		selected := map[string]net.Interface{}
		for _, iface := range interfaces {
			if iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			if _, err := os.Stat(filepath.Join("/sys/devices/virtual/net", iface.Name)); err == nil {
				continue
			}
			selected[iface.Name] = iface
		}
		for name := range s.interfaces {
			if _, ok := selected[name]; !ok {
				delete(s.interfaces, name)
				delete(s.indexes, name)
				delete(s.identities, name)
			}
		}
		b, e := os.ReadFile("/proc/net/dev")
		if e != nil {
			logging.Failure("probe.source."+group, "cause", logging.Cause(e))
			return fail("read_failed")
		}
		counters := map[string][]string{}
		for _, line := range strings.Split(string(b), "\n") {
			name, rest, ok := strings.Cut(line, ":")
			if ok {
				counters[strings.TrimSpace(name)] = strings.Fields(rest)
			}
		}
		clock, clockErr := bootClock()
		for name, iface := range selected {
			var identity unix.Stat_t
			identityErr := unix.Stat(filepath.Join("/sys/class/net", name), &identity)
			fingerprint := fmt.Sprintf("%d:%d:%d", identity.Ino, identity.Ctim.Sec, identity.Ctim.Nsec)
			if identityErr != nil {
				fingerprint = uuid()
			}
			if s.indexes[name] != iface.Index || s.interfaces[name] == "" || s.identities[name] != fingerprint {
				s.identities[name] = fingerprint
				s.interfaces[name] = s.boot + ":" + strconv.Itoa(iface.Index) + ":" + uuid()
				s.indexes[name] = iface.Index
			}
			f := counters[name]
			tags := map[string]string{"interface_id": name}
			for _, direction := range []string{"rx", "tx"} {
				p := bad("error", "read_failed", tags)
				index := 0
				if direction == "tx" {
					index = 8
				}
				if len(f) >= 16 && s.boot != "" && clockErr == nil {
					v, err := strconv.ParseUint(f[index], 10, 64)
					if err == nil {
						p = good(integer(v), tags)
						p.CounterEpoch = s.interfaces[name]
						monotonic := clock.Sec*1000 + clock.Nsec/1000000
						p.Monotonic = &monotonic
					}
				}
				out.Values["network."+direction+".total"] = append(out.Values["network."+direction+".total"], p)
			}
		}

	}
	logging.Recovered("probe.source." + group)
	out.At = time.Now().UTC()
	return out
}
func addCapacity(out map[string][]Point, group string, used, total uint64, tags map[string]string) {
	out[group+".used"] = append(out[group+".used"], good(integer(used), tags))
	out[group+".total"] = append(out[group+".total"], good(integer(total), tags))
	p := bad("unavailable", "zero_capacity", tags)
	if total > 0 {
		p = good(fmt.Sprintf("%.2f", float64(used)/float64(total)*100), tags)
	}
	out[group+".usage"] = append(out[group+".usage"], p)
}
