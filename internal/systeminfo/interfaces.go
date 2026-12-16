package systeminfo

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// TrafficInterfaces selects the same uplinks for traffic accounting and monitoring.
func TrafficInterfaces() (map[string]net.Interface, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	return SelectTrafficInterfaces(interfaces, func(name string) bool {
		_, err := os.Stat(filepath.Join("/sys/devices/virtual/net", name))
		return err == nil
	}, func(file string) []byte {
		routes, _ := os.ReadFile(filepath.Join("/proc/net", file))
		return routes
	}), nil
}

// Physical interfaces retain their counters while down. Only virtual-only
// systems need an uplink fallback; skip overlays that also traverse the uplink.
func virtualUplink(name string) bool {
	for _, prefix := range []string{
		"wg", "tun", "tap", "docker", "br-", "veth", "tailscale", "virbr", "cni", "flannel",
		"dummy", "zt", "sit", "ip6tnl", "gre", "ip6gre", "lo",
	} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

// SelectTrafficInterfaces prefers physical counters, then the lowest-metric default uplink.
func SelectTrafficInterfaces(interfaces []net.Interface, virtual func(string) bool, routes func(string) []byte) map[string]net.Interface {
	physical, fallback := map[string]net.Interface{}, map[string]net.Interface{}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if !virtual(iface.Name) {
			physical[iface.Name] = iface
		} else if iface.Flags&net.FlagUp != 0 && virtualUplink(iface.Name) {
			fallback[iface.Name] = iface
		}
	}
	if len(physical) != 0 {
		return physical
	}
	for _, file := range []string{"route", "ipv6_route"} {
		if name := defaultUplink(routes(file), file == "ipv6_route", fallback); name != "" {
			return map[string]net.Interface{name: fallback[name]}
		}
	}
	return fallback
}

func defaultUplink(routes []byte, ipv6 bool, candidates map[string]net.Interface) string {
	var selected string
	var best uint64
	for _, line := range strings.Split(string(routes), "\n") {
		fields := strings.Fields(line)
		var name, cost, flags string
		base := 10
		if ipv6 {
			if len(fields) < 10 || fields[0] != "00000000000000000000000000000000" || fields[1] != "00" {
				continue
			}
			name, cost, flags, base = fields[9], fields[5], fields[8], 16
		} else {
			if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
				continue
			}
			name, cost, flags = fields[0], fields[6], fields[3]
		}
		if _, ok := candidates[name]; !ok {
			continue
		}
		bits, err := strconv.ParseUint(flags, 16, 32)
		if err != nil || bits&1 == 0 { // RTF_UP
			continue
		}
		metric, err := strconv.ParseUint(cost, base, 32)
		if err == nil && (selected == "" || metric < best) {
			best, selected = metric, name
		}
	}
	return selected
}
