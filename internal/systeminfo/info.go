package systeminfo

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/sokach7c/shion-agent/internal/version"
)

// Info reads descriptive host information and capacities, never runtime usage metrics.
func Info() map[string]any {
	info := map[string]interface{}{
		"agent_version": version.Version,
		"os":            runtime.GOOS,
		"arch":          runtime.GOARCH,
		"cpu_cores":     runtime.NumCPU(), // Logical CPUs available at process start, not physical cores.
	}

	if hostname, err := os.Hostname(); err == nil {
		info["hostname"] = hostname
	}

	data, err := os.ReadFile("/etc/os-release")
	if os.IsNotExist(err) {
		data, err = os.ReadFile("/usr/lib/os-release")
	}
	if err == nil {
		release := make(map[string]string)
		for _, line := range strings.Split(string(data), "\n") {
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			key = strings.TrimSpace(key)
			switch key {
			case "ID", "NAME", "PRETTY_NAME", "VERSION_ID":
				value = strings.TrimSpace(value)
				if strings.HasPrefix(value, "\"") {
					unquoted, err := strconv.Unquote(value)
					if err != nil {
						continue
					}
					value = unquoted
				} else if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
					value = value[1 : len(value)-1]
				}
				release[key] = value
			}
		}
		name := release["PRETTY_NAME"]
		if name == "" {
			name = release["NAME"]
		}
		if name != "" {
			info["os_name"] = name
		}
		if release["ID"] != "" {
			info["os_id"] = release["ID"]
		}
		if release["VERSION_ID"] != "" {
			info["os_version"] = release["VERSION_ID"]
		}
	}

	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if kernel := strings.TrimSpace(string(data)); kernel != "" {
			info["kernel_version"] = kernel
		}
	}
	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			key, value, ok := strings.Cut(line, ":")
			if !ok || strings.TrimSpace(value) == "" {
				continue
			}
			switch strings.TrimSpace(key) {
			case "model name", "Processor", "Hardware":
				info["cpu_model"] = strings.TrimSpace(value)
			}
			if _, ok := info["cpu_model"]; ok {
				break
			}
		}
	}

	// Only the root filesystem is reported; summing mounts would count one filesystem twice.
	var disk syscall.Statfs_t
	if err := syscall.Statfs("/", &disk); err == nil && disk.Bsize > 0 {
		info["disk_path"] = "/"
		info["disk_total_bytes"] = disk.Blocks * uint64(disk.Bsize)
	}

	if total := MemoryTotal(); total > 0 {
		info["memory_total_bytes"] = total
	}
	return info
}
func MemoryTotal() int64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	return parseMemTotalBytes(string(data))
}
func parseMemTotalBytes(meminfo string) int64 {
	for _, line := range strings.Split(meminfo, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line) // ["MemTotal:", "1024000", "kB"]
		if len(fields) >= 2 {
			if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
				return kb * 1024
			}
		}
		break
	}
	return 0
}
