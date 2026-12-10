package transport

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/sokach7c/shion-agent/internal/fsutil"
	"github.com/sokach7c/shion-agent/internal/logging"
)

const (
	defaultDMIUUIDPath = "/sys/class/dmi/id/product_uuid"
)

var defaultMachineIDPaths = []string{"/etc/machine-id", "/var/lib/dbus/machine-id"}

var instanceMu sync.Mutex

func loadInstanceID(path string) string {
	instanceMu.Lock()
	defer instanceMu.Unlock()
	data, err := os.ReadFile(path)
	if err == nil {
		value := strings.TrimSpace(string(data))
		decoded, invalid := hex.DecodeString(value)
		if invalid == nil && len(decoded) == 16 {
			return value
		}
	}
	id := requestID()
	if err == nil || errors.Is(err, os.ErrNotExist) {
		err = os.MkdirAll(filepath.Dir(path), 0755)
		if err == nil {
			err = fsutil.WriteAtomic(path, ".instance-id-*", []byte(id+"\n"), 0600)
		}
	}
	if err != nil {
		slog.Warn("Instance ID could not be persisted; using process-local identity", "event", "transport.instance_id", "cause", logging.Cause(err))
	}
	return id
}

// loadMachineID derives a stable, privacy-preserving SHA-256 host fingerprint
// from OS machine-id and hardware DMI UUID so uninstalling and reinstalling the
// Agent on the same server preserves identity, while cloned VMs or different
// hosts produce distinct IDs.
func loadMachineID(machinePaths []string, dmiUUIDPath string, fallbackInstanceID string) string {
	var mid string
	for _, path := range machinePaths {
		if value := readHostIdentityFile(path); value != "" {
			mid = value
			break
		}
	}
	dmi := readHostIdentityFile(dmiUUIDPath)

	var source string
	switch {
	case mid != "" && dmi != "":
		source = "shion-host-v1:mid=" + mid + ";dmi=" + dmi
	case mid != "":
		source = "shion-host-v1:mid=" + mid
	case dmi != "":
		source = "shion-host-v1:dmi=" + dmi
	default:
		source = "shion-host-v1:inst=" + fallbackInstanceID
	}
	sum := sha256.Sum256([]byte(source))
	return hex.EncodeToString(sum[:])
}

func readHostIdentityFile(path string) string {
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return normalizeHostToken(string(data))
}

func normalizeHostToken(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if len(value) < 8 || len(value) > 128 {
		return ""
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return ""
		}
	}
	switch value {
	case "uninitialized", "unknown", "none", "not specified", "default string", "to be filled by o.e.m.", "not present", "invalid", "system serial number":
		return ""
	}
	compact := strings.ReplaceAll(value, "-", "")
	if len(compact) > 0 && (allByte(compact, '0') || allByte(compact, 'f')) {
		return ""
	}
	return value
}

func allByte(s string, b byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != b {
			return false
		}
	}
	return true
}
