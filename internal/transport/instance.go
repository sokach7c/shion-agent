package transport

import (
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
