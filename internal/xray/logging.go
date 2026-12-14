package xray

import (
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"time"

	diagnostics "github.com/sokach7c/shion-agent/internal/logging"
	corelog "github.com/xtls/xray-core/app/log"
	commonlog "github.com/xtls/xray-core/common/log"
)

var logPaths map[string]string

// The Agent owns writers across core rebuilds; closing a core handler never
// closes the shared file or registers another global writer.
type coreWriter struct {
	writer    *diagnostics.Writer
	important bool
}

func (w coreWriter) Handle(message commonlog.Message) {
	if w.writer.DropIfFull(w.important) {
		return
	}
	data := []byte(time.Now().UTC().Format(time.RFC3339Nano) + " [Xray] " + message.String() + "\n")
	if w.important {
		_, _ = w.writer.WriteImportant(data)
	} else {
		_, _ = w.writer.Write(data)
	}
}
func (w coreWriter) Close() error { return nil }

type logOwner struct {
	writers []*diagnostics.Writer
	once    sync.Once
}

func (o *logOwner) Close() error {
	o.once.Do(func() {
		for _, w := range o.writers {
			_ = w.Close()
		}
	})
	return nil
}
func SetupLogging(agentPath string) (io.Closer, error) {
	logPaths = map[string]string{"error": filepath.Join(filepath.Dir(agentPath), "xray-error.log"), "access": filepath.Join(filepath.Dir(agentPath), "xray-access.log")}
	owner := &logOwner{}
	handlers := map[string]commonlog.Handler{}
	for _, kind := range []string{"error", "access"} {
		w, err := diagnostics.NewWriter(logPaths[kind], kind == "error")
		if err != nil {
			_ = owner.Close()
			return nil, err
		}
		owner.writers = append(owner.writers, w)
		handlers[logPaths[kind]] = coreWriter{w, kind == "error"}
	}
	commonlog.RegisterHandler(handlers[logPaths["error"]])
	err := corelog.RegisterHandlerCreator(corelog.LogType_File, func(_ corelog.LogType, opts corelog.HandlerCreatorOptions) (commonlog.Handler, error) {
		h, ok := handlers[opts.Path]
		if !ok {
			return nil, fmt.Errorf("unmanaged log path")
		}
		return h, nil
	})
	if err != nil {
		_ = owner.Close()
		return nil, err
	}
	return owner, nil
}
func (m *Manager) LogStatus() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.runtimeConfig
	if cfg == nil || cfg.LogConfig == nil || m.instance == nil {
		return map[string]bool{"xray-error": false, "xray-access": false}
	}
	log := cfg.LogConfig
	return map[string]bool{"xray-error": log.LogLevel != "none", "xray-access": log.AccessLog != "none" && log.AccessLog != "" && log.LogLevel != "none"}
}
