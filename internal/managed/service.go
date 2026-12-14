// Package managed connects certificate and WARP operations to authenticated RPC.
package managed

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"

	"github.com/sokach7c/shion-agent/internal/certificates"
	"github.com/sokach7c/shion-agent/internal/fsutil"
	"github.com/sokach7c/shion-agent/internal/maintenance"
	"github.com/sokach7c/shion-agent/internal/subfetch"
	"github.com/sokach7c/shion-agent/internal/tools"
	"github.com/sokach7c/shion-agent/internal/warp"
)

// Deps are the components managed operations act on. They are fixed at construction.
type Deps struct {
	// Root bounds background operations; they outlive the request that started them.
	Root           context.Context
	Gate           *maintenance.Gate
	Geodata        func(context.Context, json.RawMessage) (json.RawMessage, error)
	SourceBindings func(context.Context, json.RawMessage) (json.RawMessage, error)
	// Reload restarts the running core after a certificate deployment.
	Reload         func(context.Context) (bool, error)
	WarpReferenced func() bool
	// ToolsDisabled opts this node out of controller-dispatched shell execution:
	// tool scripts and certificate post-deployment commands.
	ToolsDisabled bool
	// ToolsDir is the tools' SHION_STATE_DIR and scratch area; defaults to the service directory.
	ToolsDir string
	// CertificatePaths are the directories certificate deployments may write into.
	CertificatePaths []string
}

type Service struct {
	deps         Deps
	dir          string
	FakeSite     *FakeSites
	Certificates *certificates.Service
	Warp         *warp.Service
	Tools        *tools.Runner
	SubFetch     *subfetch.Fetcher
	mu           sync.Mutex    // fallback serializer when execSem is nil
	execSem      chan struct{} // context-aware serializer for operation execution
	jobsMu       sync.Mutex
	closing      bool
	jobs         map[string]*job
	work         sync.WaitGroup
}

type warpRequest struct {
	ID      string `json:"id"`
	Action  string `json:"action"`
	License string `json:"license"`
}

var validID = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

func New(dir string, deps Deps) *Service {
	toolsDir := deps.ToolsDir
	if toolsDir == "" {
		toolsDir = dir
	}
	return &Service{
		deps:    deps,
		execSem: make(chan struct{}, 1),
		jobs:    make(map[string]*job),
		dir:     dir,
		Certificates: certificates.New(filepath.Join(dir, "certificate-receipts"), certificates.Options{
			AllowedDirs:     deps.CertificatePaths,
			CommandsEnabled: !deps.ToolsDisabled,
		}),
		Warp:     warp.NewService(dir),
		SubFetch: subfetch.New(),
		Tools: tools.New(tools.Options{
			Root:     deps.Root,
			Gate:     deps.Gate,
			StateDir: toolsDir,
			Enabled:  !deps.ToolsDisabled,
		}),
	}
}

// Execute runs one operation synchronously, bypassing the job table.
func (s *Service) Execute(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	op, err := s.parse(raw)
	if err != nil {
		return nil, err
	}
	return s.execute(ctx, op)
}

func (s *Service) execute(ctx context.Context, op operation) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !op.concurrent && !op.receipt && op.action != "status" {
		if s.execSem != nil {
			select {
			case s.execSem <- struct{}{}:
				defer func() { <-s.execSem }()
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		} else {
			s.mu.Lock()
			defer s.mu.Unlock()
		}
	}
	result, err := op.run(ctx)
	if err != nil {
		return nil, err
	}
	return json.Marshal(result)
}

func (s *Service) warpStatus() (map[string]any, error) {
	if err := s.Warp.LoadError(); err != nil {
		return nil, err
	}
	state := s.Warp.State()
	r := map[string]any{"status": "unregistered", "outbounds": []any{}}
	if state != nil {
		out, err := s.Warp.BuildOutbounds()
		if err != nil {
			return nil, err
		}
		r = map[string]any{"status": "registered", "device_id": state.DeviceID, "addr_v4": state.AddrV4, "addr_v6": state.AddrV6, "license_active": state.LicenseActive, "outbounds": out}
	}
	return r, nil
}
func (s *Service) warpOperation(ctx context.Context, q warpRequest) (map[string]any, error) {
	var err error
	switch q.Action {
	case "status":
		return s.warpStatus()
	case "register":
		_, err = s.Warp.EnsureRegistered(ctx)
	case "refresh":
		_, err = s.Warp.RefreshConfig(ctx)
	case "license":
		_, err = s.Warp.SetLicense(ctx, q.License)
	case "unregister":
		if s.deps.WarpReferenced != nil && s.deps.WarpReferenced() {
			return map[string]any{"status": "failed", "error_code": "warp_still_referenced"}, nil
		}
		err = s.Warp.Uninstall(ctx)
	default:
		return nil, fmt.Errorf("unknown WARP action")
	}
	if err != nil {
		return nil, err
	}
	return s.warpStatus()
}
func writeJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return fsutil.WriteAtomic(path, ".operation-*", data, 0600)
}
