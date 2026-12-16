package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sokach7c/shion-agent/internal/api"
	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/maintenance"
	"github.com/sokach7c/shion-agent/internal/managed"
	"github.com/sokach7c/shion-agent/internal/probe"
	"github.com/sokach7c/shion-agent/internal/selfupdate"
	"github.com/sokach7c/shion-agent/internal/systeminfo"
	"github.com/sokach7c/shion-agent/internal/transport"
	"github.com/sokach7c/shion-agent/internal/version"
	"github.com/sokach7c/shion-agent/internal/xray"
	"github.com/xtls/xray-core/common/platform"
)

// DefaultShutdownTimeout bounds the graceful drain of managed operations.
const DefaultShutdownTimeout = 10 * time.Second

const upgradeEnv = "SHION_UPGRADE_ATTEMPT"

var errShutdown = errors.New("critical shutdown failure")

func rollbackUpgrade(binary, token string) error {
	if err := selfupdate.Finish(binary, token, true); err != nil {
		return fmt.Errorf("rollback upgrade: %w", err)
	}
	os.Unsetenv(upgradeEnv)
	return syscall.Exec(binary, os.Args, os.Environ())
}

func setupMemoryLimit(memLimitMB int64) {
	if debug.SetMemoryLimit(-1) != math.MaxInt64 {
		return
	}
	if memLimitMB > 0 {
		debug.SetMemoryLimit(memLimitMB << 20)
		return
	}
	if total := systeminfo.MemoryTotal(); total > 0 {
		debug.SetMemoryLimit(total / 4 * 3)
	}
}

func runAgent(cfg *config.Config, cfgFile string, memLimitMB int64) error {
	// Capture executable path before any in-place upgrade unlinks the running inode on Linux.
	executable, execErr := os.Executable()
	if execErr != nil {
		return execErr
	}
	token, err := selfupdate.Pending(executable)
	if err != nil {
		return err
	}
	if token != "" && token != os.Getenv(upgradeEnv) {
		return rollbackUpgrade(executable, token)
	}
	var restart atomic.Bool
	err = serveAgent(cfg, cfgFile, memLimitMB, &restart)
	if errors.Is(err, errShutdown) && os.Getenv(upgradeEnv) != "" {
		os.Unsetenv(upgradeEnv)
		return errors.Join(err, selfupdate.Finish(executable, token, true))
	}
	if !restart.Load() {
		return err
	}
	executable = strings.TrimSuffix(executable, " (deleted)")
	token, pendingErr := selfupdate.Pending(executable)
	if pendingErr != nil {
		return errors.Join(err, pendingErr)
	}
	if err != nil {
		if token != "" {
			err = errors.Join(err, selfupdate.Finish(executable, token, true))
		}
		return fmt.Errorf("restart aborted after shutdown failure: %w", err)
	}
	if token == "" {
		return syscall.Exec(executable, os.Args, os.Environ())
	}
	return execUpgrade(executable, token)
}

func execUpgrade(executable, token string) error {
	watcher := exec.Command(executable+".previous", "__watch-upgrade", token, strconv.Itoa(os.Getpid()))
	if err := watcher.Start(); err != nil {
		return errors.Join(err, selfupdate.Finish(executable, token, true))
	}
	go watcher.Wait()
	execErr := syscall.Exec(executable, os.Args, append(os.Environ(), upgradeEnv+"="+token))
	fmt.Fprintln(os.Stderr, "Upgrade exec failed; restoring previous binary:", logging.Redact(execErr.Error()))
	return errors.Join(execErr, rollbackUpgrade(executable, token))
}

func serveAgent(cfg *config.Config, cfgFile string, memLimitMB int64, restart *atomic.Bool) (resultErr error) {
	logging.RegisterSecrets(cfg.Token)
	logs, err := logging.Setup(cfg.LogPath, cfg.LogLevel)
	if err != nil {
		return fmt.Errorf("open Agent log: %w", err)
	}
	defer func() {
		slog.Info("Agent process exiting", "event", "agent.exit")
		drainCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		_ = logging.Flush(drainCtx)
		_ = logs.Close()
	}()
	setupMemoryLimit(memLimitMB)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	xrayLogs, err := xray.SetupLogging(cfg.LogPath)
	if err != nil {
		slog.Error("Xray log initialization failed", "event", "logs.initialize", "cause", logging.Cause(err))
		return fmt.Errorf("initialize Xray logs failed")
	}
	defer xrayLogs.Close()
	paths := cfg.Paths()
	if err := migrateLayout(paths, config.LegacyAssetDir); err != nil {
		return fmt.Errorf("state layout migration failed; see agent.layout_migration logs")
	}
	if err := os.Setenv(platform.AssetLocation, paths.Geodata); err != nil {
		return fmt.Errorf("configure GEO asset directory failed")
	}

	managedCtx, cancelManaged := context.WithCancel(context.Background())
	defer cancelManaged()
	gate := &maintenance.Gate{}
	xrayManager := xray.Open(ctx, paths.XrayState, paths.Geodata)
	managedService := managed.New(paths.Managed, managed.Deps{
		Root:             managedCtx,
		Gate:             gate,
		Geodata:          xrayManager.GeodataOperation,
		SourceBindings:   xrayManager.SourceBindings,
		WarpReferenced:   xrayManager.WarpReferenced,
		ToolsDisabled:    cfg.ToolsEnabled != nil && !*cfg.ToolsEnabled,
		ToolsDir:         paths.Tools,
		CertificatePaths: cfg.CertificatePaths,
		Reload: func(ctx context.Context) (bool, error) {
			if !xrayManager.Status().Running {
				return false, nil
			}
			_, err := xrayManager.Control(ctx, "restart")
			return true, err
		},
	})
	if err := managedService.Certificates.Recover(); err != nil {
		slog.Error("Certificate recovery required; management remains available", "event", "certificate.recovery", "cause", logging.Cause(err))
	}
	if err := managedService.OpenFakeSite(cfg.MasterURL); err != nil {
		slog.Error("Fake site startup unavailable", "event", "fake_site.startup", "cause", logging.Cause(err))
	}
	if err := xrayManager.Load(); err != nil {
		slog.Error("Snapshot or runtime unavailable; management remains available", "event", "xray.startup", "cause", logging.Cause(err))
	}
	probeManager := probe.New(ctx, xrayManager)

	// WebSocket RPC dispatches directly to this in-process mux.
	mux := http.NewServeMux()
	client := transport.NewClient(cfg, transport.Options{OnXrayWake: xrayManager.WakeSync, RPC: mux, Probe: probeManager})
	management := api.New(api.Deps{
		Config:        cfg,
		ConfigPath:    cfgFile,
		Gate:          gate,
		SystemInfo:    client.SystemInfo,
		XrayLogStatus: xrayManager.LogStatus,
		Routes:        slices.Concat(xrayManager.Routes(), managedService.Routes()),
		Restart:       func() { restart.Store(true); cancel() },
	})
	management.Register(mux)
	client.SetXraySync(func(ctx context.Context) {
		xrayManager.Sync(ctx, xray.SyncDeps{Exchange: client.ExchangeXray, Maintenance: gate.Run})
	})

	defer func() {
		cancel()
		client.Stop()
		probeManager.Stop()
		// Drain operations before closing the core they may reload or write to.
		drained := make(chan struct{})
		go func() { managedService.Wait(); close(drained) }()
		select {
		case <-drained:
		case <-time.After(DefaultShutdownTimeout):
			cancelManaged()
			<-drained
		}
		cancelManaged()
		if err := xrayManager.Close(); err != nil {
			slog.Error("Core shutdown did not complete cleanly", "event", "xray.shutdown", "cause", logging.Cause(err))
			resultErr = errors.Join(resultErr, errShutdown, err)
		}
		managedService.FakeSite.Close()
	}()
	if token := os.Getenv(upgradeEnv); token != "" {
		binary, err := os.Executable()
		if err == nil && upgradeHealthy(xrayManager.Status().Error, xrayManager.AuthorizationReport(), managedService.FakeSite.Broken()) {
			err = selfupdate.Finish(binary, token, false)
		} else {
			err = errors.Join(err, errors.New("upgrade startup health check failed"))
		}
		if err != nil {
			return err
		}
		os.Unsetenv(upgradeEnv)
	}
	client.Start(ctx)
	slog.Info("Agent started", "event", "agent.start", "version", version.Version, "log_level", cfg.LogLevel)
	<-ctx.Done()
	slog.Info("Management transport stopped; draining managed operations and core", "event", "agent.shutdown")
	return nil
}

// Listener and certificate failures can be repaired over the management channel.
func upgradeHealthy(xrayError string, report map[string]any, brokenSites bool) bool {
	return xrayError != "snapshot_invalid" && report["storage_error"] == false && !brokenSites
}
