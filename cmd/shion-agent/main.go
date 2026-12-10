package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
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
	"github.com/sokach7c/shion-agent/internal/securechan"
	"github.com/sokach7c/shion-agent/internal/systeminfo"
	"github.com/sokach7c/shion-agent/internal/transport"
	"github.com/sokach7c/shion-agent/internal/version"
	"github.com/sokach7c/shion-agent/internal/xray"
	"github.com/xtls/xray-core/common/platform"
)

// DefaultShutdownTimeout bounds the graceful stop of the management listener.
const DefaultShutdownTimeout = 10 * time.Second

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
	var restart atomic.Bool
	err := serveAgent(cfg, cfgFile, memLimitMB, &restart)
	if restart.Load() {
		// serveAgent has returned through every cleanup, including the billing ledger.
		if execErr != nil {
			executable, execErr = os.Executable()
		}
		if execErr == nil {
			executable = strings.TrimSuffix(executable, " (deleted)")
			execErr = syscall.Exec(executable, os.Args, os.Environ())
		}
		fmt.Fprintln(os.Stderr, "Agent restart failed:", logging.Redact(execErr.Error()))
		os.Exit(1)
	}
	return err
}

func serveAgent(cfg *config.Config, cfgFile string, memLimitMB int64, restart *atomic.Bool) (resultErr error) {
	publicKey, err := securechan.ParsePublicKey(cfg.MasterPublicKey)
	if err != nil {
		return fmt.Errorf("valid master_public_key required for management listener")
	}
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

	// The transport client and the management API depend on each other: the client
	// serves the API's routes over RPC and the API reports the client's system info.
	// The client is built first on the (still empty) mux; routes and the Xray sync loop
	// are installed before Start. Port hiding is the one late reference: its hooks fire
	// only after Start, once the listener gate below exists.
	mux := http.NewServeMux()
	var ports *listenGate
	options := transport.Options{
		RPC:   mux,
		Probe: probeManager,
	}
	if cfg.HidePortOnWS != nil && *cfg.HidePortOnWS {
		options.OnWebSocketUp = func() { ports.onWSConnected() }
		options.OnWebSocketDown = func() { ports.onWSDisconnected() }
	}
	client := transport.NewClient(cfg, options)
	management := api.New(api.Deps{
		Config:        cfg,
		ConfigPath:    cfgFile,
		Gate:          gate,
		SystemInfo:    client.SystemInfo,
		XrayLogStatus: xrayManager.LogStatus,
		Routes:        slices.Concat(xrayManager.Routes(), managedService.Routes(), probeManager.Routes()),
		Restart:       func() { restart.Store(true); cancel() },
	})
	management.Register(mux)
	client.SetXraySync(func(ctx context.Context) {
		xrayManager.Sync(ctx, xray.SyncDeps{Exchange: client.ExchangeXray, Maintenance: gate.Run, Diagnostics: management.Diagnostics, Operation: managedService.Dispatch})
	})

	var server *http.Server
	defer func() {
		cancel()
		if server != nil {
			shutdownCtx, stop := context.WithTimeout(context.Background(), DefaultShutdownTimeout)
			if err := server.Shutdown(shutdownCtx); err != nil {
				slog.Error("Agent transport shutdown failed", "event", "agent.shutdown", "cause", logging.Cause(err))
				_ = server.Close()
				resultErr = errors.Join(resultErr, err)
			}
			stop()
		}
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
			resultErr = errors.Join(resultErr, err)
		}
		managedService.FakeSite.Close()
	}()
	var inbound http.Handler = mux
	inbound = transport.CryptoMiddleware(publicKey, cfg.Token, inbound)
	inbound = logging.Requests(inbound)
	inbound = transport.PullAuthMiddleware(cfg.Token, inbound)
	server = &http.Server{
		Addr: ":" + cfg.ListenPort, Handler: logging.RecoverHTTP(inbound), ErrorLog: logging.ServerLogger("management"),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 6 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 * 1024,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		slog.Error("Agent listener initialization failed", "event", "agent.start_failed", "stage", "listen", "port", cfg.ListenPort, "cause", logging.Cause(err))
		return fmt.Errorf("Agent listener initialization failed")
	}
	ports = newListenGate(server, listener)
	client.Start(ctx)
	slog.Info("Agent started", "event", "agent.start", "version", version.Version, "mode", cfg.ConnectionMode, "port", cfg.ListenPort, "log_level", cfg.LogLevel)
	<-ctx.Done()
	ports.stop()
	slog.Info("Management transport stopped; draining managed operations and core", "event", "agent.shutdown")
	return nil
}
