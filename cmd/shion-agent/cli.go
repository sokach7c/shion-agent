package main

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/runtimeassets"
	"github.com/sokach7c/shion-agent/internal/selfupdate"
	"github.com/sokach7c/shion-agent/internal/version"
	"github.com/sokach7c/shion-agent/internal/xray/policy"
	"github.com/urfave/cli/v3"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "__ledger-version" {
		fmt.Println(policy.LedgerVersion)
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "__install-release" {
		binary, err := os.Executable()
		if err != nil {
			os.Exit(1)
		}
		staged := os.Args[2]
		if !strings.HasPrefix(staged, binary+".new.") {
			os.Exit(1)
		}
		schema, err := exec.Command(staged, "__ledger-version").Output()
		if err != nil || strings.TrimSpace(string(schema)) != strconv.Itoa(policy.LedgerVersion) {
			os.Exit(1)
		}
		if err := selfupdate.Install(binary, staged); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "__watch-upgrade" {
		backup, err := os.Executable()
		binary, ok := strings.CutSuffix(backup, ".previous")
		if err != nil || !ok {
			os.Exit(1)
		}
		parent, err := strconv.Atoi(os.Args[3])
		if err != nil || parent <= 1 {
			os.Exit(1)
		}
		token := os.Args[2]
		deadline := time.Now().Add(90 * time.Second)
		for {
			current, err := selfupdate.Pending(binary)
			if err != nil || current != token {
				return
			}
			if os.Getppid() != parent || time.Now().After(deadline) {
				if err := selfupdate.Finish(binary, token, true); err == nil && os.Getppid() == parent {
					_ = syscall.Kill(parent, syscall.SIGKILL)
				}
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	// The upgrade script relies on this entry point and its exit code; it never starts the agent.
	if len(os.Args) >= 2 && os.Args[1] == "__verify-release" {
		if len(os.Args) != 7 {
			fmt.Fprintln(os.Stderr, "usage: shion-agent __verify-release <binary> <sig> <manifest> <arch> <output>")
			os.Exit(2)
		}
		if err := selfupdate.CopyVerifiedRelease(os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6]); err != nil {
			fmt.Fprintln(os.Stderr, "verify failed:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	cmd := &cli.Command{
		Name:    "shion-agent",
		Usage:   "Run the Shion Agent",
		Version: version.Version,
		Commands: []*cli.Command{
			{
				Name:  "status",
				Usage: "Show the local systemd service state (controller connectivity is confirmed separately)",
				Action: func(ctx context.Context, cmd *cli.Command) error {
					if cmd.Args().Len() != 0 {
						return fmt.Errorf("unexpected positional arguments; use status --help for usage")
					}
					status := exec.CommandContext(ctx, "systemctl", "show", "--no-pager", "shion-agent.service",
						"--property=LoadState,UnitFileState,ActiveState,SubState,MainPID,Result,ExecMainStatus")
					status.Stdout = os.Stdout
					status.Stderr = os.Stderr
					return status.Run()
				},
			},
			{
				Name:  "uninstall",
				Usage: "Remove the standard systemd installation, configuration, state and log files",
				Action: func(ctx context.Context, cmd *cli.Command) error {
					if cmd.Args().Len() != 0 {
						return fmt.Errorf("unexpected positional arguments; use uninstall --help for usage")
					}
					uninstall := exec.CommandContext(ctx, "bash", "-c", runtimeassets.AgentUninstall, "shion-agent-uninstall", "--wait")
					uninstall.Stdin = os.Stdin
					uninstall.Stdout = os.Stdout
					uninstall.Stderr = os.Stderr
					if err := uninstall.Run(); err != nil {
						return fmt.Errorf("uninstall: %w", err)
					}
					return nil
				},
			},
		},
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "config", Aliases: []string{"c"}, Value: config.DefaultPath, Usage: "Agent YAML configuration; the only configuration source"},
			&cli.StringFlag{Name: "set-master-url", Usage: "Persist master URL in --config and restart the active standard service"},
			&cli.Int64Flag{Name: "mem-limit-mb", Usage: "Memory soft limit in MiB; non-positive uses 75% of system memory; effective GOMEMLIMIT takes priority"},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.Args().Len() != 0 {
				return fmt.Errorf("unexpected positional arguments; use --help for usage")
			}
			if cmd.IsSet("set-master-url") {
				return setMasterURL(ctx, cmd)
			}
			memLimitMB := cmd.Int64("mem-limit-mb")
			if memLimitMB > math.MaxInt64>>20 {
				return fmt.Errorf("--mem-limit-mb must not exceed %d", int64(math.MaxInt64>>20))
			}

			cfgFile := cmd.String("config")
			cfg, err := config.Load(cfgFile)
			if err != nil {
				return fmt.Errorf("load config: %w", err)
			}
			cfg.ApplyDefaults()
			if err := cfg.Validate(); err != nil {
				return fmt.Errorf("invalid config: %w", err)
			}
			return runAgent(cfg, cfgFile, memLimitMB)
		},
	}
	if err := cmd.Run(context.Background(), os.Args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if token := os.Getenv(upgradeEnv); token != "" {
			if binary, err := os.Executable(); err == nil {
				fmt.Fprintln(os.Stderr, rollbackUpgrade(binary, token))
			}
		}
		os.Exit(1)
	}
}
