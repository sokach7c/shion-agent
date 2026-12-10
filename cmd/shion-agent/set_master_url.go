package main

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/urfave/cli/v3"
)

func setMasterURL(parent context.Context, cmd *cli.Command) error {
	if cmd.IsSet("mem-limit-mb") {
		return fmt.Errorf("--set-master-url cannot be combined with --mem-limit-mb")
	}
	path, err := filepath.Abs(cmd.String("config"))
	if err != nil {
		return err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return fmt.Errorf("cannot read configuration")
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	output, probeErr := exec.CommandContext(ctx, "systemctl", "show", "shion-agent.service", "--property=ActiveState", "--property=ExecStart").Output()
	standard := path == config.DefaultPath && probeErr == nil && strings.Contains(string(output), "--config "+config.DefaultPath)
	if err = config.ChangeMasterURL(path, cmd.String("set-master-url"), "", config.URLDigest(cfg.MasterURL)); err != nil {
		return err
	}
	if !standard {
		fmt.Println("Configuration saved; restart the process using this configuration manually.")
		return nil
	}
	if !strings.Contains(string(output), "ActiveState=active") {
		fmt.Println("Configuration saved; inactive service was not started.")
		return nil
	}
	if err = exec.CommandContext(ctx, "systemctl", "try-restart", "shion-agent.service").Run(); err != nil {
		return fmt.Errorf("configuration saved, but service restart failed; restart manually")
	}
	fmt.Println("Configuration saved; active Agent service restart requested.")
	return nil
}
