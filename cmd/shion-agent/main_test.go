package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sokach7c/shion-agent/internal/selfupdate"
)

func TestUpgradeStartupHealth(t *testing.T) {
	ledger := map[string]any{"storage_error": false}
	if !upgradeHealthy("startup_failed", ledger, false) {
		t.Fatal("runtime startup failure must allow management recovery")
	}
	if upgradeHealthy("snapshot_invalid", ledger, false) || upgradeHealthy("", ledger, true) ||
		upgradeHealthy("", map[string]any{"storage_error": true}, false) || upgradeHealthy("", nil, false) {
		t.Fatal("unreadable local state passed upgrade health check")
	}
}

func TestFailedExecRestoresAndRunsOldBinary(t *testing.T) {
	if path := os.Getenv("SHION_TEST_EXEC_PATH"); path != "" {
		token, err := selfupdate.Pending(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Fatal(execUpgrade(path, token))
	}
	path := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho previous-agent\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".new", []byte("not executable"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := selfupdate.Install(path, path+".new"); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(os.Args[0], "-test.run=^TestFailedExecRestoresAndRunsOldBinary$")
	command.Env = append(os.Environ(), "SHION_TEST_EXEC_PATH="+path)
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "previous-agent") {
		t.Fatal(string(output), err)
	}
	if token, err := selfupdate.Pending(path); err != nil || token != "" {
		t.Fatal(token, err)
	}
}
