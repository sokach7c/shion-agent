package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/selfupdate"
)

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

func TestManagementRequiresMasterKeyBeforeSideEffects(t *testing.T) {
	for _, key := range []string{"", "invalid"} {
		cfg := &config.Config{MasterPublicKey: key, LogPath: "/must-not-be-created/shion.log"}
		if err := serveAgent(cfg, "", 0, &atomic.Bool{}); err == nil {
			t.Fatal("plaintext listener allowed")
		}
	}
}
