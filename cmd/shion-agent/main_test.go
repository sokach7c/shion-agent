package main

import (
	"sync/atomic"
	"testing"

	"github.com/sokach7c/shion-agent/internal/config"
)

func TestManagementRequiresMasterKeyBeforeSideEffects(t *testing.T) {
	for _, key := range []string{"", "invalid"} {
		cfg := &config.Config{MasterPublicKey: key, LogPath: "/must-not-be-created/shion.log"}
		if err := serveAgent(cfg, "", 0, &atomic.Bool{}); err == nil {
			t.Fatal("plaintext listener allowed")
		}
	}
}
