package api

import (
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/config"
)

func TestRestartRequestsShutdownAfterResponseGrace(t *testing.T) {
	called := make(chan struct{}, 1)
	h := New(Deps{Config: &config.Config{}, Restart: func() { called <- struct{}{} }})
	started := time.Now()
	h.restartAgent()
	select {
	case <-called:
		t.Fatal("restart was synchronous")
	default:
	}
	select {
	case <-called:
		if time.Since(started) < 250*time.Millisecond {
			t.Fatal("response grace skipped")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown not requested")
	}
}
