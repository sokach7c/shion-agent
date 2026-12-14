package transport

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/sokach7c/shion-agent/internal/config"
)

func newTestClient(t *testing.T, cfg *config.Config) *Client {
	t.Helper()
	return newClient(cfg, filepath.Join(t.TempDir(), "instance-id"))
}

func TestInstanceIdentityPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state/instance-id")
	first := newClient(&config.Config{}, path)
	second := newClient(&config.Config{}, path)
	id := first.instanceID
	decoded, err := hex.DecodeString(id)
	if err != nil || len(decoded) != 16 || second.instanceID != id || first.heartbeat()["instance_id"] != id {
		t.Fatal("identity not persisted", err)
	}
	file, err := os.Stat(path)
	if err != nil || file.Mode().Perm() != 0600 {
		t.Fatal(file, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if next := loadInstanceID(path); next == id {
		t.Fatal("reinstallation reused removed identity")
	}
	var wg sync.WaitGroup
	expected := loadInstanceID(path)
	for range 8 {
		wg.Go(func() {
			if actual := loadInstanceID(path); actual != expected {
				t.Error("concurrent identity changed")
			}
		})
	}
	wg.Wait()
	other := loadInstanceID(filepath.Join(t.TempDir(), "instance-id"))
	if other == expected {
		t.Fatal("different state dirs share identity")
	}
	// A regular file as the parent reliably simulates an unwritable state directory, even as root.
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	fallback := newClient(&config.Config{}, filepath.Join(blocked, "instance-id"))
	if len(fallback.instanceID) != 32 || fallback.heartbeat()["instance_id"] != fallback.instanceID {
		t.Fatal("no process-local fallback")
	}
}
