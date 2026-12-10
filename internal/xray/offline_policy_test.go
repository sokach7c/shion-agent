package xray

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/xray/policy"
)

func TestOfflineActionKeepRunningPreservesLeaseAndReload(t *testing.T) {
	root := t.TempDir()
	statePath := filepath.Join(root, "state.json")
	m := New(statePath)
	gen := m.policies.Report()["generation"].(string)
	if err := m.RecoverLedger(context.Background(), policy.Recovery{ID: "10", Generation: gen, Sequence: 2}); err != nil {
		t.Fatalf("seed ledger baseline: %v", err)
	}

	// Invalid offline action must be rejected.
	bad := Authorization{
		Revision:         "1",
		OfflineTolerance: 60,
		OfflineAction:    "invalid",
		LedgerGeneration: gen,
		LedgerRecoveryID: "10",
		Configurations:   map[string][]AuthorizedInbound{},
	}
	if err := m.AcceptAuthorization(context.Background(), bad); err == nil {
		t.Fatal("expected invalid offline action error")
	}

	// Unleased manager must still report expired even if keep-offline is toggled.
	m.policies.SetKeepOffline(true)
	if !m.policies.LeaseExpired() {
		t.Fatal("unleased manager must remain expired")
	}
	m.policies.SetKeepOffline(false)

	grant := Authorization{
		Revision:         "2",
		OfflineTolerance: 60,
		OfflineAction:    "keep_running",
		LedgerGeneration: gen,
		LedgerRecoveryID: "10",
		Configurations:   map[string][]AuthorizedInbound{},
	}
	if err := m.AcceptAuthorization(context.Background(), grant); err != nil {
		t.Fatalf("accept keep_running authorization: %v", err)
	}

	// Simulate lease deadline passing in the past.
	m.mu.Lock()
	m.state.AuthorizedAt = time.Now().UTC().Add(-2 * time.Hour)
	m.leaseUntil = time.Now().Add(-time.Hour)
	m.policies.SetLease(m.leaseUntil)
	if err := m.save(); err != nil {
		m.mu.Unlock()
		t.Fatal(err)
	}
	m.mu.Unlock()

	if m.policies.LeaseExpired() {
		t.Fatal("keep_running lease should not expire after tolerance window")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart while controller is unreachable: keep_running must stay online.
	restarted := New(statePath)
	defer func() {
		if err := restarted.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := restarted.Load(); err != nil {
		t.Fatalf("reload keep_running snapshot: %v", err)
	}
	if restarted.Status().OfflineProtection {
		t.Fatal("keep_running should not enter offline protection on reload")
	}

	// Switching back to strict "stop" re-enables expiry enforcement immediately.
	strict := grant
	strict.Revision = "3"
	strict.OfflineAction = "stop"
	if err := restarted.AcceptAuthorization(context.Background(), strict); err != nil {
		t.Fatalf("accept strict authorization: %v", err)
	}
	restarted.policies.SetLease(time.Now().Add(-time.Second))
	if !restarted.policies.LeaseExpired() {
		t.Fatal("strict stop mode must expire after lease deadline")
	}
}
