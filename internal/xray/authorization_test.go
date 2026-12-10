package xray

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/xray/policy"
)

func TestAuthorizationSaveFailurePreservesMemoryAndGate(t *testing.T) {
	root := t.TempDir()
	m := New(filepath.Join(root, "state.json"))
	defer m.Close()
	now := time.Now().UTC()
	p := policy.Policy{UserID: "1", UserUUID: "test-user", InboundID: "2", Tag: "managed", Email: "shion:test-user", CredentialVersion: 1, StartsAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Multiplier: 10000, BillingFactor: 1, Direction: "total", ResetDay: 1, ResetSequence: "0"}
	m.state.Publication = &Publication{Revision: "1"}
	original := Authorization{Revision: "1", OfflineTolerance: 60, OfflineAction: "keep_running", LedgerGeneration: m.policies.Report()["generation"].(string), Configurations: map[string][]AuthorizedInbound{"1": {{Tag: p.Tag, Protocol: "vless", Policies: []policy.Policy{p}}}}}
	if err := m.stageAuthorization(original); err != nil {
		t.Fatal(err)
	}
	lease := m.leaseUntil
	blocker := filepath.Join(root, "file")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	m.path = filepath.Join(blocker, "state.json")
	rejected := original
	rejected.Revision = "2"
	rejected.OfflineAction = "stop"
	rejected.Configurations = map[string][]AuthorizedInbound{"1": {}}
	rejected.ClientTraffic = &policy.ClientTrafficPolicy{Limit: 1, Percent: 100, ResetDay: 1}
	if err := m.stageAuthorization(rejected); err == nil {
		t.Fatal("save unexpectedly succeeded")
	}
	if m.state.Authorization.Revision != "1" || m.leaseUntil != lease || m.offline || !m.policies.KeepOffline() {
		t.Fatal("failed authorization changed memory")
	}
	session, err := m.policies.Open(context.Background(), p.Tag, p.Email, "192.0.2.1", func() {})
	if err != nil {
		t.Fatal("failed authorization revoked existing policy", err)
	}
	session.Close()
}

func TestSocksAnonymousBaseIsDenied(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{"inbounds":[{"tag":"socks","protocol":"socks","port":1080,"settings":{"auth":"noauth"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	denied, _, guards, err := overlayAuthorization(cfg, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(denied)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Inbounds []struct {
			Settings struct {
				Auth     string              `json:"auth"`
				Accounts []map[string]string `json:"accounts"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(guards) != 1 || doc.Inbounds[0].Settings.Auth != "password" || len(doc.Inbounds[0].Settings.Accounts) != 1 {
		t.Fatal("anonymous SOCKS survived overlay")
	}
}
