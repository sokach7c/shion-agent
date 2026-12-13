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

func TestFailedOverlayCannotRenewAndCurrentStartRecovers(t *testing.T) {
	manager := New(filepath.Join(t.TempDir(), "state.json"))
	defer manager.Close()
	publication := publicationFor("42", `{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}]}`)
	manager.state.Publication, manager.state.Desired = &publication, "42"
	grant := Authorization{Revision: "43", OfflineTolerance: 60, LedgerGeneration: manager.policies.Report()["generation"].(string), Configurations: map[string][]AuthorizedInbound{"42": {{Tag: "in", Protocol: "socks", Clients: []json.RawMessage{json.RawMessage(`{"email":"no-policy"}`)}}}}}
	if manager.AcceptAuthorization(t.Context(), grant) == nil {
		t.Fatal("invalid overlay accepted")
	}
	raw, _ := json.Marshal(grant)
	if manager.ConfirmManagedLease(raw) == nil || manager.Status().ErrorStage != "authorization" {
		t.Fatal(manager.Status())
	}
	publication = publicationFor("42", `{}`)
	manager.state.ErrorStage, manager.state.Error = "start", "startup_failed"
	grant.Revision, grant.Configurations = "44", map[string][]AuthorizedInbound{"42": {}}
	if err := manager.AcceptAuthorization(t.Context(), grant); err != nil {
		t.Fatal(err)
	}
	if state := manager.Status(); state.Error != "" || !state.Running || state.State != "applied" {
		t.Fatal(state)
	}
	data, err := os.ReadFile(manager.path)
	var stored snapshot
	if err != nil || json.Unmarshal(data, &stored) != nil || stored.ErrorStage != "" {
		t.Fatal(stored, err)
	}
	raw, _ = json.Marshal(grant)
	if err := manager.ConfirmManagedLease(raw); err != nil {
		t.Fatal(err)
	}
}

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

func TestInboundFilterAuthorizationValidation(t *testing.T) {
	m, _ := geoXray(t)
	pub := publicationFor("1", `{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}]}`)
	m.state.Publication = &pub
	cfg, err := ParseConfig([]byte(pub.Config))
	if err != nil {
		t.Fatal(err)
	}
	invalid := AuthorizedInbound{Tag: "in", Protocol: "socks", IPFilter: policy.SourceFilter{Mode: "allow"}}
	grant := Authorization{Revision: "3", OfflineTolerance: 60, LedgerGeneration: m.policies.Report()["generation"].(string),
		Configurations: map[string][]AuthorizedInbound{"1": {}, "2": {invalid}}}
	if err := m.stageAuthorization(grant); err == nil || m.state.Authorization != nil {
		t.Fatal("accepted invalid filter for pending revision")
	}
	grant.Configurations = map[string][]AuthorizedInbound{"1": {invalid}}
	if err := m.stageAuthorization(grant); err == nil || m.state.Authorization != nil {
		t.Fatal("accepted invalid filter for active revision")
	}
	if _, _, _, err := overlayAuthorization(cfg, "1", &grant); err == nil {
		t.Fatal("overlay accepted invalid filter")
	}
	grant.Configurations["1"][0].IPFilter.Entries = []string{"geoip:missing"}
	if err := m.stageAuthorization(grant); err != nil {
		t.Fatal(err)
	}
	if !m.desiredGeodataKinds()["geoip"] || m.AuthorizationReport()["source_geoip_pending"] != true {
		t.Fatal("missing inbound GeoIP demand or pending status")
	}
	_, _, guards, err := overlayAuthorization(cfg, "1", &grant)
	if err != nil || len(guards) != 1 || guards[0].IPFilter.Mode != "allow" {
		t.Fatal(guards, err)
	}
}
