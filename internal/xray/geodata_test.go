package xray

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/geodata"
	"github.com/sokach7c/shion-agent/internal/xray/policy"
	"github.com/xtls/xray-core/common/platform"
)

func TestStringListGEOAndValidationEnvironment(t *testing.T) {
	needed, err := requirements(`{"routing":{"rules":[{"ip":"geoip:!us,!geoip:jp", "domain":"geosite:cn@ads,geosite:!tw"},{"sourceIP":["geoip:cn"]}]},"dns":{"servers":[{"domains":["geosite:ads"]}]}}`)
	if err != nil || !reflect.DeepEqual(needed, geodata.Requirements{"geoip": {"CN", "JP", "US"}, "geosite": {"ADS", "CN", "TW"}}) {
		t.Fatal(needed, err)
	}
	t.Setenv("SHION_VALIDATE_TEST", "original")
	manager := New(filepath.Join(t.TempDir(), "state.json"))
	defer manager.Close()
	if manager.Validate(publicationFor("1", `{"env":{"SHION_VALIDATE_TEST":"changed"}}`)) == nil || os.Getenv("SHION_VALIDATE_TEST") != "original" {
		t.Fatal("validation mutated process environment")
	}
}

func publicationFor(id, config string) Publication {
	hash := sha256.Sum256([]byte(config))
	return Publication{Revision: id, Config: config, Hash: hex.EncodeToString(hash[:])}
}

func geoXray(t *testing.T) (*Manager, *geodata.Manager) {
	t.Helper()
	root := t.TempDir()
	t.Setenv(platform.AssetLocation, root)
	m := New(filepath.Join(root, "state.json"))
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	geo := geodata.New(context.Background(), root, m.InstallGeo)
	t.Cleanup(geo.Stop)
	m.geodata = geo
	geo.SetOnReady(func(string) { m.WakeSync() })
	return m, geo
}

func TestGeodataDemandIncludesPendingCachedAndAuthorization(t *testing.T) {
	m, geo := geoXray(t)
	if got := sortedKinds(m.desiredGeodataKinds()); len(got) != 0 {
		t.Fatal(got)
	}
	cached := publicationFor("1", `{"routing":{"rules":[{"domain":["geosite:cn"]}]}}`)
	m.mu.Lock()
	m.state.Publication = &cached
	m.mu.Unlock()
	if err := m.receivePublication(publicationFor("2", `{"dns":{"servers":[{"expectIPs":["geoip:cn"]}]}}`)); err != nil {
		t.Fatal(err)
	}
	if got := sortedKinds(m.desiredGeodataKinds()); !reflect.DeepEqual(got, []string{"geoip", "geosite"}) {
		t.Fatal(got)
	}
	if !geo.NeedsConfig(m.desiredGeodataKinds()) {
		t.Fatal("missing config not requested")
	}
	// The old publication remains required until the replacement is committed.
	if err := m.receivePublication(publicationFor("3", `{}`)); err != nil {
		t.Fatal(err)
	}
	if got := sortedKinds(m.desiredGeodataKinds()); !reflect.DeepEqual(got, []string{"geosite"}) {
		t.Fatal(got)
	}
	m.mu.Lock()
	m.state.Publication = nil
	m.state.Pending = nil
	m.mu.Unlock()
	now := time.Now().UTC()
	account := policy.Policy{
		UserID: "1", UserUUID: "alice", InboundID: "2", Tag: "in", Email: "shion:alice",
		StartsAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Multiplier: 10000,
		Direction: "total", ResetDay: 1, ResetSequence: "0",
		IPFilter: policy.SourceFilter{Mode: "deny", Entries: []string{"geoip:cn"}},
	}
	grant := Authorization{Revision: "4", OfflineTolerance: 60,
		Entries: []AuthorizedInbound{{Tag: account.Tag, Protocol: "vless", Policies: []policy.Policy{account}}}}
	if err := m.AcceptAuthorization(context.Background(), grant); err != nil {
		t.Fatal(err)
	}
	if got := sortedKinds(m.desiredGeodataKinds()); !reflect.DeepEqual(got, []string{"geoip"}) {
		t.Fatal(got)
	}
	grant.Revision = "5"
	grant.Entries = []AuthorizedInbound{}
	if err := m.AcceptAuthorization(context.Background(), grant); err != nil {
		t.Fatal(err)
	}
	if got := sortedKinds(m.desiredGeodataKinds()); len(got) != 0 {
		t.Fatal(got)
	}
}
