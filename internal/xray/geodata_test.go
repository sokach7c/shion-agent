package xray

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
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
		BillingFactor: 1, Direction: "total", ResetDay: 1, ResetSequence: "0",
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

func TestSyncRequestsGeodataOnSameExchangeAndWakesToApply(t *testing.T) {
	m, geo := geoXray(t)
	// GeoIP CN with CIDR 1.0.0.0/8 in the native DAT protobuf wire format.
	dat := []byte{0x0a, 14, 0x0a, 2, 'C', 'N', 0x12, 8, 0x0a, 4, 1, 0, 0, 0, 0x10, 8}
	var downloads atomic.Int32
	secondExchange := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads.Add(1)
		select {
		case <-secondExchange:
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		time.Sleep(50 * time.Millisecond)
		w.Write(dat)
	}))
	defer server.Close()
	c := geodata.Config{Protocol: 1, Revision: "1", GeoIP: server.URL, GeoSite: server.URL + "/unused", Hours: 1, Auto: true}
	p := publicationFor("2", `{"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","ip":["geoip:cn"],"outboundTag":"direct"}]}}`)
	grant := Authorization{Revision: "3", OfflineTolerance: 60, Entries: []AuthorizedInbound{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	var requests atomic.Int32
	var normal atomic.Int32
	exchange := func(ctx context.Context, raw []byte) ([]byte, error) {
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(raw, &payload); err != nil {
			return nil, err
		}
		if payload["geodata_request"] != nil {
			requests.Add(1)
			if string(payload["geodata_request"]) != `{"kinds":["geoip"]}` {
				t.Errorf("unexpected request: %s", raw)
			}
			return json.Marshal(map[string]any{"geodata": c})
		}
		if payload["revision"] != nil {
			return json.Marshal(map[string]any{"publication": p})
		}
		var kinds []string
		if err := json.Unmarshal(payload["geodata_needed"], &kinds); err != nil {
			t.Error(err)
		}
		count := normal.Add(1)
		if count == 2 {
			close(secondExchange)
		}
		if count == 1 && len(kinds) != 0 {
			t.Errorf("unconfigured node requested GEO: %v", kinds)
		}
		return json.Marshal(map[string]any{"authorization": grant, "notification": PublicationNotice{Revision: p.Revision, Hash: p.Hash}})
	}
	go func() {
		defer close(done)
		m.Sync(ctx, SyncDeps{Exchange: exchange, Maintenance: func(fn func() error) error { return fn() }})
	}()
	deadline := time.Now().Add(3 * time.Second) // Must wake on DAT completion, not the five-second heartbeat.
	for m.Status().Applied != "2" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if status := m.Status(); status.Applied != "2" {
		t.Fatalf("publication not applied after download: %+v", status)
	}
	if normal.Load() < 3 {
		t.Fatal("application did not wait for download completion wake")
	}
	if requests.Load() != 1 || downloads.Load() != 1 {
		t.Fatalf("requests=%d downloads=%d", requests.Load(), downloads.Load())
	}
	if geo.Status().Files["geosite"].Ready {
		t.Fatal("unused geosite downloaded")
	}
	// A subsequent publication and grant no longer need GEO. Apply must clear demand.
	grant.Revision = "4"
	if err := m.AcceptAuthorization(context.Background(), grant); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Apply(context.Background(), publicationFor("5", `{"outbounds":[{"tag":"direct","protocol":"freedom"}]}`)); err != nil {
		t.Fatal(err)
	}
	if got := m.Status().GeodataNeeded; len(got) != 0 {
		t.Fatalf("old dependency retained: %v", got)
	}
}

func TestSyncWithoutDemandNeverRequestsConfig(t *testing.T) {
	m, _ := geoXray(t)
	calls := 0
	ctx, cancel := context.WithCancel(context.Background())
	m.Sync(ctx, SyncDeps{Maintenance: func(fn func() error) error { return fn() }, Exchange: func(ctx context.Context, raw []byte) ([]byte, error) {
		calls++
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		if string(payload["geodata_needed"]) != "[]" || payload["geodata_request"] != nil {
			t.Fatalf("unexpected GEO request: %s", raw)
		}
		cancel()
		return []byte(`{}`), nil
	}})
	if calls != 1 {
		t.Fatal(calls)
	}
}
