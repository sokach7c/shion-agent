package xray

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/strictjson"
)

func TestIdleSyncLeavesMaintenanceAvailable(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "state.json"))
	defer m.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	first := true
	m.Sync(ctx, SyncDeps{
		Exchange: func(context.Context, []byte) ([]byte, error) {
			if !first {
				cancel()
			}
			first = false
			m.WakeSync()
			return []byte("{}"), nil
		},
		Maintenance: func(func() error) error {
			t.Fatal("idle sync requested maintenance")
			return nil
		},
	})
}

func TestWakeSyncAppliesFullGrantAlongsideLedgerDiagnostic(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "state.json"))
	defer m.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var calls int
	exchange := func(_ context.Context, data []byte) ([]byte, error) {
		calls++
		var request map[string]json.RawMessage
		if err := json.Unmarshal(data, &request); err != nil || request["state"] == nil || request["usage"] == nil {
			t.Fatalf("missing state or usage in exchange: %s", data)
		}
		if calls == 1 {
			// A wake that arrives during an exchange must trigger a fresh observation immediately.
			m.WakeSync()
			return json.Marshal(syncResponse{
				AuthorizationError:     "ledger time rejected",
				AuthorizationErrorCode: "invalid_ledger_time",
				Authorization:          &Authorization{Revision: "42", OfflineTolerance: 60, Entries: []AuthorizedInbound{}},
			})
		}
		if string(request["known_authorization_revision"]) != `"42"` {
			t.Fatal("full grant was not applied on the previous exchange")
		}
		cancel()
		return nil, nil
	}
	m.Sync(ctx, SyncDeps{Exchange: exchange, Maintenance: func(fn func() error) error { return fn() }})
	if calls != 2 {
		t.Fatal("wake did not interrupt the five-second sync timer")
	}
}

func TestSyncNegotiatesOnlyMatchingCachedAuthorization(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "state.json"))
	defer m.Close()
	check := func(want string) {
		t.Helper()
		var request map[string]any
		if err := json.Unmarshal(m.syncRequest(m.Status(), m.AuthorizationReport()), &request); err != nil {
			t.Fatal(err)
		}
		known, present := request["known_authorization_revision"]
		if request["authorization_lease_only"] != nil || present != (want != "") || present && known != want {
			t.Fatalf("known revision %v, want %q", known, want)
		}
	}
	check("")
	full := Authorization{Revision: "8", OfflineTolerance: 60, Entries: []AuthorizedInbound{}}
	if err := m.AcceptAuthorization(t.Context(), full); err != nil {
		t.Fatal(err)
	}
	check("8")
	lease := full
	lease.LeaseOnly, lease.Entries = true, nil
	lease.Revision = "9"
	deadline := m.leaseUntil
	if m.AcceptAuthorization(t.Context(), lease) == nil || deadline != m.leaseUntil {
		t.Fatal("mismatched lease renewed the authorization")
	}
	check("")
	stale := full
	stale.Revision = "7"
	if m.AcceptAuthorization(t.Context(), stale) == nil {
		t.Fatal("lost revision rollback fence")
	}
	if err := m.AcceptAuthorization(t.Context(), full); err != nil {
		t.Fatal(err)
	}
	check("8")
	m.mu.Lock()
	m.needFullGrant = true
	m.mu.Unlock()
	check("")
}

func TestPullPublicationGzipLimitsAndDigest(t *testing.T) {
	m := &Manager{}
	plain := `{"text":"` + strings.Repeat("界", 2048) + `"}`
	p := publicationFor("7", plain)
	notice := &PublicationNotice{Revision: p.Revision, Hash: p.Hash}
	for _, tc := range []struct{ name, content, wantError string }{
		{"valid", plain, ""},
		{"tampered", plain + " ", "configuration digest mismatch"},
		{"bomb", strings.Repeat("a", MaxConfigBytes+1), "invalid configuration size"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var compressed bytes.Buffer
			w := gzip.NewWriter(&compressed)
			if _, err := w.Write([]byte(tc.content)); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			exchange := func(_ context.Context, raw []byte) ([]byte, error) {
				var req map[string]string
				if json.Unmarshal(raw, &req) != nil || req["encoding"] != "gzip" || req["revision"] != p.Revision {
					t.Fatal(string(raw))
				}
				return json.Marshal(map[string]any{"publication": map[string]any{"revision": p.Revision, "config_hash": p.Hash, "config_gzip": compressed.Bytes()}})
			}
			got, err := m.pullPublication(t.Context(), exchange, notice)
			if tc.wantError != "" {
				if err == nil || err.Error() != tc.wantError || got != nil {
					t.Fatal(err)
				}
			} else if err != nil || got == nil || got.Config != plain {
				t.Fatal("failed to recover original configuration", err)
			}
		})
	}
}

// Controller documents are decoded strictly: the fields the controller sends are
// all declared, and anything undeclared is a protocol error rather than ignored.
func TestPullPublicationDecodesStrictly(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "state.json"))
	t.Cleanup(func() { _ = m.Close() })
	desired := &PublicationNotice{Revision: "7", Hash: strings.Repeat("a", 64)}
	reply := func(body string) Exchange {
		return func(context.Context, []byte) ([]byte, error) { return []byte(body), nil }
	}
	if p, err := m.pullPublication(context.Background(), reply(`{"publication":null}`), desired); err != nil || p != nil {
		t.Fatal("empty publication", p, err)
	}
	if _, err := m.pullPublication(context.Background(), reply(`{"publication":null,"unexpected":1}`), desired); err == nil {
		t.Fatal("undeclared field accepted")
	}
	if _, err := m.pullPublication(context.Background(), reply(`{"publication":{"revision":"7","config_hash":"`+strings.Repeat("a", 64)+`","config":"{}","extra":true}}`), desired); err == nil {
		t.Fatal("undeclared publication field accepted")
	}
}

// Mirrors shion-api xray/_synchronization.exchange.
func TestSyncResponseDeclaresControllerFields(t *testing.T) {
	controller := `{"authorization":null,"authorization_error":"","authorization_error_code":"","geodata":{"protocol":1,"revision":"1","geoip_url":"https://a","geosite_url":"https://b","auto_update":true,"interval_hours":24,"refresh_id":"","force":true},"notification":{"revision":"7","config_hash":"` + strings.Repeat("a", 64) + `"}}`
	var result syncResponse
	if err := strictjson.Unmarshal([]byte(controller), &result); err != nil {
		t.Fatal(err)
	}
	if result.Geodata == nil || !result.Geodata.Force {
		t.Fatal("decoded", result)
	}
	if strictjson.Unmarshal([]byte(`{"authorization":null,"surprise":true}`), &result) == nil {
		t.Fatal("undeclared field accepted")
	}
}
