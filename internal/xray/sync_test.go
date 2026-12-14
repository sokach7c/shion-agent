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
)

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
