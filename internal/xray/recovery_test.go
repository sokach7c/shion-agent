package xray

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/xray/policy"
)

func TestCloseAlwaysReturnsLedgerFault(t *testing.T) {
	manager := New(filepath.Join(t.TempDir(), "state.json"))
	manager.policies.RequireLedger()
	if manager.Close() == nil || manager.Close() == nil {
		t.Fatal("shutdown concealed ledger fault")
	}
}

func TestRetirementClearsNoticeAndPending(t *testing.T) {
	manager := pendingManager(t, "applying")
	if err := manager.Notify(PublicationNotice{Revision: "43", Hash: publicationFor("43", `{}`).Hash}); err != nil {
		t.Fatal(err)
	}
	state, err := manager.RetirePublication(t.Context(), "43")
	if err != nil || manager.nextNotice() != nil || state.State == "applying" || state.PublicationStage != "retired" {
		t.Fatal(state, err)
	}
	data, err := os.ReadFile(manager.path)
	var stored snapshot
	if err != nil || json.Unmarshal(data, &stored) != nil || stored.Pending != nil || stored.Retired != "43" {
		t.Fatal(stored, err)
	}
}

func TestLedgerHTTPStagingIsNotDurable(t *testing.T) {
	manager := New(filepath.Join(t.TempDir(), "state.json"))
	defer manager.Close()
	chunk := policy.Recovery{Generation: manager.policies.Report()["generation"].(string), ID: "4", Sequence: 2, Total: 4097, Digest: string(bytes.Repeat([]byte("a"), 64)), Records: make([]policy.Usage, 4096)}
	data, _ := json.Marshal(chunk)
	response := httptest.NewRecorder()
	manager.handleLedgerRecovery(response, httptest.NewRequest("POST", "/", bytes.NewReader(data)))
	var receipt map[string]bool
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &receipt) != nil || receipt["persisted"] || !receipt["staged"] || manager.policies.Report()["sequence"] != "1" {
		t.Fatal(response.Code, response.Body)
	}
}

func TestLoadRetriesInterruptedPublication(t *testing.T) {
	for _, stage := range []string{"applying", "unknown"} {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			pending := publicationFor("42", `{}`)
			state := snapshot{Pending: &pending, PendingStage: stage, PendingSince: time.Now(), Desired: "42", Error: "application_interrupted"}
			data, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			m := New(path)
			defer m.Close()
			if err := m.Load(); err != nil {
				t.Fatal(err)
			}
			status := m.Status()
			if status.PublicationStage != "received" || status.Desired != "42" || status.Error != "" {
				t.Fatalf("interrupted publication stuck: %+v", status)
			}
			if m.state.Pending == nil || m.state.Pending.Hash != pending.Hash || m.state.Error != "" {
				t.Fatal("pending content lost")
			}

		})
	}
}

func pendingManager(t *testing.T, stage string) *Manager {
	t.Helper()
	m := New(filepath.Join(t.TempDir(), "state.json"))
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	pending := publicationFor("42", `{}`)
	m.mu.Lock()
	m.state = snapshot{Pending: &pending, PendingStage: stage, PendingSince: time.Now(), Desired: "42", Error: "application_interrupted"}
	err := m.save()
	m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func TestNotifyRetriesUnknownPublicationDurably(t *testing.T) {
	m := pendingManager(t, "unknown")
	notice := PublicationNotice{Revision: "42", Hash: publicationFor("42", `{}`).Hash}
	if err := m.Notify(notice); err != nil {
		t.Fatal(err)
	}
	select {
	case <-m.syncWake:
	default:
		t.Fatal("sync not awakened")
	}
	m.mu.Lock()
	stage, failure := m.state.PendingStage, m.state.Error
	m.mu.Unlock()
	if stage != "received" || failure != "" {
		t.Fatal(stage, failure)
	}
	raw, err := os.ReadFile(m.path)
	if err != nil {
		t.Fatal(err)
	}
	var saved snapshot
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.PendingStage != "received" || saved.Error != "" || saved.Pending == nil || saved.Pending.Hash != notice.Hash {
		t.Fatal("retry not persisted", saved)
	}
	if err := m.Notify(notice); err != nil {
		t.Fatal("repeated notice rejected", err)
	}
	select {
	case <-m.syncWake:
		t.Fatal("received state redundantly restarted")
	default:
	}
}
func TestNotifyPreservesImmutableAndFailedPublications(t *testing.T) {
	for _, stage := range []string{"unknown", "failed"} {
		t.Run(stage, func(t *testing.T) {
			m := pendingManager(t, stage)
			different := PublicationNotice{Revision: "42", Hash: publicationFor("42", `{"outbounds":[]}`).Hash}
			if err := m.Notify(different); err == nil {
				t.Fatal("immutable publication conflict accepted")
			}
			if stage == "failed" {
				if err := m.Notify(PublicationNotice{Revision: "42", Hash: publicationFor("42", `{}`).Hash}); err != nil {
					t.Fatal(err)
				}
			}
			m.mu.Lock()
			actual, failure := m.state.PendingStage, m.state.Error
			m.mu.Unlock()
			if actual != stage || failure != "application_interrupted" {
				t.Fatal("state changed", actual, failure)
			}
			select {
			case <-m.syncWake:
				t.Fatal("invalid retry woke sync")
			default:
			}
		})
	}
}
func TestNotifyRestoresUnknownWhenPersistenceFails(t *testing.T) {
	m := pendingManager(t, "unknown")
	// A file used as the parent directory fails deterministically, including as root.
	blocked := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocked, []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	m.path = filepath.Join(blocked, "state.json")
	if err := m.Notify(PublicationNotice{Revision: "42", Hash: publicationFor("42", `{}`).Hash}); err == nil {
		t.Fatal("save failure ignored")
	}
	m.mu.Lock()
	stage, failure := m.state.PendingStage, m.state.Error
	m.mu.Unlock()
	if stage != "unknown" || failure != "application_interrupted" {
		t.Fatal("failed save lost state", stage, failure)
	}
	select {
	case <-m.syncWake:
		t.Fatal("unpersisted retry woke sync")
	default:
	}
}
