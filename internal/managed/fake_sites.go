package managed

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/sokach7c/shion-agent/internal/logging"
)

// FakeSites manages live instances; only one configured site may occupy a client.
// The managed dispatcher serializes mutations, including the single-site check.
// fake-sites.json persists the registered instance IDs.
type FakeSites struct {
	mu          sync.RWMutex
	dir, origin string
	sites       map[string]*FakeSite
	broken      bool
}

func (s *Service) OpenFakeSite(origin string) error {
	m := &FakeSites{dir: s.dir, origin: origin, sites: map[string]*FakeSite{}}
	s.FakeSite = m
	var registry []string
	raw, err := os.ReadFile(m.registryPath())
	if err == nil {
		if json.Unmarshal(raw, &registry) != nil {
			m.broken = true
			return fmt.Errorf("invalid website registry")
		}
	} else if !os.IsNotExist(err) {
		m.broken = true
		return err
	}
	var first error
	for _, id := range registry {
		if !validID.MatchString(id) {
			m.broken = true
			return fmt.Errorf("invalid website instance")
		}
		f := m.newSite(id)
		m.sites[id] = f
		if e := f.open(); e != nil {
			slog.Error("Website startup failed", "event", "fake_site.startup", "instance_id", id, "cause", logging.Cause(e))
			if first == nil {
				first = e
			}
		}
	}
	return first
}

// Broken reports unreadable persisted state, independent of listener health.
func (m *FakeSites) Broken() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.broken {
		return true
	}
	for _, site := range m.sites {
		if site.snap.Load().broken {
			return true
		}
	}
	return false
}

func (m *FakeSites) registryPath() string { return filepath.Join(m.dir, "fake-sites.json") }

func (m *FakeSites) saveRegistry() error {
	ids := slices.Sorted(maps.Keys(m.sites))
	return writeJSON(m.registryPath(), ids)
}

func (m *FakeSites) newSite(id string) *FakeSite {
	f := &FakeSite{
		instanceID: id,
		dir:        filepath.Join(m.dir, "fake-sites", id),
		root:       FakeSiteRoot(m.dir, id),
		origin:     m.origin,
		state:      fakeState{Address: "127.0.0.1", Port: 20667},
	}
	f.publishSnapshot()
	return f
}

func (m *FakeSites) Close() {
	m.mu.Lock()
	sites := slices.Collect(maps.Values(m.sites))
	m.mu.Unlock()
	for _, f := range sites {
		f.Close()
	}
}

// operation routes one website request. Status uses the lock-free snapshot
// path; mutating actions rely on Service.execSem to serialize cross-instance checks
// (including checkSiteSlot) so m.mu is never held across long downloads.
func (m *FakeSites) operation(ctx context.Context, q fakeRequest) (map[string]any, error) {
	if !validID.MatchString(q.InstanceID) {
		return nil, fmt.Errorf("invalid website instance")
	}
	if q.Action == "status" {
		m.mu.RLock()
		broken := m.broken
		f := m.sites[q.InstanceID]
		m.mu.RUnlock()
		if broken {
			return nil, fmt.Errorf("website registry unavailable")
		}
		if f == nil {
			return map[string]any{"status": "confirmed", "running": false, "removed": true, "instance_id": q.InstanceID}, nil
		}
		snap := f.snap.Load()
		if snap.broken {
			return nil, fmt.Errorf("fake site state unavailable")
		}
		result := snapshotResult("confirmed", *snap)
		result["instance_id"] = q.InstanceID
		return result, nil
	}
	m.mu.Lock()
	if m.broken {
		m.mu.Unlock()
		return nil, fmt.Errorf("website registry unavailable")
	}
	f := m.sites[q.InstanceID]
	if f == nil {
		if q.Action != "deploy" && q.Action != "remove" {
			m.mu.Unlock()
			return nil, fmt.Errorf("website instance missing")
		}
		f = m.newSite(q.InstanceID)
		m.sites[q.InstanceID] = f
		if err := m.saveRegistry(); err != nil {
			delete(m.sites, q.InstanceID)
			m.mu.Unlock()
			return nil, err
		}
		if err := f.open(); err != nil {
			f.mu.Lock()
			f.broken = true
			f.publishSnapshot()
			f.mu.Unlock()
		}
	}
	m.mu.Unlock()
	result, err := f.operation(ctx, q, func() error { return m.checkSiteSlot(q.InstanceID) })
	if result != nil {
		result["instance_id"] = q.InstanceID
	}
	return result, err
}

func (m *FakeSites) checkSiteSlot(instanceID string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for id, site := range m.sites {
		if id != instanceID && site.occupiesSlot() {
			return fmt.Errorf("another website instance configured")
		}
	}
	return nil
}

func (f *FakeSite) occupiesSlot() bool {
	if snap := f.snap.Load(); snap != nil {
		// A stopped but configured site still reserves the single listener slot.
		return snap.broken || snap.running ||
			!snap.state.Removed && (snap.state.Enabled || snap.state.Digest != "" || snap.state.OperationID != "")
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	// A stopped but configured site still reserves the single listener slot.
	return f.broken || f.server != nil ||
		!f.state.Removed && (f.state.Enabled || f.state.Digest != "" || f.state.OperationID != "")
}

// FakeSiteRoot is where a fake site's published content lives, beside its state.
func FakeSiteRoot(dir, id string) string { return filepath.Join(dir, "fake-sites", id, "www") }
