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
	mu          sync.Mutex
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

func (m *FakeSites) registryPath() string { return filepath.Join(m.dir, "fake-sites.json") }

func (m *FakeSites) saveRegistry() error {
	ids := slices.Sorted(maps.Keys(m.sites))
	return writeJSON(m.registryPath(), ids)
}

func (m *FakeSites) newSite(id string) *FakeSite {
	return &FakeSite{
		instanceID: id,
		dir:        filepath.Join(m.dir, "fake-sites", id),
		root:       FakeSiteRoot(m.dir, id),
		origin:     m.origin,
		state:      fakeState{Address: "127.0.0.1", Port: 20667},
	}
}

func (m *FakeSites) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.sites {
		f.Close()
	}
}

func (m *FakeSites) operation(ctx context.Context, q fakeRequest) (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.broken {
		return nil, fmt.Errorf("website registry unavailable")
	}
	if !validID.MatchString(q.InstanceID) {
		return nil, fmt.Errorf("invalid website instance")
	}
	f := m.sites[q.InstanceID]
	if f == nil {
		switch q.Action {
		case "receipt":
			return map[string]any{"status": "unknown", "instance_id": q.InstanceID}, nil
		case "status":
			return map[string]any{"status": "confirmed", "running": false, "removed": true, "instance_id": q.InstanceID}, nil
		case "deploy", "remove":
		default:
			return nil, fmt.Errorf("website instance missing")
		}
		f = m.newSite(q.InstanceID)
		m.sites[q.InstanceID] = f
		if err := m.saveRegistry(); err != nil {
			delete(m.sites, q.InstanceID)
			return nil, err
		}
		if err := f.open(); err != nil {
			f.broken = true
		}
	}
	result, err := f.operation(ctx, q, func() error { return m.checkSiteSlot(q.InstanceID) })
	if result != nil {
		result["instance_id"] = q.InstanceID
	}
	return result, err
}

func (m *FakeSites) checkSiteSlot(instanceID string) error {
	for id, site := range m.sites {
		if id != instanceID && site.occupiesSlot() {
			return fmt.Errorf("another website instance configured")
		}
	}
	return nil
}

func (f *FakeSite) occupiesSlot() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	// A stopped but configured site still reserves the single listener slot.
	return f.broken || f.server != nil ||
		!f.state.Removed && (f.state.Enabled || f.state.Digest != "" || f.state.OperationID != "")
}

// FakeSiteRoot is where a fake site's published content lives, beside its state.
func FakeSiteRoot(dir, id string) string { return filepath.Join(dir, "fake-sites", id, "www") }
