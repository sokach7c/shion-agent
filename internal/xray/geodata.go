package xray

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/sokach7c/shion-agent/internal/fsutil"
	"github.com/sokach7c/shion-agent/internal/geodata"
	"github.com/sokach7c/shion-agent/internal/logging"
	coregeo "github.com/xtls/xray-core/common/geodata"
)

// InstallGeo serializes DAT replacement and matcher reload with config builds.
// Each registry builds all replacements before switching its live matchers.
func (m *Manager) InstallGeo(kind, candidate, destination string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing {
		return context.Canceled
	}
	var reload func() error
	switch kind {
	case "geoip":
		reload = coregeo.IPReg.Reload
	case "geosite":
		reload = coregeo.DomainReg.Reload
	default:
		return errors.New("invalid GEO kind")
	}
	previous := ""
	cleanupPrevious := true
	if info, err := os.Lstat(destination); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("invalid GEO destination")
		}
		file, err := os.CreateTemp(filepath.Dir(destination), ".previous-*")
		if err != nil {
			return err
		}
		previous = file.Name()
		file.Close()
		os.Remove(previous)
		if err = os.Link(destination, previous); err != nil {
			return err
		}
		defer func() {
			if cleanupPrevious {
				_ = os.Remove(previous)
			}
		}()
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(candidate, destination); err != nil {
		return err
	}
	rollback := func(cause error) error {
		var err error
		if previous != "" {
			err = os.Rename(previous, destination)
		} else {
			err = os.Remove(destination)
		}
		// Keep the recovery copy if restoration itself fails.
		if err != nil {
			cleanupPrevious = false
		}
		return errors.Join(cause, logging.Stage("restore_previous_data", err), fsutil.SyncDirectory(filepath.Dir(destination)))
	}
	if err := fsutil.SyncDirectory(filepath.Dir(destination)); err != nil {
		return rollback(err)
	}
	if err := reload(); err != nil {
		return rollback(logging.Stage("reload_matchers", err))
	}
	if kind == "geoip" {
		m.policies.RetrySourceGeoIP()
	}
	return nil
}

// desiredGeodataKindsLocked includes the running/cache and pending publication:
// neither may lose its assets while a replacement is still waiting to apply.
func (m *Manager) desiredGeodataKindsLocked() map[string]bool {
	kinds := map[string]bool{}
	for _, p := range []*Publication{m.state.Pending, m.state.Publication} {
		if p != nil {
			needed, _ := p.requirements()
			for kind := range needed {
				kinds[kind] = true
			}
		}
	}
	if a := m.state.Authorization; a != nil {
		isGeoIP := func(rule string) bool { return strings.HasPrefix(rule, "geoip:") }
		for _, entries := range a.Configurations {
			for _, entry := range entries {
				if slices.ContainsFunc(entry.IPFilter.Entries, isGeoIP) {
					kinds["geoip"] = true
					return kinds
				}
				for _, policy := range entry.Policies {
					if slices.ContainsFunc(policy.IPFilter.Entries, isGeoIP) {
						kinds["geoip"] = true
						return kinds
					}
				}
			}
		}
	}
	return kinds
}

func (m *Manager) desiredGeodataKinds() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.desiredGeodataKindsLocked()
}

func sortedKinds(kinds map[string]bool) []string {
	result := []string{}
	for kind, needed := range kinds {
		if needed {
			result = append(result, kind)
		}
	}
	sort.Strings(result)
	return result
}

func (m *Manager) syncGeodataDemand() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.geodata != nil {
		m.geodata.SetRequired(m.desiredGeodataKindsLocked())
	}
}

// Publication data is immutable; callers hold the owner lock once mounted.
func (p *Publication) requirements() (geodata.Requirements, error) {
	if !p.geoReady || p.geoConfig != p.Config {
		p.geoKinds, p.geoError = requirements(p.Config)
		p.geoConfig, p.geoReady = p.Config, true
	}
	return p.geoKinds, p.geoError
}
