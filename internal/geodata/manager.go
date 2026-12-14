// Package geodata manages only Agent routing DAT assets, never City/MMDB data.
package geodata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sokach7c/shion-agent/internal/fsutil"
	"github.com/sokach7c/shion-agent/internal/logging"
)

type Config struct {
	Force    bool   `json:"force,omitempty"`
	Protocol int    `json:"protocol"`
	Revision string `json:"revision"`
	GeoIP    string `json:"geoip_url"`
	GeoSite  string `json:"geosite_url"`
	Auto     bool   `json:"auto_update"`
	Hours    int    `json:"interval_hours"`
	Refresh  string `json:"refresh_id"`
}
type Requirements map[string][]string

type FileState struct {
	Ready        bool   `json:"ready"`
	Matches      bool   `json:"matches_source"`
	State        string `json:"state"`
	Error        string `json:"error_code"`
	Updated      string `json:"updated_at"`
	Checked      string `json:"checked_at"`
	Hash         string `json:"sha256"`
	Source       string `json:"source_hash"`
	FetchHash    string `json:"fetch_hash,omitempty"`
	Refresh      string `json:"refresh_id"`
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
}
type Status struct {
	Revision string               `json:"revision"`
	Auto     bool                 `json:"auto_update"`
	Hours    int                  `json:"interval_hours"`
	Files    map[string]FileState `json:"files"`
}
type Manager struct {
	root            string
	mu              sync.Mutex
	applyMu         sync.Mutex
	config          *Config
	files           map[string]FileState
	next            map[string]time.Time
	jitter          map[string]time.Duration
	failures        map[string]int
	categories      map[string]map[string]bool
	notify          chan struct{}
	cancel          context.CancelFunc
	downloadCancel  context.CancelFunc
	downloadKind    string
	required        map[string]bool
	manualRequested map[string]bool
	onReady         func(string)
	done            chan struct{}
	install         func(string, string, string) error
}

func New(ctx context.Context, root string, install func(string, string, string) error) *Manager {
	ctx, cancel := context.WithCancel(ctx)
	m := &Manager{required: map[string]bool{}, manualRequested: map[string]bool{}, root: root, files: map[string]FileState{}, next: map[string]time.Time{}, jitter: map[string]time.Duration{}, failures: map[string]int{}, categories: map[string]map[string]bool{}, notify: make(chan struct{}, 1), cancel: cancel, done: make(chan struct{}), install: install}
	// URLs stay in memory; local validators and file metadata remain in the restricted state file.
	if info, err := os.Lstat(filepath.Join(root, "geodata-state.json")); err == nil && info.Mode().IsRegular() && info.Size() <= 65536 {
		if data, err := os.ReadFile(filepath.Join(root, "geodata-state.json")); err == nil {
			_ = json.Unmarshal(data, &m.files)
		}
	}
	if m.files == nil {
		m.files = map[string]FileState{}
	}
	for _, kind := range []string{"geoip", "geosite"} {
		state := m.files[kind]
		state.Ready = false
		state.Matches = false
		state.State = "missing"
		state.Error = ""
		path := filepath.Join(root, kind+".dat")
		h := sha256.New()
		codes, err := categories(path, kind, h)
		if err == nil {
			m.categories[kind] = codes
			hash := hex.EncodeToString(h.Sum(nil))
			if hash != state.Hash {
				state.Source = ""
				state.FetchHash = ""
				state.Refresh = ""
				state.Checked = ""
				state.ETag, state.LastModified = "", ""
			}
			state.Hash = hash
			state.Ready = true
			state.State = "ready"
		} else if _, statErr := os.Lstat(path); statErr == nil {
			slog.Warn("GEO data file invalid on startup", "event", "geodata.invalid", "kind", kind, "cause", logging.Cause(err))
		}
		m.files[kind] = state
	}
	go m.run(ctx)
	return m
}

// SetOnReady runs after installation and durable metadata commit, without manager locks.
func (m *Manager) SetOnReady(callback func(string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onReady = callback
}

func (m *Manager) wake() {
	select {
	case m.notify <- struct{}{}:
	default:
	}
}

// SetRequired never takes applyMu: Xray may call it while applying under WithResources.
func (m *Manager) SetRequired(kinds map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for _, kind := range []string{"geoip", "geosite"} {
		if m.required[kind] != kinds[kind] {
			changed = true
			m.next[kind] = time.Time{}
			m.failures[kind] = 0
		}
		m.required[kind] = kinds[kind]
		if !kinds[kind] && !m.manualRequested[kind] {
			if m.downloadKind == kind && m.downloadCancel != nil {
				m.downloadCancel()
			}
			state := m.files[kind]
			state.Error = ""
			state.State = "missing"
			if state.Ready {
				state.State = "ready"
			}
			m.files[kind] = state
		}
	}
	if changed {
		m.wake()
	}
}

func (m *Manager) NeedsConfig(kinds map[string]bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.config == nil && (kinds["geoip"] || kinds["geosite"])
}

func (m *Manager) Stop() { m.cancel(); <-m.done }
func (m *Manager) Status() Status {
	_ = m.CheckReady()
	m.mu.Lock()
	defer m.mu.Unlock()
	result := Status{Files: map[string]FileState{}}
	if m.config != nil {
		result.Revision = m.config.Revision
		result.Auto = m.config.Auto
		result.Hours = m.config.Hours
	}
	for _, kind := range []string{"geoip", "geosite"} {
		file := m.files[kind]
		// HTTP validators and download URL hashes are never exposed through the management API.
		file.FetchHash, file.ETag, file.LastModified = "", "", ""
		result.Files[kind] = file
	}
	return result
}

// CheckReady also catches files removed after startup without rebuilding DATs
// on every status poll. Installation is serialized by the Xray manager.
func (m *Manager) CheckReady() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var missing error
	for _, kind := range []string{"geoip", "geosite"} {
		s := m.files[kind]
		info, err := os.Lstat(filepath.Join(m.root, kind+".dat"))
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
			s.Ready = false
			s.Matches = false
			if s.State != "downloading" && s.State != "error" {
				s.State = "missing"
			}
			m.files[kind] = s
		}
		if !s.Ready && missing == nil {
			missing = failure(kind + "_missing")
		}
	}
	return missing
}

// Required checks only the files/categories referenced by this publication.
func (m *Manager) Required(required Requirements) error {
	_ = m.CheckReady()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, kind := range []string{"geoip", "geosite"} {
		codes, needed := required[kind]
		if !needed {
			continue
		}
		state := m.files[kind]
		if !state.Ready || !state.Matches {
			if m.config != nil && ((kind == "geoip" && m.config.GeoIP == "") || (kind == "geosite" && m.config.GeoSite == "")) {
				return failure("geodata_source_missing")
			}
			return failure(kind + "_missing")
		}
		for _, code := range codes {
			if !m.categories[kind][code] {
				if state.State == "downloading" || m.config != nil && state.Refresh != m.config.Refresh {
					return failure(kind + "_missing")
				}
				return fmt.Errorf("%w: %s", failure("geodata_category_missing"), code)
			}
		}
	}
	return nil
}

func (m *Manager) Hashes(required Requirements) map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	hashes := map[string]string{}
	for kind := range required {
		if state := m.files[kind]; state.Ready {
			hashes[kind] = state.Hash
		}
	}
	return hashes
}

func (m *Manager) Configure(c Config) error {
	if c.Protocol != 1 {
		return failure("invalid_geodata_protocol")
	}
	if c.Hours < 1 || c.Hours > 8760 {
		return failure("invalid_geodata_interval")
	}
	// Dynamic settings use canonical decimal Snowflake IDs, not timestamps.
	revision, err := strconv.ParseUint(c.Revision, 10, 63)
	if err != nil || revision == 0 || strconv.FormatUint(revision, 10) != c.Revision {
		return failure("invalid_geodata_revision")
	}
	if c.Refresh != "" {
		n, err := strconv.ParseUint(c.Refresh, 10, 64)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != c.Refresh {
			return failure("invalid_geodata_refresh")
		}
	}
	for _, raw := range []string{c.GeoIP, c.GeoSite} {
		if raw != "" {
			if _, err := checkedURL(raw); err != nil {
				slog.Warn("GEO settings rejected: invalid download URL", "event", "geodata.config_invalid", "error_code", safeCode(err))
				return err
			}
		}
	}
	force := c.Force
	c.Force = false // Force is a request, never part of the persistent configuration identity.
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if old := m.config; old != nil {
		previous, _ := strconv.ParseUint(old.Revision, 10, 63)
		if revision < previous {
			return nil
		}
		oldRefresh, _ := strconv.ParseUint(old.Refresh, 10, 64)
		newRefresh, _ := strconv.ParseUint(c.Refresh, 10, 64)
		if newRefresh < oldRefresh {
			c.Refresh = old.Refresh
		}
	}
	if force {
		for kind, raw := range map[string]string{"geoip": c.GeoIP, "geosite": c.GeoSite} {
			state := m.files[kind]
			// A completed refresh_id acknowledges repeated delivery.
			if raw != "" && (c.Refresh == "" || state.Refresh != c.Refresh || !state.Ready || !sourceMatches(state.Source, raw) || state.State == "error") {
				m.manualRequested[kind] = true
			}
		}
		m.wake()
	}
	if m.config != nil && *m.config == c {
		return nil
	}
	if m.downloadCancel != nil {
		m.downloadCancel()
	}
	previous := m.config
	m.config = &c
	for kind, raw := range map[string]string{"geoip": c.GeoIP, "geosite": c.GeoSite} {
		state := m.files[kind]
		state.Matches = state.Ready && (raw == "" || sourceMatches(state.Source, raw))
		urlChanged := previous != nil && (kind == "geoip" && previous.GeoIP != c.GeoIP || kind == "geosite" && previous.GeoSite != c.GeoSite)
		if urlChanged {
			// Switching mirrors or CDN prefixes keeps verified cached data valid while dropping old proxy validators.
			state.FetchHash, state.ETag, state.LastModified = "", "", ""
		}
		changed := previous == nil || previous.Refresh != c.Refresh || urlChanged
		if previous == nil || previous.Hours != c.Hours {
			m.jitter[kind] = time.Duration(rand.Int64N(int64(time.Duration(c.Hours)*time.Hour/10) + 1))
		}
		if !changed {
			m.files[kind] = state
			continue
		}
		state.State = "missing"
		state.Error = ""
		if state.Ready {
			state.State = "ready"
		}
		if raw == "" {
			delete(m.manualRequested, kind)
			state.State = "unconfigured"
			state.Error = ""
		}
		m.files[kind] = state
		m.next[kind] = time.Time{}
		m.failures[kind] = 0
	}
	select {
	case m.notify <- struct{}{}:
	default:
	}
	slog.Info("GEO settings received", "event", "geodata.config", "revision", c.Revision, "auto_update", c.Auto, "interval_hours", c.Hours, "geoip_configured", c.GeoIP != "", "geosite_configured", c.GeoSite != "")
	return nil
}
func (m *Manager) run(ctx context.Context) {
	defer close(m.done)
	timer := time.NewTicker(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.notify:
		case <-timer.C:
		}
		for _, kind := range []string{"geoip", "geosite"} {
			m.mu.Lock()
			if m.config == nil {
				m.mu.Unlock()
				break
			}
			if !m.required[kind] && !m.manualRequested[kind] {
				m.mu.Unlock()
				continue
			}
			c := *m.config
			raw := c.GeoIP
			if kind == "geosite" {
				raw = c.GeoSite
			}
			if raw == "" {
				if m.required[kind] {
					logging.Failure("geodata."+kind+".source", "kind", kind, "error_code", "geodata_source_missing")
				}
				m.mu.Unlock()
				continue
			}
			logging.Recovered("geodata." + kind + ".source")
			s := m.files[kind]
			checked, _ := time.Parse(time.RFC3339Nano, s.Checked)
			interval := time.Duration(c.Hours) * time.Hour
			// Stable per-process jitter spreads periodic downloads across clients.
			due := m.manualRequested[kind] || !s.Ready || !s.Matches || s.State == "error" || s.Refresh != c.Refresh || (c.Auto && time.Since(checked) >= interval+m.jitter[kind])
			if !due || time.Now().Before(m.next[kind]) {
				m.mu.Unlock()
				continue
			}
			wasManual := m.manualRequested[kind]
			attempt, cancel := context.WithCancel(ctx)
			m.downloadCancel = cancel
			m.downloadKind = kind
			slog.Info("Checking GEO source", "event", "geodata.check", "kind", kind, "force", wasManual)
			s.State = "downloading"
			s.Error = ""
			m.files[kind] = s
			m.mu.Unlock()
			err := m.update(attempt, c, kind, raw)
			cancel()
			m.mu.Lock()
			m.downloadCancel = nil
			m.downloadKind = ""
			current := m.config != nil && *m.config == c && (m.required[kind] || m.manualRequested[kind])
			if errors.Is(err, context.Canceled) {
				state := m.files[kind]
				if state.State == "downloading" {
					state.State = "missing"
					if state.Ready {
						state.State = "ready"
					}
					m.files[kind] = state
				}
			}
			if err != nil && current && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				s = m.files[kind]
				s.State = "error"
				s.Error = safeCode(err)
				m.files[kind] = s
				m.failures[kind]++
				delay := 30 * time.Second * time.Duration(1<<min(m.failures[kind]-1, 5))
				m.next[kind] = time.Now().Add(delay + time.Duration(rand.Int64N(int64(delay/5)+1)))
				if wasManual {
					// Manual updates always emit an immediate warning in the Agent log so operators see the failure directly.
					slog.Warn("GEO data update failed", "event", "geodata.update_failed", "kind", kind, "force", true, "error_code", s.Error, "cause", logging.Cause(err), "cached_file_retained", s.Ready, "retry_in_seconds", int(delay.Seconds()))
				}
				logging.Failure("geodata."+kind, "kind", kind, "stage", "update", "error_code", s.Error, "cause", logging.Cause(err), "cached_file_retained", s.Ready, "retry_in_seconds", int(delay.Seconds()))
			}
			var ready func(string)
			if err == nil && current {
				delete(m.manualRequested, kind)
				ready = m.onReady
			}
			m.mu.Unlock()
			if ready != nil {
				ready(kind)
			}
			if ctx.Err() != nil {
				return
			}
		}
	}
}
func (m *Manager) update(ctx context.Context, c Config, kind, raw string) error {
	if err := os.MkdirAll(m.root, 0700); err != nil {
		return logging.Stage("create_asset_directory", err)
	}
	if info, err := os.Lstat(m.root); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return failure("storage_failed")
	}
	file, err := os.CreateTemp(m.root, "."+kind+"-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	defer file.Close()
	m.mu.Lock()
	previous := m.files[kind]
	m.mu.Unlock()
	etag, modified := "", ""
	// Validators apply only to this source and a verified local file.
	destination := filepath.Join(m.root, kind+".dat")
	var verified os.FileInfo
	if previous.Ready {
		verified, _ = os.Lstat(destination)
		if actual, e := digest(destination); e != nil || actual != previous.Hash {
			verified = nil
			m.mu.Lock()
			state := m.files[kind]
			state.Ready, state.Matches = false, false
			m.files[kind] = state
			m.mu.Unlock()
		} else if previous.FetchHash == sha256Hex(raw) || previous.FetchHash == "" && previous.Source == sha256Hex(raw) {
			etag, modified = previous.ETag, previous.LastModified
		}
	}
	downloaded, err := download(ctx, raw, file, etag, modified)
	if err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	hash := previous.Hash
	var codes map[string]bool
	if !downloaded.NotModified {
		codes, err = categories(temporary, kind, nil)
		if err != nil {
			return logging.Stage("validate_data", err)
		}
		hash = downloaded.Hash
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// Configuration changes and commits serialize; superseded downloads never install.
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	m.mu.Lock()
	current := m.config != nil && *m.config == c && (m.required[kind] || m.manualRequested[kind])
	m.mu.Unlock()
	if !current {
		return context.Canceled
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	currentFile, _ := os.Lstat(destination)
	unchanged := verified != nil && currentFile != nil && os.SameFile(verified, currentFile) && verified.Size() == currentFile.Size() && verified.ModTime() == currentFile.ModTime()
	if !unchanged || previous.Hash != hash {
		if downloaded.NotModified {
			m.checkInstalled(kind)
			return failure("invalid_data")
		}
		candidate, err := os.Lstat(temporary)
		if err != nil {
			return err
		}
		if err = m.install(kind, temporary, destination); err != nil {
			m.checkInstalled(kind)
			return logging.Stage("install_data", err)
		}
		installed, err := os.Lstat(destination)
		if err != nil || !os.SameFile(candidate, installed) || candidate.Size() != installed.Size() || candidate.ModTime() != installed.ModTime() {
			m.checkInstalled(kind)
			return failure("invalid_data")
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	s := m.files[kind]
	if s.Hash != hash {
		s.Updated = now
	}
	if codes != nil {
		m.categories[kind] = codes
	}
	if downloaded.NotModified {
		if downloaded.ETag != "" {
			s.ETag = downloaded.ETag
		}
		if downloaded.LastModified != "" {
			s.LastModified = downloaded.LastModified
		}
	} else {
		s.ETag, s.LastModified = downloaded.ETag, downloaded.LastModified
	}
	s.Ready = true
	s.Matches = true
	s.State = "ready"
	s.Error = ""
	s.Checked = now
	s.Hash = hash
	s.Source = sourceHash(raw)
	s.FetchHash = sha256Hex(raw)
	s.Refresh = c.Refresh
	m.files[kind] = s
	m.failures[kind] = 0
	m.next[kind] = time.Time{}
	m.jitter[kind] = time.Duration(rand.Int64N(int64(time.Duration(c.Hours)*time.Hour/10) + 1))
	if err = m.persist(); err != nil {
		s.State = "error"
		s.Error = safeCode(err)
		m.files[kind] = s
		return logging.Stage("persist_metadata", err)
	}
	logging.Recovered("geodata." + kind)
	slog.Info("GEO data installed", "event", "geodata.updated", "kind", kind, "sha256", hash, "revision", c.Revision)
	return nil
}
func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func isGitHubHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "github.com" || host == "githubusercontent.com" || strings.HasSuffix(host, ".github.com") || strings.HasSuffix(host, ".githubusercontent.com")
}

// canonicalSource unwraps HTTPS CDN proxy prefixes around built-in GitHub asset URLs
// so toggling CDN acceleration preserves already verified local DAT caches.
func canonicalSource(raw string) string {
	outer, err := url.Parse(raw)
	if err != nil || outer.Scheme != "https" || outer.Host == "" {
		return raw
	}
	idx := strings.Index(outer.Path, "/https://")
	if idx < 0 {
		return raw
	}
	candidate := outer.Path[idx+1:]
	if outer.RawQuery != "" {
		candidate += "?" + outer.RawQuery
	}
	inner, err := url.Parse(candidate)
	if err != nil || inner.Scheme != "https" || inner.Host == "" || inner.Path == "" || !isGitHubHost(inner.Hostname()) {
		return raw
	}
	return candidate
}

func sourceHash(raw string) string {
	return sha256Hex(canonicalSource(raw))
}

func sourceMatches(recorded, raw string) bool {
	return recorded != "" && (recorded == sourceHash(raw) || recorded == sha256Hex(raw))
}
func digest(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", failure("invalid_data")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, io.LimitReader(f, maxBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func (m *Manager) persist() error {
	data, err := json.Marshal(m.files)
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(filepath.Join(m.root, "geodata-state.json"), ".metadata-*", data, 0600)
}

// WithResources prevents DAT commits between dependency validation and config application.
func (m *Manager) WithResources(fn func() error) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	return fn()
}

// Failed installs must not advertise an unconfirmed replacement as the old file.
func (m *Manager) checkInstalled(kind string) {
	actual, err := digest(filepath.Join(m.root, kind+".dat"))
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.files[kind]
	if err != nil || actual != state.Hash {
		state.Ready, state.Matches = false, false
		m.files[kind] = state
	}
}
