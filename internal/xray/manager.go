// Package xray owns the embedded core and immutable controller publications.
package xray

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/sokach7c/shion-agent/internal/fsutil"
	"github.com/sokach7c/shion-agent/internal/geodata"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/xray/policy"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

const MaxConfigBytes = 2 * 1024 * 1024

type Publication struct {
	canonical           []byte
	failedAuthorization string
	buildError          error
	geoConfig           string
	geoKinds            geodata.Requirements
	geoReady            bool
	geoError            error
	Revision            string `json:"revision"`
	Hash                string `json:"config_hash"`
	// Config is the exact UTF-8 JSON text whose SHA-256 was computed by the controller.
	Config        string         `json:"config"`
	Authorization *Authorization `json:"authorization,omitempty"`
}
type snapshot struct {
	ErrorStage       string            `json:"last_error_stage,omitempty"`
	ErrorDetail      string            `json:"last_error_detail,omitempty"`
	Pending          *Publication      `json:"pending_publication,omitempty"`
	PendingStage     string            `json:"publication_stage,omitempty"`
	PendingSince     time.Time         `json:"received_at,omitempty"`
	AppliedGeodata   map[string]string `json:"applied_geodata,omitempty"`
	Retired          string            `json:"retired_revision,omitempty"`
	OfflineProtected bool              `json:"offline_protected"`
	Publication      *Publication      `json:"publication,omitempty"`
	Authorization    *Authorization    `json:"authorization,omitempty"`
	AuthorizedAt     time.Time         `json:"authorized_at"`
	Desired          string            `json:"desired_revision"`
	Stopped          bool              `json:"stopped"`
	Error            string            `json:"error,omitempty"`
}
type Status struct {
	ErrorStage         string            `json:"last_error_stage,omitempty"`
	ErrorDetail        string            `json:"last_error_detail,omitempty"`
	GeodataNeeded      []string          `json:"geodata_needed"`
	PublicationStage   string            `json:"publication_stage"`
	ReceivedHash       string            `json:"received_hash"`
	AppliedGeodata     map[string]string `json:"applied_geodata"`
	Geodata            *geodata.Status   `json:"geodata,omitempty"`
	Retired            string            `json:"retired_revision"`
	OfflineProtection  bool              `json:"offline_protection"`
	AuthorizationUntil string            `json:"authorization_until"`
	CoreVersion        string            `json:"core_version"`
	Running            bool              `json:"running"`
	Stopped            bool              `json:"stopped"`
	Desired            string            `json:"desired_revision"`
	Cached             string            `json:"cached_revision"`
	Applied            string            `json:"applied_revision"`
	Hash               string            `json:"config_hash"`
	State              string            `json:"sync_status"`
	Method             string            `json:"last_apply_method"`
	Error              string            `json:"last_error"`
}
type Manager struct {
	notice        *PublicationNotice
	syncWake      chan struct{}
	geodata       *geodata.Manager
	metricEpoch   string
	metricStarted time.Time
	// metricIDs caches inboundMetricIDs for the publication metricIDsFor.
	metricIDsFor         *Publication
	metricIDs            map[string]string
	metricIDsOK          bool
	authorizationApplied string
	needFullGrant        bool
	policies             *policy.PolicyManager
	leaseUntil           time.Time
	offline              bool
	watchDone            chan struct{}
	watchStop            chan struct{}
	mu                   sync.Mutex
	path                 string
	state                snapshot
	instance             *core.Instance
	runtimeConfig        *conf.Config
	applied              string
	method               string
	fault                string
	closing              bool
	closeOnce            sync.Once
	closeErr             error
}

// New creates a manager without GEO asset management.
func New(path string) *Manager {
	m := newManager(path)
	go m.watchLease()
	return m
}

// Open creates the manager together with the GEO assets it installs into the
// core; a completed GEO installation wakes synchronization.
func Open(ctx context.Context, statePath, geoRoot string) *Manager {
	m := newManager(statePath)
	m.geodata = geodata.New(ctx, geoRoot, m.InstallGeo)
	m.geodata.SetOnReady(func(string) { m.WakeSync() })
	go m.watchLease()
	return m
}

func newManager(path string) *Manager {
	return &Manager{syncWake: make(chan struct{}, 1), path: path, policies: policy.New(filepath.Join(filepath.Dir(path), "usage.db")), offline: true, watchDone: make(chan struct{}), watchStop: make(chan struct{})}
}

// GeodataOperation runs a controller GEO operation.
func (m *Manager) GeodataOperation(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	if m.geodata == nil {
		return nil, fmt.Errorf("GEO manager unavailable")
	}
	return m.geodata.Operation(ctx, raw)
}
func revision(value string) (uint64, error) {
	n, err := strconv.ParseUint(value, 10, 63)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != value {
		return 0, fmt.Errorf("invalid publication ID")
	}
	return n, nil
}
func validate(p Publication) error {
	if _, err := revision(p.Revision); err != nil {
		return err
	}
	if len(p.Config) == 0 || len(p.Config) > MaxConfigBytes {
		return fmt.Errorf("invalid configuration size")
	}
	hash := sha256.Sum256([]byte(p.Config))
	if p.Hash != hex.EncodeToString(hash[:]) {
		return fmt.Errorf("configuration digest mismatch")
	}
	return nil
}
func (m *Manager) Validate(p Publication) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := validate(p); err != nil {
		return err
	}
	_, _, err := build([]byte(p.Config))
	return err
}
func (m *Manager) Status() Status { m.mu.Lock(); defer m.mu.Unlock(); return m.status() }
func (m *Manager) status() Status {
	s := Status{GeodataNeeded: sortedKinds(m.desiredGeodataKindsLocked()), Retired: m.state.Retired, OfflineProtection: m.offline, AuthorizationUntil: m.leaseUntil.UTC().Format(time.RFC3339), CoreVersion: core.Version(), Running: m.instance != nil, Stopped: m.state.Stopped, Desired: m.state.Desired, Applied: m.applied, State: "unconfigured", Method: m.method, Error: m.fault}
	if m.geodata != nil {
		state := m.geodata.Status()
		s.Geodata = &state
	}
	if m.state.Publication != nil {
		s.Cached = m.state.Publication.Revision
		s.Hash = m.state.Publication.Hash
		s.State = "cached"
	}
	if s.Running && s.Applied == s.Cached {
		s.State = "applied"
	}
	if s.Error == "" {
		s.Error = m.state.Error
	}
	if m.offline && s.Error == "" {
		s.Error = "authorization_offline"
		s.State = "cached"
	}
	if s.Error != "" {
		s.State = "failed"
		if s.Error == "recovery_failed" {
			s.State = s.Error
		}
	}
	s.PublicationStage = m.state.PendingStage
	s.AppliedGeodata = m.state.AppliedGeodata
	if m.state.Pending != nil {
		s.ReceivedHash = m.state.Pending.Hash
	} else if m.state.Publication != nil && m.state.Publication.Revision == m.state.Desired {
		s.ReceivedHash = m.state.Publication.Hash
	}
	switch s.PublicationStage {
	case "received", "waiting_resources", "applying":
		s.State = "applying"
		// Current traffic may be offline while a new target is being prepared.
		// The independent offline_protection flag remains visible.
		if s.Error == "authorization_offline" {
			s.Error = ""
		}
	case "failed":
		s.State = "failed"
		if m.state.Error != "" {
			s.Error = m.state.Error
		}
		if s.Error == "recovery_failed" {
			s.State = "recovery_failed"
		}
	case "unknown":
		s.State = "unknown"
	}
	if s.Error != "" {
		s.ErrorStage, s.ErrorDetail = m.state.ErrorStage, m.state.ErrorDetail
		if s.Error == "authorization_offline" {
			s.ErrorStage, s.ErrorDetail = "authorization", "授权租约已过期，等待主控确认有效授权"
		}
	}
	return s
}

// Load never replaces an invalid existing snapshot with an empty/default proxy.
func (m *Manager) Load() (resultErr error) {
	defer m.syncGeodataDemand()
	m.mu.Lock()
	defer m.mu.Unlock()
	slog.Info("Loading Xray snapshot", "event", "xray.load")
	defer func() {
		if resultErr != nil {
			m.state.ErrorStage, m.state.ErrorDetail = "start", configurationErrorDetail(resultErr)
		}
		logging.Result(context.Background(), "Xray snapshot load finished", resultErr, "event", "xray.load", "state", m.status().State, "revision", m.applied, "error_code", m.status().Error, "offline_protected", m.offline, "has_authorization", m.state.Authorization != nil, "has_publication", m.state.Publication != nil, "manually_stopped", m.state.Stopped, "ledger_healthy", m.policies.Healthy(), "ledger_health", m.policies.HealthReason())
	}()
	data, err := os.ReadFile(m.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		m.fault = "snapshot_invalid"
		return err
	}
	var s snapshot
	if len(data) > 16*1024*1024 || json.Unmarshal(data, &s) != nil {
		m.fault = "snapshot_invalid"
		return fmt.Errorf("invalid snapshot")
	}
	if s.Retired != "" {
		if _, err = revision(s.Retired); err != nil {
			m.fault = "snapshot_invalid"
			return err
		}
	}
	if s.Desired != "" {
		if _, err = revision(s.Desired); err != nil {
			m.fault = "snapshot_invalid"
			return err
		}
	}
	if s.Publication != nil {
		if err = validate(*s.Publication); err != nil {
			m.fault = "snapshot_invalid"
			return err
		}
		desired, _ := revision(s.Desired)
		cached, _ := revision(s.Publication.Revision)
		if desired < cached {
			m.fault = "snapshot_invalid"
			return fmt.Errorf("invalid snapshot revision")
		}
	}
	if s.Pending != nil {
		if err := validate(*s.Pending); err != nil || s.Pending.Revision != s.Desired || s.PendingSince.IsZero() {
			m.fault = "snapshot_invalid"
			return fmt.Errorf("invalid pending publication")
		}
		switch s.PendingStage {
		case "received", "waiting_resources", "failed":
		case "applying", "unknown":
			s.PendingStage, s.Error = "received", ""
			s.ErrorStage, s.ErrorDetail = "", ""
		default:
			m.fault = "snapshot_invalid"
			return fmt.Errorf("invalid publication stage")
		}
	}
	// Import only the cached publication's grant from a pre-entries disk snapshot.
	// The next save writes the single list and the first sync requests a full grant.
	if s.Authorization != nil && s.Authorization.Entries == nil && s.Publication != nil {
		var legacy struct {
			Authorization struct {
				Views map[string]json.RawMessage `json:"configurations"`
			} `json:"authorization"`
		}
		if err := json.Unmarshal(data, &legacy); err != nil {
			m.fault = "snapshot_invalid"
			return err
		}
		if raw := legacy.Authorization.Views[s.Publication.Revision]; raw != nil {
			if err := json.Unmarshal(raw, &s.Authorization.Entries); err != nil {
				m.fault = "snapshot_invalid"
				return err
			}
		}
	}
	if s.Authorization != nil {
		var lease leaseSnapshot
		data, err := os.ReadFile(filepath.Join(filepath.Dir(m.path), "lease.json"))
		if err == nil && json.Unmarshal(data, &lease) == nil && lease.Revision == s.Authorization.Revision && !lease.AuthorizedAt.Before(s.AuthorizedAt) {
			s.AuthorizedAt = lease.AuthorizedAt
			s.OfflineProtected = lease.OfflineProtected
		}
	}
	m.state = s
	if s.Authorization != nil {
		m.needFullGrant = true
		if p := s.Authorization.ClientTraffic; p != nil {
			if err := p.Validate(); err != nil {
				return err
			}
			m.policies.SetClientTraffic(*p)
		}
		remaining := time.Until(s.AuthorizedAt.Add(time.Duration(s.Authorization.OfflineTolerance) * time.Second))
		keepOffline := s.Authorization.OfflineAction != "stop"
		if keepOffline || (!s.OfflineProtected && remaining > 0 && remaining <= time.Duration(s.Authorization.OfflineTolerance)*time.Second) {
			if remaining > 0 && remaining <= time.Duration(s.Authorization.OfflineTolerance)*time.Second {
				m.leaseUntil = time.Now().Add(remaining)
			} else {
				m.leaseUntil = s.AuthorizedAt.Add(time.Duration(s.Authorization.OfflineTolerance) * time.Second)
			}
			m.policies.SetKeepOffline(keepOffline)
			m.policies.SetLease(m.leaseUntil)
			m.offline = false
		}
	}
	if m.offline && s.Authorization != nil && !m.state.OfflineProtected {
		m.state.OfflineProtected = true
		if err := m.saveLease(); err != nil {
			return err
		}
	}
	if s.Publication == nil || s.Stopped || m.offline {
		return nil
	}
	cfg, pb, err := m.prepareRuntime(s.Publication)
	if err == nil {
		err = m.startInstance(cfg, pb)
	}
	if err != nil {
		_, _ = m.failure("start", configurationErrorCode(err, "startup_failed"), err)
		return err
	}
	if m.state.ErrorStage == "start" && s.Desired == s.Publication.Revision {
		m.state.Error, m.state.ErrorStage, m.state.ErrorDetail = "", "", ""
		if err := m.save(); err != nil {
			return err
		}
	}
	logging.CommitConfigSecrets()
	m.applied = s.Publication.Revision
	m.authorizationApplied = m.state.Authorization.Revision
	return nil
}
func (m *Manager) Apply(ctx context.Context, p Publication) (result Status, resultErr error) {
	defer m.syncGeodataDemand()
	started := time.Now()
	defer func() {
		logging.Result(ctx, "Publication request finished", resultErr, "event", "xray.publication_result", "revision", p.Revision, "operation_id", logging.Operation(ctx), "duration_ms", time.Since(started).Milliseconds())
	}()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing {
		return m.status(), fmt.Errorf("shutting down")
	}
	if err := ctx.Err(); err != nil {
		return m.status(), err
	}
	if err := validate(p); err != nil {
		return m.status(), err
	}

	target, _ := revision(p.Revision)
	retired, _ := revision(m.state.Retired)
	if target <= retired {
		return m.status(), fmt.Errorf("publication retired")
	}
	desired, _ := revision(m.state.Desired)
	if target < desired {
		return m.status(), fmt.Errorf("superseded publication")
	}
	if old := m.state.Publication; old != nil && old.Revision == p.Revision {
		if old.Hash != p.Hash {
			return m.status(), fmt.Errorf("publication is immutable")
		}
		if m.fault == "" && (m.state.Stopped || m.applied == p.Revision) {
			return m.status(), nil
		}
	}
	// A rejected publication is retried with a new publication ID, never on every poll.
	if target == desired && m.state.Error != "" {
		return m.status(), fmt.Errorf("publication requires explicit retry")
	}
	slog.Info("Xray publication received", "event", "xray.apply", "revision", p.Revision, "previous", m.applied, "bytes", len(p.Config))
	defer func() {
		logging.Result(ctx, "Xray publication finished", resultErr, "event", "xray.apply", "revision", p.Revision, "state", m.status().State, "method", m.method, "error_code", m.status().Error, "duration_ms", time.Since(started).Milliseconds())
	}()
	auth := m.state.Authorization
	if p.Authorization != nil {
		auth = p.Authorization
	}
	prepared, err := buildAuthorized(&p, auth)
	if err != nil {
		m.state.Desired = p.Revision
		return m.failure("build", configurationErrorCode(err, "invalid_config"), err)
	}
	if err := ctx.Err(); err != nil {
		return m.status(), err
	}
	oldState := m.state
	m.state.Desired = p.Revision
	m.state.Error = "application_interrupted"
	if p.Authorization != nil {
		// The authorization snapshot also persists the publication fence.
		if err = m.stageAuthorization(*p.Authorization, prepared); err != nil {
			m.state = oldState
			return m.status(), err
		}
		p.Authorization = nil
	} else {
		if err = m.save(); err != nil {
			m.state = oldState
			m.fault = "snapshot_write_failed"
			m.state.ErrorStage, m.state.ErrorDetail = "apply", configurationErrorDetail(err)
			return m.status(), err
		}
		if err = m.policies.ApplyAuthorization(prepared.policies, prepared.guards); err != nil {
			return m.failure("build", "authorization_apply_failed", err)
		}
	}
	cfg, pb := prepared.config, prepared.core
	previous, previousApplied := m.runtimeConfig, m.applied
	method := "cache_only"
	if !m.state.Stopped && !m.offline {
		method, err = m.applyConfig(ctx, cfg, pb)
		if err != nil {
			return m.rollback(previous, previousApplied, err)
		}
		m.runtimeConfig = cfg
		m.applied = p.Revision
	}
	m.state.Publication = &p
	m.state.Error = ""
	m.state.ErrorStage, m.state.ErrorDetail = "", ""
	// Commit cache and completion while holding the runtime lock, so concurrent
	// authorization persistence cannot save a new cache with an unfinished fence.
	m.state.Pending = nil
	m.state.PendingStage = "cached"
	if m.applied == p.Revision {
		m.state.PendingStage = "applied"
	}
	if m.geodata != nil {
		needed, _ := p.requirements()
		m.state.AppliedGeodata = m.geodata.Hashes(needed)
	}
	if err = m.save(); err != nil {
		m.state.Publication = oldState.Publication
		m.state.Pending = oldState.Pending
		m.state.PendingStage = "unknown"
		m.state.AppliedGeodata = oldState.AppliedGeodata
		return m.rollback(previous, previousApplied, err)
	}
	m.fault = ""
	logging.CommitConfigSecrets()
	m.method = method
	if m.instance != nil && m.state.Authorization != nil {
		m.authorizationApplied = m.state.Authorization.Revision
	}
	return m.status(), nil
}
func (m *Manager) failure(stage, code string, cause error) (Status, error) {
	slog.Error("Xray operation failed", "event", "xray.failure", "revision", m.state.Desired, "error_code", code, "cause", logging.Cause(cause))
	m.state.Error = code
	m.state.ErrorStage, m.state.ErrorDetail = stage, configurationErrorDetail(cause)
	m.fault = code
	if err := m.save(); err != nil {
		m.fault = "snapshot_write_failed"
		slog.Error("Could not persist Xray failure state", "event", "xray.snapshot", "cause", logging.Cause(err))
	}
	return m.status(), cause
}
func (m *Manager) rollback(previous *conf.Config, applied string, cause error) (Status, error) {
	slog.Warn("Restoring previous Xray runtime", "event", "xray.rollback", "revision", applied)
	if err := guard(func() error {
		// Rebuild the old base using this same, latest policy revision. Never
		// restore credentials or policy terms from a pre-revocation snapshot.
		if previous != nil && m.state.Publication != nil {
			cfg, _, err := m.prepareRuntime(m.state.Publication)
			if err != nil {
				return err
			}
			previous = cfg
		}
		return m.restoreRuntime(previous)
	}); err != nil {
		m.applied = ""
		return m.failure("rollback", "recovery_failed", errors.Join(logging.Stage("apply", cause), logging.Stage("rollback", err)))
	}
	slog.Info("Previous Xray runtime restored", "event", "xray.rollback", "revision", applied)
	m.applied = applied
	if m.instance != nil && m.state.Authorization != nil {
		m.authorizationApplied = m.state.Authorization.Revision
	}
	return m.failure("apply", configurationErrorCode(cause, "apply_failed"), cause)
}
func (m *Manager) Control(ctx context.Context, action string) (result Status, resultErr error) {
	started := time.Now()
	operationID := strconv.FormatInt(started.UnixNano(), 10)
	slog.Info("Xray control requested; waiting for runtime lock", "event", "xray.control", "stage", "wait_runtime_lock", "action", action, "operation_id", operationID)
	m.mu.Lock()
	defer m.mu.Unlock()
	slog.Info("Xray control started", "event", "xray.control", "stage", "execute", "action", action, "revision", m.applied, "operation_id", operationID, "lock_wait_ms", time.Since(started).Milliseconds())
	defer func() {
		logging.Result(ctx, "Xray control finished", resultErr, "event", "xray.control", "operation_id", operationID, "action", action, "running", m.instance != nil, "offline_protected", m.offline, "manually_stopped", m.state.Stopped, "ledger_healthy", m.policies.Healthy(), "ledger_health", m.policies.HealthReason(), "error_code", m.status().Error, "duration_ms", time.Since(started).Milliseconds())
	}()
	if m.closing {
		return m.status(), fmt.Errorf("shutting down")
	}
	if err := ctx.Err(); err != nil {
		return m.status(), err
	}
	if action != "start" && action != "stop" && action != "restart" {
		return m.status(), fmt.Errorf("invalid action")
	}
	if action != "stop" && m.state.Publication == nil {
		return m.status(), fmt.Errorf("no published configuration")
	}
	previous, applied, oldState := m.runtimeConfig, m.applied, m.state
	if action == "stop" {
		if err := m.closeInstance(); err != nil {
			return m.failure("start", "stop_failed", err)
		}
		m.state.Stopped = true
		m.applied = ""
	} else {
		if m.offline {
			return m.status(), fmt.Errorf("authorization lease expired")
		}
		cfg, pb, err := m.prepareRuntime(m.state.Publication)
		if err != nil {
			return m.failure("start", configurationErrorCode(err, "startup_failed"), err)
		}
		if action == "restart" {
			if err = m.closeInstance(); err != nil {
				return m.failure("start", "stop_failed", err)
			}
		}
		if _, err = m.applyConfig(ctx, cfg, pb); err != nil {
			return m.rollback(previous, applied, err)
		}
		m.runtimeConfig = cfg
		m.state.Stopped = false
		m.applied = m.state.Publication.Revision
	}
	if m.state.Publication != nil && m.state.Desired == m.state.Publication.Revision {
		m.state.Error = ""
		m.state.ErrorStage, m.state.ErrorDetail = "", ""
	}
	if err := m.save(); err != nil {
		m.state = oldState
		return m.rollback(previous, applied, err)
	}
	m.fault = ""
	m.method = action
	if m.instance != nil && m.state.Authorization != nil {
		m.authorizationApplied = m.state.Authorization.Revision
	}
	return m.status(), nil
}

// Close preserves the explicit stopped flag for restoration after an Agent restart.
// Close stops GEO management before the core; GEO installation takes the manager lock.
func (m *Manager) Close() error {
	m.closeOnce.Do(func() {
		if m.geodata != nil {
			m.geodata.Stop()
		}
		m.mu.Lock()
		m.closing = true
		close(m.watchStop)
		m.applied = ""
		err := m.closeInstance()
		m.mu.Unlock()
		<-m.watchDone
		m.closeErr = errors.Join(err, m.policies.Stop())
	})
	return m.closeErr
}

type leaseSnapshot struct {
	Revision         string    `json:"revision"`
	AuthorizedAt     time.Time `json:"authorized_at"`
	OfflineProtected bool      `json:"offline_protected"`
}

func (m *Manager) saveLease() error {
	a := m.state.Authorization
	lease := leaseSnapshot{Revision: a.Revision, AuthorizedAt: m.state.AuthorizedAt, OfflineProtected: m.state.OfflineProtected}
	data, err := json.Marshal(lease)
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(filepath.Join(filepath.Dir(m.path), "lease.json"), ".lease-*", data, 0600)
}

func (m *Manager) save() error {
	slog.Debug("Persisting Xray snapshot", "event", "xray.snapshot", "revision", m.state.Desired, "stopped", m.state.Stopped)
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(m.state)
	if len(data) > 16*1024*1024 {
		return fmt.Errorf("snapshot exceeds limit")
	}
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(m.path, ".state-*", data, 0600)
}

// WarpReferenced checks the Agent's own cached publication before account deletion.
func (m *Manager) WarpReferenced() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.Publication == nil {
		return false
	}
	var config struct {
		Outbounds []struct {
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
	}
	if json.Unmarshal([]byte(m.state.Publication.Config), &config) != nil {
		return true
	}
	for _, outbound := range config.Outbounds {
		if outbound.Protocol == "wireguard" {
			return true
		}
	}
	return false
}
