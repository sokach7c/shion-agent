package xray

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/strictjson"
	limiter "github.com/sokach7c/shion-agent/internal/xray/policy"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

// Authorization is one policy revision with overlays for the controller target
// and the Agent's confirmed cache/runtime. Every overlay uses current grants.
type Authorization struct {
	LedgerAck        string                         `json:"ledger_ack,omitempty"`
	ClientTraffic    *limiter.ClientTrafficPolicy   `json:"client_traffic,omitempty"`
	LedgerGeneration string                         `json:"ledger_generation,omitempty"`
	LedgerRecoveryID string                         `json:"ledger_recovery_id,omitempty"`
	OfflineTolerance int                            `json:"offline_tolerance_seconds"`
	OfflineAction    string                         `json:"offline_action,omitempty"`
	Revision         string                         `json:"revision"`
	Configurations   map[string][]AuthorizedInbound `json:"configurations"`
}

// optionalString reads an optional JSON string: absent or null is "", any other type is an error.
func optionalString(raw json.RawMessage) (string, error) {
	var value string
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	return value, json.Unmarshal(raw, &value)
}

func validOfflineAction(action string) bool {
	return action == "" || action == "stop" || action == "keep_running"
}

func (a *Authorization) entriesFor(revision string) ([]AuthorizedInbound, bool) {
	if a == nil {
		return nil, false
	}
	entries, ok := a.Configurations[revision]
	return entries, ok
}

type AuthorizedInbound struct {
	IPFilter    limiter.SourceFilter `json:"ip_filter,omitempty"`
	Key         string               `json:"key"`
	Tag         string               `json:"tag"`
	Protocol    string               `json:"protocol"`
	Clients     []json.RawMessage    `json:"clients"`
	Policies    []limiter.Policy     `json:"policies"`
	RouteClient json.RawMessage      `json:"route_client,omitempty"`
}

// Internal routing credentials never enter Clients/Policies or the user ledger.
func (entry AuthorizedInbound) routeEnabled() (bool, error) {
	if len(entry.RouteClient) == 0 {
		return false, nil
	}
	var client struct {
		Email    string `json:"email"`
		ID       string `json:"id"`
		User     string `json:"user"`
		Pass     string `json:"pass"`
		Password string `json:"password"`
		Auth     string `json:"auth"`
	}
	if err := json.Unmarshal(entry.RouteClient, &client); err != nil || client.Email != limiter.RouteIdentity {
		return false, fmt.Errorf("invalid routing identity")
	}
	valid := false
	switch entry.Protocol {
	case "vless", "vmess":
		valid = client.ID != ""
	case "http", "mixed", "socks":
		valid = client.User == limiter.RouteIdentity && client.Pass != ""
	case "trojan", "shadowsocks":
		valid = client.Password != ""
	case "hysteria":
		valid = client.Auth != ""
	}
	if !valid {
		return false, fmt.Errorf("invalid routing credential")
	}
	return true, nil
}

// accountProtocol selects the account-list wire format.
func accountProtocol(protocol string) bool {
	return protocol == "http" || protocol == "mixed" || protocol == "socks"
}
func guardedProtocol(protocol string) bool {
	return protocol == "vless" || protocol == "vmess" || protocol == "trojan" || protocol == "hysteria" || protocol == "shadowsocks" || accountProtocol(protocol)
}

// overlayAuthorization patches only guarded inbound credentials on the canonical
// JSON document instead of marshaling *conf.Config back out, so Xray structs with
// non-omitempty json.RawMessage fields (such as REALITY target/dest or XHTTP/KCP
// options) are never corrupted on round-trip.
func overlayAuthorization(base []byte, baseRevision string, authorization *Authorization) ([]byte, *conf.Config, []limiter.Policy, []limiter.InboundGuard, error) {
	if len(base) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("base configuration unavailable")
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(base, &document); err != nil {
		return nil, nil, nil, nil, err
	}
	var inbounds []map[string]json.RawMessage
	if rawInbounds := bytes.TrimSpace(document["inbounds"]); len(rawInbounds) > 0 && !bytes.Equal(rawInbounds, []byte("null")) {
		if err := json.Unmarshal(rawInbounds, &inbounds); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	entries := map[string]AuthorizedInbound{}
	if authorization != nil {
		selected, ok := authorization.entriesFor(baseRevision)
		if !ok {
			return nil, nil, nil, nil, fmt.Errorf("authorization for publication unavailable")
		}
		for _, entry := range selected {
			if _, exists := entries[entry.Tag]; exists {
				return nil, nil, nil, nil, fmt.Errorf("duplicate authorization tag")
			}
			entries[entry.Tag] = entry
		}
	}
	policies := []limiter.Policy{}
	guards := []limiter.InboundGuard{}
	for _, inbound := range inbounds {
		tag, tagErr := optionalString(inbound["tag"])
		protocol, protocolErr := optionalString(inbound["protocol"])
		if err := errors.Join(tagErr, protocolErr); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("invalid inbound tag or protocol: %w", err)
		}
		switch protocol {
		case "vless", "vmess", "trojan", "hysteria", "shadowsocks", "http", "mixed", "socks":
		default:
			continue
		}
		entry, managed := entries[tag]
		managed = managed && entry.Protocol == protocol
		settings := map[string]json.RawMessage{}
		if rawSettings := bytes.TrimSpace(inbound["settings"]); len(rawSettings) > 0 && !bytes.Equal(rawSettings, []byte("null")) {
			if err := json.Unmarshal(rawSettings, &settings); err != nil {
				return nil, nil, nil, nil, err
			}
		}
		field := "clients"
		if accountProtocol(protocol) {
			field = "accounts"
		}
		// All supported listeners require controller authorization, including restored base caches.
		// Never copy credentials or anonymous access from the base configuration.
		kept := make([]json.RawMessage, 0)
		guarded := guardedProtocol(protocol)
		route := false
		if managed {
			var err error
			route, err = entry.routeEnabled()
			if err != nil {
				return nil, nil, nil, nil, err
			}
		}
		if guarded {
			guards = append(guards, limiter.InboundGuard{Tag: tag, Route: route, IPFilter: entry.IPFilter})
		}
		var method string
		if protocol == "shadowsocks" {
			var err error
			if method, err = optionalString(settings["method"]); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("invalid shadowsocks method: %w", err)
			}
			if !strings.HasPrefix(method, "2022-") {
				delete(settings, "password")
			}
		}
		if managed {
			names := map[string]bool{}
			for _, policy := range entry.Policies {
				if policy.Tag != tag || !limiter.ManagedIdentity(policy.Email) || names[policy.Email] {
					return nil, nil, nil, nil, fmt.Errorf("invalid managed identity")
				}
				names[policy.Email] = true
			}
			for _, client := range entry.Clients {
				var identity struct {
					Email string `json:"email"`
					User  string `json:"user"`
					Pass  string `json:"pass"`
				}
				if err := json.Unmarshal(client, &identity); err != nil || !names[identity.Email] {
					return nil, nil, nil, nil, fmt.Errorf("credential missing policy")
				}
				if accountProtocol(protocol) && (identity.User != identity.Email || strings.Contains(identity.User, ":") || identity.Pass == "") {
					return nil, nil, nil, nil, fmt.Errorf("invalid managed proxy account")
				}
				delete(names, identity.Email)
				kept = append(kept, client)
			}
			if len(names) > 0 {
				return nil, nil, nil, nil, fmt.Errorf("policy missing credential")
			}
			policies = append(policies, entry.Policies...)
			if route {
				kept = append(kept, entry.RouteClient)
			}
		}
		// HTTP empty accounts enable anonymous access, while SS2022 empty clients
		// select the single-user implementation. A denied sentinel keeps the
		// authenticated/multi-user mode without creating a usable credential.
		if guarded && len(kept) == 0 && (accountProtocol(protocol) || protocol == "shadowsocks") {
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				return nil, nil, nil, nil, err
			}
			deny := map[string]string{"email": "shion:deny"}
			if accountProtocol(protocol) {
				deny = map[string]string{"user": "shion-deny", "pass": base64.RawURLEncoding.EncodeToString(secret), "email": "shion-deny"}
			} else if strings.HasPrefix(method, "2022-") {
				size := 32
				if strings.Contains(method, "128") {
					size = 16
				}
				deny["password"] = base64.StdEncoding.EncodeToString(secret[:size])
			} else {
				deny["method"] = method
				deny["password"] = base64.RawURLEncoding.EncodeToString(secret)
			}
			value, _ := json.Marshal(deny)
			kept = append(kept, value)
		}
		if accountProtocol(protocol) && guarded {
			settings["auth"] = json.RawMessage(`"password"`)
		}
		var err error
		settings[field], err = json.Marshal(kept)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		inbound["settings"], err = json.Marshal(settings)
		if err != nil {
			return nil, nil, nil, nil, err
		}
	}
	if err := limiter.ValidatePolicies(policies); err != nil {
		return nil, nil, nil, nil, err
	}
	if err := limiter.ValidateInboundGuards(guards); err != nil {
		return nil, nil, nil, nil, err
	}
	if inbounds != nil {
		var err error
		document["inbounds"], err = json.Marshal(inbounds)
		if err != nil {
			return nil, nil, nil, nil, err
		}
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	candidate, err := ParseConfig(raw)
	return raw, candidate, policies, guards, err
}

// stageAuthorization runs under the owner lock. Revocations update the policy
// gate before listener updates, so runtime rollback cannot undo a revocation.
func (m *Manager) stageAuthorization(a Authorization) error {
	if !m.policies.MatchesLedger(a.LedgerGeneration, a.LedgerRecoveryID) {
		return fmt.Errorf("authorization ledger mismatch")
	}
	if !m.policies.Healthy() {
		return fmt.Errorf("ledger not healthy")
	}
	if _, err := revision(a.Revision); err != nil {
		return err
	}
	if a.OfflineTolerance < 60 || a.OfflineTolerance > 604800 {
		return fmt.Errorf("invalid offline tolerance")
	}
	if !validOfflineAction(a.OfflineAction) {
		return fmt.Errorf("invalid offline action")
	}
	if m.state.Authorization != nil {
		old, _ := revision(m.state.Authorization.Revision)
		next, _ := revision(a.Revision)
		if next < old {
			return fmt.Errorf("stale authorization")
		}
	}
	if len(a.Configurations) > 3 {
		return fmt.Errorf("invalid authorization")
	}
	for base, entries := range a.Configurations {
		if _, err := revision(base); err != nil {
			return err
		}
		for _, entry := range entries {
			if _, err := limiter.ValidateSourceFilter(entry.IPFilter); err != nil {
				return err
			}
		}
	}
	var entries []AuthorizedInbound
	if m.state.Publication != nil {
		var ok bool
		entries, ok = a.entriesFor(m.state.Publication.Revision)
		if !ok {
			return fmt.Errorf("authorization for publication unavailable")
		}
	}
	var policies []limiter.Policy
	var guards []limiter.InboundGuard
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry.Tag == "" || seen[entry.Tag] {
			return fmt.Errorf("invalid authorization tag")
		}
		seen[entry.Tag] = true
		route, err := entry.routeEnabled()
		if err != nil {
			return err
		}
		policies = append(policies, entry.Policies...)
		if guardedProtocol(entry.Protocol) {
			guards = append(guards, limiter.InboundGuard{Tag: entry.Tag, Route: route, IPFilter: entry.IPFilter})
		}
	}
	if a.ClientTraffic != nil {
		if err := a.ClientTraffic.Validate(); err != nil {
			return err
		}
	}
	if err := limiter.ValidatePolicies(policies); err != nil {
		return err
	}
	oldState, oldLease, oldOffline := m.state, m.leaseUntil, m.offline
	m.state.Authorization = &a
	m.state.OfflineProtected = false
	m.state.AuthorizedAt = time.Now().UTC()
	m.leaseUntil = time.Now().Add(time.Duration(a.OfflineTolerance) * time.Second)
	m.offline = false
	if err := m.save(); err != nil {
		m.state, m.leaseUntil, m.offline = oldState, oldLease, oldOffline
		return err
	}
	if err := m.policies.ApplyAuthorization(policies, guards); err != nil {
		m.offline = true
		m.leaseUntil = time.Time{}
		m.policies.SetKeepOffline(false)
		m.policies.SetLease(time.Time{})
		return err
	}
	if a.ClientTraffic != nil {
		m.policies.SetClientTraffic(*a.ClientTraffic)
	} else {
		m.policies.SetClientTraffic(limiter.ClientTrafficPolicy{})
	}
	m.policies.SetKeepOffline(a.OfflineAction == "keep_running")
	m.policies.SetLease(m.leaseUntil)
	slog.Info("Authorization revision accepted", "event", "authorization.apply", "revision", a.Revision, "configurations", len(a.Configurations), "policies", len(policies))
	return nil
}
func (m *Manager) buildAuthorized(p *Publication) (*conf.Config, *core.Config, error) {
	canonical, _, err := prepareCanonical([]byte(p.Config))
	if err != nil {
		return nil, nil, err
	}
	auth := m.state.Authorization
	if _, ok := auth.entriesFor(p.Revision); !ok {
		return nil, nil, fmt.Errorf("authorization for publication unavailable")
	}
	secretData, candidate, policies, guards, err := overlayAuthorization(canonical, p.Revision, auth)
	if err != nil {
		return nil, nil, logging.Stage("overlay_authorization", err)
	}
	logging.ConfigSecrets(secretData)
	pb, err := candidate.Build()
	if err != nil {
		return nil, nil, logging.Stage("build_authorized_config", err)
	}
	if err = m.policies.ApplyAuthorization(policies, guards); err != nil {
		return nil, nil, logging.Stage("apply_policies", err)
	}
	injectPolicyDispatcher(pb)
	return candidate, pb, nil
}
func (m *Manager) AcceptAuthorization(ctx context.Context, a Authorization) error {
	defer m.syncGeodataDemand()
	if a.OfflineTolerance < 60 || a.OfflineTolerance > 604800 {
		return fmt.Errorf("invalid offline tolerance")
	}
	if !validOfflineAction(a.OfflineAction) {
		return fmt.Errorf("invalid offline action")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.policies.MatchesLedger(a.LedgerGeneration, a.LedgerRecoveryID) {
		return fmt.Errorf("authorization ledger mismatch")
	}
	if m.closing {
		return fmt.Errorf("shutting down")
	}
	if !m.policies.Healthy() {
		return fmt.Errorf("ledger not healthy")
	}
	if a.LedgerAck != "" {
		m.policies.Acknowledge(a.LedgerGeneration, a.LedgerAck)
		a.LedgerAck = ""
	}
	unchanged := m.state.Authorization != nil && m.state.Authorization.Revision == a.Revision
	wasOffline := m.offline
	if unchanged {
		m.leaseUntil = time.Now().Add(time.Duration(a.OfflineTolerance) * time.Second)
		m.policies.SetKeepOffline(a.OfflineAction == "keep_running")
		m.policies.SetLease(m.leaseUntil)
		m.offline = false
		if wasOffline || time.Since(m.state.AuthorizedAt) > 30*time.Second {
			m.state.OfflineProtected = false
			m.state.AuthorizedAt = time.Now().UTC()
			if err := m.save(); err != nil {
				m.offline = true
				m.leaseUntil = time.Time{}
				m.policies.SetKeepOffline(false)
				m.policies.SetLease(time.Time{})
				return err
			}
		}
	} else {
		if err := m.stageAuthorization(a); err != nil {
			return err
		}
	}
	if m.state.Stopped || m.state.Publication == nil {
		if wasOffline {
			reason := "publication_mismatch"
			if m.state.Stopped {
				reason = "manually_stopped"
			} else if m.state.Publication == nil {
				reason = "no_publication"
			}
			slog.Info("Authorization lease restored; automatic core start skipped", "event", "authorization.recovered", "reason", reason, "revision", a.Revision, "configurations", len(a.Configurations), "offline_tolerance_seconds", a.OfflineTolerance)
		}
		return nil
	}
	if unchanged && !wasOffline && m.instance != nil && m.authorizationApplied == a.Revision {
		return nil
	}
	previous := m.runtimeConfig
	cfg, pb, err := m.buildAuthorized(m.state.Publication)
	if err == nil {
		_, err = m.applyConfig(ctx, cfg, pb)
	}
	if err != nil {
		m.authorizationApplied = ""
		if recoveryErr := m.restoreRuntime(previous); recoveryErr != nil {
			m.fault = "recovery_failed"
			slog.Error("Authorization runtime rollback failed", "event", "authorization.rollback", "cause", logging.Cause(recoveryErr), "apply_cause", logging.Cause(err))
		} else {
			m.fault = configurationErrorCode(err, "authorization_apply_failed")
		}
		m.state.ErrorStage, m.state.ErrorDetail = "authorization", configurationErrorDetail(err)
		if m.fault == "recovery_failed" {
			m.state.ErrorStage = "rollback"
		}
		m.state.Error = m.fault
		if saveErr := m.save(); saveErr != nil {
			return errors.Join(err, saveErr)
		}
		return err
	}
	logging.CommitConfigSecrets()
	m.authorizationApplied = a.Revision
	m.runtimeConfig = cfg
	m.applied = m.state.Publication.Revision
	m.fault = ""
	if m.state.ErrorStage == "authorization" || m.state.ErrorStage == "rollback" || m.state.ErrorStage == "start" && m.state.Desired == m.applied {
		m.state.Error, m.state.ErrorStage, m.state.ErrorDetail = "", "", ""
		if err := m.save(); err != nil {
			return err
		}
	}
	if wasOffline {
		slog.Info("Authorization restored; core resumed", "event", "authorization.recovered", "revision", a.Revision, "configurations", len(a.Configurations), "offline_tolerance_seconds", a.OfflineTolerance)
	}
	return nil
}
func (m *Manager) AuthorizationReport() map[string]any {
	report := m.policies.Report()
	m.mu.Lock()
	defer m.mu.Unlock()
	report["recovery_eligible"] = m.instance == nil && m.state.Publication == nil && m.state.Authorization == nil && m.offline && !m.closing && report["sequence"] == "1" && report["recovery_id"] == "" && len(report["records"].([]limiter.Usage)) == 0 && m.policies.Healthy()
	rev := ""
	keys := []string{}
	if m.instance != nil && !m.offline && m.state.Authorization != nil && m.state.Publication != nil && m.authorizationApplied == m.state.Authorization.Revision && m.policies.Healthy() {
		rev = m.state.Authorization.Revision
		entries, _ := m.state.Authorization.entriesFor(m.state.Publication.Revision)
		for _, e := range entries {
			keys = append(keys, e.Key)
		}
	}
	if !m.policies.SourceGeoIPReady() {
		rev = ""
		keys = []string{}
		report["source_geoip_pending"] = true
	}
	report["authorization_revision"] = rev
	report["keys"] = keys
	return report
}

func (m *Manager) RecoverLedger(ctx context.Context, recovery limiter.Recovery) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.closing || m.instance != nil || m.state.Publication != nil || m.state.Authorization != nil || !m.offline {
		return fmt.Errorf("ledger recovery requires fresh installation")
	}
	if err := m.policies.Recover(recovery); err != nil {
		return err
	}
	if !m.policies.MatchesLedger(recovery.Generation, recovery.ID) {
		return nil
	}
	m.state.Stopped = m.state.Stopped || m.policies.RecoveredStopped()
	slog.Info("Controller usage baseline persisted; awaiting authorization confirmation", "event", "billing.recovery", "recovery_id", recovery.ID, "records", len(recovery.Records))
	return nil
}
func (m *Manager) watchLease() {
	defer close(m.watchDone)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.watchStop:
			return
		case <-ticker.C:
		}
		if reason := m.policies.HealthReason(); reason != "healthy" {
			logging.Failure("billing.health", "error_code", reason)
		} else {
			logging.Recovered("billing.health")
		}
		if !m.policies.LeaseExpired() {
			logging.Recovered("authorization.offline_lock")
			continue
		}
		m.policies.CloseAll()
		if !m.mu.TryLock() {
			logging.Failure("authorization.offline_lock", "error_code", "runtime_lock_busy", "stage", "stop_core", "managed_connections_closed", true)
			continue
		}
		logging.Recovered("authorization.offline_lock")
		expired := m.leaseUntil.IsZero() || !time.Now().Before(m.leaseUntil)
		if !expired || m.policies.KeepOffline() {
			m.mu.Unlock()
			continue
		}
		changed := !m.offline
		m.offline = true
		if changed {
			slog.Warn("Authorization lease expired; stopping entire core", "event", "authorization.offline", "last_authorized_at", m.state.AuthorizedAt.UTC(), "lease_deadline", m.leaseUntil.UTC(), "was_running", m.instance != nil, "ledger_healthy", m.policies.Healthy(), "ledger_health", m.policies.HealthReason())
		}
		if m.instance != nil {
			if err := m.closeInstance(); err != nil {
				logging.Failure("authorization.offline_stop", "stage", "close_core", "cause", logging.Cause(err))
			} else {
				logging.Recovered("authorization.offline_stop")
			}
			m.applied = ""
		}
		if changed {
			m.state.OfflineProtected = true
			if err := m.save(); err != nil {
				slog.Error("Offline protection persistence failed", "event", "authorization.offline", "stage", "persist_protection", "cause", logging.Cause(err))
			}
		}
		m.mu.Unlock()
	}
}

// ConfirmManagedLease only confirms the exact already-applied grant during maintenance.
// New/revoked grants and unhealthy/offline state must go through normal reconciliation.
func (m *Manager) ConfirmManagedLease(raw json.RawMessage) error {
	var a Authorization
	if strictjson.Unmarshal(raw, &a) != nil {
		return fmt.Errorf("invalid authorization")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	previous, _ := json.Marshal(m.state.Authorization)
	a.LedgerAck = ""
	candidate, _ := json.Marshal(a)
	if m.closing || m.offline || m.instance == nil || m.state.Publication == nil || m.applied != m.state.Publication.Revision || m.authorizationApplied != a.Revision || !m.policies.Healthy() || !bytes.Equal(previous, candidate) {
		return fmt.Errorf("authorization changed during maintenance")
	}
	if a.OfflineTolerance < 60 || a.OfflineTolerance > 604800 {
		return fmt.Errorf("invalid offline tolerance")
	}
	if !validOfflineAction(a.OfflineAction) {
		return fmt.Errorf("invalid offline action")
	}
	m.leaseUntil = time.Now().Add(time.Duration(a.OfflineTolerance) * time.Second)
	m.policies.SetLease(m.leaseUntil)
	if time.Since(m.state.AuthorizedAt) > 30*time.Second {
		m.state.AuthorizedAt = time.Now().UTC()
		if err := m.save(); err != nil {
			m.offline = true
			m.leaseUntil = time.Time{}
			m.policies.SetLease(time.Time{})
			return err
		}
	}
	return nil
}

func (m *Manager) SourceBindings(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var q limiter.SourceRequest
	if err := strictjson.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing {
		return nil, fmt.Errorf("agent closing")
	}
	result, err := m.policies.SourceBindings(ctx, q)
	if err != nil {
		return nil, err
	}
	if m.instance != nil && !m.offline && m.state.Authorization != nil && m.authorizationApplied == m.state.Authorization.Revision {
		result["applied_revision"] = m.authorizationApplied
	}
	return json.Marshal(result)
}
