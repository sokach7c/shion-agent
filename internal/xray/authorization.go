package xray

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/strictjson"
	limiter "github.com/sokach7c/shion-agent/internal/xray/policy"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

// Authorization applies to matching listeners across publication changes.
type Authorization struct {
	LeaseOnly        bool                         `json:"lease_only,omitempty"`
	ClientTraffic    *limiter.ClientTrafficPolicy `json:"client_traffic,omitempty"`
	OfflineTolerance int                          `json:"offline_tolerance_seconds"`
	OfflineAction    string                       `json:"offline_action,omitempty"`
	Revision         string                       `json:"revision"`
	Entries          []AuthorizedInbound          `json:"entries"`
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

// A process-local secret makes the denied credential stable across rebuilds
// without keeping an unbounded cache of old listener tags.
var denyKey = func() [32]byte {
	var key [32]byte
	rand.Read(key[:])
	return key
}()

// overlayAuthorization patches only guarded inbound credentials on the canonical
// JSON document instead of marshaling *conf.Config back out, so Xray structs with
// non-omitempty json.RawMessage fields (such as REALITY target/dest or XHTTP/KCP
// options) are never corrupted on round-trip.
func overlayAuthorization(base []byte, authorization *Authorization) ([]byte, *conf.Config, []limiter.Policy, []limiter.InboundGuard, error) {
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
		for _, entry := range authorization.Entries {
			if _, exists := entries[entry.Tag]; exists || entry.Tag == "" {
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
		if !guardedProtocol(protocol) {
			continue
		}
		entry := entries[tag]
		managed := entry.Protocol == protocol
		if !managed {
			entry = AuthorizedInbound{}
		}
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
		route := false
		if managed {
			var err error
			route, err = entry.routeEnabled()
			if err != nil {
				return nil, nil, nil, nil, err
			}
		}
		guards = append(guards, limiter.InboundGuard{Tag: tag, Route: route, IPFilter: entry.IPFilter})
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
		if len(kept) == 0 && (accountProtocol(protocol) || protocol == "shadowsocks") {
			mac := hmac.New(sha256.New, denyKey[:])
			label, _ := json.Marshal([3]string{tag, protocol, method})
			mac.Write(label)
			secret := mac.Sum(nil)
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
		if accountProtocol(protocol) {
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
	var candidate conf.Config
	err = json.Unmarshal(raw, &candidate)
	return raw, &candidate, policies, guards, err
}

// stageAuthorization runs under the owner lock. Revocations update the policy
// gate before listener updates, so runtime rollback cannot undo a revocation.
func (m *Manager) stageAuthorization(a Authorization, prepared *authorizedConfig) error {
	if a.LeaseOnly {
		return fmt.Errorf("cannot stage a lease without full authorization")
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
	var policies []limiter.Policy
	var guards []limiter.InboundGuard
	byTag := make(map[string]AuthorizedInbound, len(a.Entries))
	for _, entry := range a.Entries {
		if _, exists := byTag[entry.Tag]; entry.Tag == "" || exists {
			return fmt.Errorf("invalid authorization tag")
		}
		byTag[entry.Tag] = entry
		route, err := entry.routeEnabled()
		if err != nil {
			return err
		}
		policies = append(policies, entry.Policies...)
		guards = append(guards, limiter.InboundGuard{Tag: entry.Tag, Route: route, IPFilter: entry.IPFilter})
	}
	if err := limiter.ValidatePolicies(policies); err != nil {
		return err
	}
	if err := limiter.ValidateInboundGuards(guards); err != nil {
		return err
	}
	if prepared != nil {
		policies, guards = prepared.policies, prepared.guards
	} else if m.runtimeConfig != nil {
		// A baseline-only refresh must keep the gate aligned with the running listeners.
		policies, guards = nil, nil
		for _, inbound := range m.runtimeConfig.InboundConfigs {
			if !guardedProtocol(inbound.Protocol) {
				continue
			}
			guard := limiter.InboundGuard{Tag: inbound.Tag}
			if entry := byTag[inbound.Tag]; entry.Protocol == inbound.Protocol {
				policies = append(policies, entry.Policies...)
				guard.Route = len(entry.RouteClient) > 0
				guard.IPFilter = entry.IPFilter
			}
			guards = append(guards, guard)
		}
	}
	if a.ClientTraffic != nil {
		if err := a.ClientTraffic.Validate(); err != nil {
			return err
		}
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
	if prepared != nil || m.state.Publication != nil {
		if err := m.policies.ApplyAuthorization(policies, guards); err != nil {
			m.state, m.leaseUntil, m.offline = oldState, oldLease, oldOffline
			return errors.Join(err, m.save())
		}
	}
	if a.ClientTraffic != nil {
		m.policies.SetClientTraffic(*a.ClientTraffic)
	} else {
		m.policies.SetClientTraffic(limiter.ClientTrafficPolicy{})
	}
	m.policies.SetKeepOffline(a.OfflineAction != "stop")
	m.policies.SetLease(m.leaseUntil)
	slog.Info("Authorization revision accepted", "event", "authorization.apply", "revision", a.Revision, "entries", len(a.Entries), "policies", len(policies))
	return nil
}

type authorizedConfig struct {
	config   *conf.Config
	core     *core.Config
	policies []limiter.Policy
	guards   []limiter.InboundGuard
}

// Building never changes the active policy gate or running core.
func buildAuthorized(p *Publication, auth *Authorization) (*authorizedConfig, error) {
	canonical, err := p.canonicalBase()
	if err != nil {
		return nil, err
	}
	if auth == nil {
		return nil, fmt.Errorf("authorization for publication unavailable")
	}
	secretData, candidate, policies, guards, err := overlayAuthorization(canonical, auth)
	if err != nil {
		return nil, logging.Stage("overlay_authorization", err)
	}
	logging.ConfigSecrets(secretData)
	var pb *core.Config
	err = guard(func() error {
		var buildErr error
		pb, buildErr = candidate.Build()
		return buildErr
	})
	if err != nil {
		return nil, logging.Stage("build_authorized_config", err)
	}
	injectPolicyDispatcher(pb)
	return &authorizedConfig{candidate, pb, policies, guards}, nil
}

func (m *Manager) prepareRuntime(p *Publication) (*conf.Config, *core.Config, error) {
	prepared, err := buildAuthorized(p, m.state.Authorization)
	if err != nil {
		return nil, nil, err
	}
	if err = m.policies.ApplyAuthorization(prepared.policies, prepared.guards); err != nil {
		return nil, nil, logging.Stage("apply_policies", err)
	}
	return prepared.config, prepared.core, nil
}

// Called under m.mu. Keep the last revision as the rollback fence even when
// the next exchange must fetch a full grant.
func (m *Manager) expandLease(a *Authorization) error {
	if !a.LeaseOnly {
		return nil
	}
	cached := m.state.Authorization
	if m.needFullGrant || cached == nil || cached.Revision == "" || cached.Revision != a.Revision {
		m.needFullGrant = true
		return fmt.Errorf("authorization lease does not match cached revision")
	}
	a.Entries, a.ClientTraffic = cached.Entries, cached.ClientTraffic
	a.LeaseOnly = false
	return nil
}

// The previous overlay validated the one-to-one association between credentials
// and policy identities. Only terms may change without rebuilding the overlay.
func sameCredentials(previous, next []AuthorizedInbound) bool {
	if len(previous) != len(next) {
		return false
	}
	for i, entry := range next {
		old := previous[i]
		if old.Tag != entry.Tag || old.Protocol != entry.Protocol || old.Key != entry.Key ||
			!bytes.Equal(old.RouteClient, entry.RouteClient) || !reflect.DeepEqual(old.Clients, entry.Clients) || len(old.Policies) != len(entry.Policies) {
			return false
		}
		for j, p := range entry.Policies {
			q := old.Policies[j]
			if p.Tag != q.Tag || p.Email != q.Email || p.UserID != q.UserID || p.InboundID != q.InboundID || p.UserUUID != q.UserUUID {
				return false
			}
		}
	}
	return true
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
	if err := m.expandLease(&a); err != nil {
		return err
	}
	if m.closing {
		return fmt.Errorf("shutting down")
	}
	if !m.policies.Healthy() {
		return fmt.Errorf("ledger not healthy")
	}
	unchanged := m.state.Authorization != nil && m.state.Authorization.Revision == a.Revision
	wasOffline := m.offline
	p := m.state.Publication
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.state.Authorization != nil && !unchanged {
		old, _ := revision(m.state.Authorization.Revision)
		next, err := revision(a.Revision)
		if err != nil || next < old {
			return fmt.Errorf("invalid or stale authorization")
		}
	}
	var prepared *authorizedConfig
	previousGrant := m.state.Authorization
	running := p != nil && !m.state.Stopped && !wasOffline && m.instance != nil && m.runtimeConfig != nil && m.applied == p.Revision && m.fault == ""
	policyOnly := running && previousGrant != nil && m.authorizationApplied == previousGrant.Revision && sameCredentials(previousGrant.Entries, a.Entries)
	if p != nil && !m.state.Stopped && !policyOnly {
		if p.buildError != nil && p.failedAuthorization == a.Revision {
			return p.buildError
		}
		var err error
		prepared, err = buildAuthorized(p, &a)
		if err != nil {
			code := configurationErrorCode(err, "authorization_apply_failed")
			var pathErr *os.PathError
			if code == "authorization_apply_failed" && !errors.As(err, &pathErr) {
				p.failedAuthorization, p.buildError = a.Revision, err
			}
			_, err = m.failure("authorization", code, err)
			return err
		}
		p.failedAuthorization, p.buildError = "", nil
	}
	if unchanged && !m.needFullGrant && reflect.DeepEqual(m.state.Authorization, &a) {
		if prepared != nil {
			if err := m.policies.ApplyAuthorization(prepared.policies, prepared.guards); err != nil {
				return err
			}
		}
		if err := m.renewLease(a); err != nil {
			return err
		}
	} else {
		if err := m.stageAuthorization(a, prepared); err != nil {
			return err
		}
	}
	m.needFullGrant = false
	if m.state.Stopped || m.state.Publication == nil {
		if wasOffline {
			reason := "no_publication"
			if m.state.Stopped {
				reason = "manually_stopped"
			}
			slog.Info("Authorization lease restored; automatic core start skipped", "event", "authorization.recovered", "reason", reason, "revision", a.Revision, "entries", len(a.Entries), "offline_tolerance_seconds", a.OfflineTolerance)
		}
		return nil
	}
	if prepared == nil {
		m.authorizationApplied = a.Revision
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	previous := m.runtimeConfig
	cfg := prepared.config
	_, err := m.applyConfig(ctx, cfg, prepared.core)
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
		slog.Info("Authorization restored; core resumed", "event", "authorization.recovered", "revision", a.Revision, "entries", len(a.Entries), "offline_tolerance_seconds", a.OfflineTolerance)
	}
	return nil
}
func (m *Manager) AuthorizationReport() map[string]any {
	report := m.policies.SyncReport()
	m.mu.Lock()
	defer m.mu.Unlock()
	// A cached grant may have started with a freshly rebuilt database. Fetch its current
	// baseline before reporting a locally initialized period as authoritative.
	if m.needFullGrant {
		report["records"] = json.RawMessage("[]")
	}
	rev := ""
	keys := []string{}
	if m.instance != nil && m.runtimeConfig != nil && !m.offline && m.state.Authorization != nil && m.state.Publication != nil && m.authorizationApplied == m.state.Authorization.Revision && m.policies.Healthy() {
		rev = m.state.Authorization.Revision
		protocols := make(map[string]string, len(m.runtimeConfig.InboundConfigs))
		for _, inbound := range m.runtimeConfig.InboundConfigs {
			protocols[inbound.Tag] = inbound.Protocol
		}
		for _, entry := range m.state.Authorization.Entries {
			if guardedProtocol(entry.Protocol) && protocols[entry.Tag] == entry.Protocol {
				keys = append(keys, entry.Key)
			}
		}
	}
	if !m.policies.SourceGeoIPReady() {
		report["source_geoip_pending"] = true
	}
	report["authorization_revision"] = rev
	report["keys"] = keys
	return report
}

func (m *Manager) watchLease() {
	defer close(m.watchDone)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	closed := false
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
			closed = false
			logging.Recovered("authorization.offline_lock")
			continue
		}
		if !closed {
			m.policies.CloseAll()
			closed = true
		}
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
			if err := m.saveLease(); err != nil {
				slog.Error("Offline protection persistence failed", "event", "authorization.offline", "stage", "persist_protection", "cause", logging.Cause(err))
			}
		}
		m.mu.Unlock()
	}
}

// ConfirmManagedLease accepts only the exact already-applied grant during maintenance.
func (m *Manager) ConfirmManagedLease(a Authorization) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.expandLease(&a); err != nil {
		return err
	}
	if m.closing || m.offline || m.instance == nil || m.state.Publication == nil || m.applied != m.state.Publication.Revision || m.authorizationApplied != a.Revision || !m.policies.Healthy() || !reflect.DeepEqual(m.state.Authorization, &a) {
		return fmt.Errorf("authorization changed during maintenance")
	}
	if err := m.renewLease(a); err != nil {
		return err
	}
	m.needFullGrant = false
	return nil
}

func (m *Manager) renewLease(a Authorization) error {
	if m.offline || time.Since(m.state.AuthorizedAt) > 30*time.Second {
		previous := m.state.AuthorizedAt
		m.state.AuthorizedAt = time.Now().UTC()
		m.state.OfflineProtected = false
		if err := m.saveLease(); err != nil {
			m.state.AuthorizedAt = previous
			m.state.OfflineProtected = m.offline
			return err
		}
	}
	m.leaseUntil = time.Now().Add(time.Duration(a.OfflineTolerance) * time.Second)
	m.policies.SetKeepOffline(a.OfflineAction != "stop")
	m.policies.SetLease(m.leaseUntil)
	m.offline = false
	return nil
}

func (m *Manager) SourceBindings(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var q limiter.SourceRequest
	if err := strictjson.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	m.mu.Lock()
	closing := m.closing
	applied := m.authorizationApplied
	m.mu.Unlock()
	if closing {
		return nil, fmt.Errorf("agent closing")
	}
	result, err := m.policies.SourceBindings(ctx, q)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.instance != nil && !m.offline && m.state.Authorization != nil && applied == m.authorizationApplied && applied == m.state.Authorization.Revision {
		result["applied_revision"] = applied
	}
	m.mu.Unlock()
	return json.Marshal(result)
}
