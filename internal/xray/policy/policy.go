// Package policy is the only managed-user admission, rate and billing gate.
package policy

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"golang.org/x/time/rate"
)

type Policy struct {
	IPLimit           int64        `json:"ip_limit,string"`
	IPFilter          SourceFilter `json:"ip_filter"`
	UserID            string       `json:"user_id"`
	CredentialVersion int64        `json:"credential_version,string"`
	UserUUID          string       `json:"user_uuid"`
	InboundID         string       `json:"inbound_id"`
	Tag               string       `json:"tag"`
	Email             string       `json:"email"`
	StartsAt          time.Time    `json:"starts_at"`
	ExpiresAt         time.Time    `json:"expires_at"`
	TrafficLimit      int64        `json:"traffic_limit_bytes,string"`
	SpeedLimit        int64        `json:"speed_limit_bytes,string"`
	ConnectionLimit   int64        `json:"connection_limit,string"`
	Multiplier        int64        `json:"multiplier_units,string"`
	BillingFactor     int64        `json:"billing_factor,string"`
	Direction         string       `json:"traffic_direction"`
	MonthlyReset      bool         `json:"monthly_reset"`
	ResetDay          int          `json:"reset_day"`
	ResetSequence     string       `json:"reset_sequence"`
}
type Usage struct {
	archived      bool
	UserUUID      string    `json:"user_uuid"`
	InboundID     string    `json:"inbound_id"`
	Uplink        int64     `json:"uplink,string"`
	Downlink      int64     `json:"downlink,string"`
	Billed        int64     `json:"billed_bytes,string"`
	Remainder     int64     `json:"remainder,string"`
	PeriodStart   time.Time `json:"period_start"`
	NextReset     time.Time `json:"next_reset"`
	ResetSequence string    `json:"reset_sequence"`
	Connections   int       `json:"connections"`
	State         string    `json:"state"`
}
type account struct {
	filter                   compiledSourceFilter
	observedUp, observedDown uint64
	observationOverflow      bool
	mu                       sync.Mutex
	policy                   Policy
	usage                    Usage
	bucket                   *rate.Limiter
	sessions                 map[*Session]bool
	active                   bool
	dirty                    bool
}
type PolicyManager struct {
	staging            *Recovery
	traffic            clientTraffic
	durableTraffic     TrafficDays
	sourceCategories   map[string]*sourceCategory
	inboundFilters     map[string]compiledSourceFilter
	observationEpoch   string
	observationStarted time.Time
	lease              atomic.Pointer[time.Time]
	keepOffline        atomic.Bool
	restored           bool
	mu                 sync.RWMutex
	accounts           map[string]*account
	lookup             map[string]*account
	guarded            map[string]bool
	routes             map[string]bool
	passthroughMu      sync.Mutex
	revision           uint64
	passthrough        map[*Session]bool
	fault              atomic.Bool
	stop               chan struct{}
	done               chan struct{}
	stopErr            error
	once               sync.Once
	durableMu          sync.RWMutex
	writeMu            sync.Mutex // serializes usage and recovery transactions
	store              *ledgerStore
	durable            map[string]Usage
	archive            map[string]Usage
	generation         string
	sequence           uint64
	recoveryID         string
	recoveryDigest     string
	recoveredStopped   bool
	persisted          atomic.Pointer[time.Time]
}

// New opens the usage ledger at path. An unavailable ledger blocks managed traffic.
func New(path string) *PolicyManager {
	m := &PolicyManager{accounts: map[string]*account{}, lookup: map[string]*account{}, guarded: map[string]bool{}, passthrough: map[*Session]bool{}, stop: make(chan struct{}), done: make(chan struct{}), durable: map[string]Usage{}}
	m.traffic.days = TrafficDays{}
	m.initObservations()
	store, b, restored, err := openLedger(path)
	if err != nil {
		m.fault.Store(true)
		slog.Error("Usage database unavailable; managed traffic blocked", "event", "billing.load", "storage", "sqlite", "cause", logging.Cause(err), "action_required", "restore_and_verify_original_ledger")
	} else {
		m.store, m.restored = store, restored
		m.durableTraffic = b.Traffic
		maps.Copy(m.traffic.days, b.Traffic)
		m.durable, m.generation, m.sequence = b.Records, b.Generation, b.Sequence
		m.recoveryID, m.recoveryDigest, m.recoveredStopped = b.RecoveryID, b.RecoveryDigest, b.RecoveredStopped
		for k, u := range b.Records {
			m.accounts[k] = &account{usage: u, bucket: rate.NewLimiter(rate.Inf, 65536), sessions: map[*Session]bool{}}
		}
		slog.Info("Usage ledger ready", "event", "billing.load", "storage", "sqlite", "restored", restored, "sequence", strconv.FormatUint(m.sequence, 10), "records", len(m.durable))
	}
	m.markPersisted()
	m.traffic.sample(time.Now()) // interface baseline; counting starts with an authorization
	go m.runWriter()
	return m
}

// RequireLedger blocks managed traffic when a cached authorization exists but the
// ledger was freshly created. The condition is re-evaluated on every start: a
// faulted ledger never commits, so it stays unrestored until recovery.
func (m *PolicyManager) RequireLedger() {
	if !m.restored {
		slog.Error("Usage ledger missing for cached authorization", "event", "billing.recovery", "action_required", "restore_and_verify_original_ledger")
		m.fault.Store(true)
	}
}

type Session struct {
	manager            *PolicyManager
	account            *account
	ctx                context.Context
	cancel             context.CancelFunc
	close              func()
	once               sync.Once
	tag, email, source string
}

// RouteIdentity has no user record or billing account. Only an explicitly
// authorized inbound may accept it after protocol authentication.
const RouteIdentity = "shion-route"

type InboundGuard struct {
	IPFilter SourceFilter
	Tag      string
	Route    bool
}

func ManagedIdentity(email string) bool {
	return strings.HasPrefix(email, "shion:") || strings.HasPrefix(email, "shion-")
}
func key(user, inbound string) string   { return user + ":" + inbound }
func identity(tag, email string) string { return tag + "\x00" + email }
func ValidatePolicies(policies []Policy) error {
	if len(policies) > 1024 {
		return fmt.Errorf("authorization limit exceeded")
	}
	seen := map[string]bool{}
	names := map[string]bool{}
	for _, p := range policies {
		if p.Email == RouteIdentity {
			return fmt.Errorf("routing identity cannot have a billing policy")
		}
		id, err := strconv.ParseUint(p.InboundID, 10, 63)
		userID, userErr := strconv.ParseUint(p.UserID, 10, 63)
		k := key(p.UserUUID, p.InboundID)
		name := identity(p.Tag, p.Email)
		if userErr != nil || userID == 0 || strconv.FormatUint(userID, 10) != p.UserID || err != nil || id == 0 || p.UserUUID == "" || p.Tag == "" || !ManagedIdentity(p.Email) || seen[k] || names[name] || !p.ExpiresAt.After(p.StartsAt) || p.TrafficLimit < 0 || p.SpeedLimit < 0 || p.ConnectionLimit < 0 || p.Multiplier < 1 || p.Multiplier > 100000000 || p.BillingFactor < 1 || p.BillingFactor > 2 || p.ResetDay < 1 || p.ResetDay > 31 {
			return fmt.Errorf("invalid policy")
		}
		if p.Direction != "upload" && p.Direction != "download" && p.Direction != "total" {
			return fmt.Errorf("invalid billing direction")
		}
		if _, err := strconv.ParseUint(p.ResetSequence, 10, 63); err != nil {
			return fmt.Errorf("invalid reset")
		}
		if p.IPLimit < 0 || p.IPLimit > 1000000 {
			return fmt.Errorf("invalid source IP policy")
		}
		if _, err := ValidateSourceFilter(p.IPFilter); err != nil {
			return err
		}
		seen[k] = true
		names[name] = true
	}
	return nil
}
func nextMonthly(now time.Time, day int) time.Time {
	y, m, _ := now.Date()
	last := time.Date(y, m+1, 0, 0, 0, 0, 0, time.UTC).Day()
	next := time.Date(y, m, min(day, last), 0, 0, 0, 0, time.UTC)
	if !next.After(now) {
		m++
		last = time.Date(y, m+1, 0, 0, 0, 0, 0, time.UTC).Day()
		next = time.Date(y, m, min(day, last), 0, 0, 0, 0, time.UTC)
	}
	return next
}
func (a *account) advance(now time.Time) {
	if a.policy.MonthlyReset && !a.usage.NextReset.IsZero() && !now.Before(a.usage.NextReset) {
		a.usage.Uplink = 0
		a.usage.Downlink = 0
		a.usage.Billed = 0
		a.usage.Remainder = 0
		boundary := a.usage.NextReset
		next := nextMonthly(now, a.policy.ResetDay)
		prior := time.Date(next.Year(), next.Month(), 0, 0, 0, 0, 0, time.UTC)
		latest := time.Date(prior.Year(), prior.Month(), min(a.policy.ResetDay, prior.Day()), 0, 0, 0, 0, time.UTC)
		if latest.After(boundary) {
			boundary = latest
		}
		a.usage.PeriodStart = boundary
		a.usage.NextReset = next
		a.dirty = true
	}
}
func (a *account) state(now time.Time) string {
	if !a.active {
		return "revoked"
	}
	if now.Before(a.policy.StartsAt) {
		return "pending"
	}
	if !now.Before(a.policy.ExpiresAt) {
		return "expired"
	}
	if a.policy.TrafficLimit > 0 && a.usage.Billed >= a.policy.TrafficLimit {
		return "exhausted"
	}
	return "active"
}
func (a *account) revoke() {
	for s := range a.sessions {
		s.cancel()
		go s.Close()
	}
}
func (m *PolicyManager) ApplyAuthorization(policies []Policy, guards []InboundGuard) error {
	if err := ValidatePolicies(policies); err != nil {
		return err
	}
	if err := ValidateInboundGuards(guards); err != nil {
		return err
	}
	if m.fault.Load() {
		return fmt.Errorf("ledger unavailable")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revision++
	categories := map[string]*sourceCategory{}
	lookup := map[string]*account{}
	active := map[*account]bool{}
	m.guarded = map[string]bool{}
	m.routes = map[string]bool{}
	m.inboundFilters = map[string]compiledSourceFilter{}
	for _, guard := range guards {
		m.guarded[guard.Tag] = true
		m.routes[guard.Tag] = guard.Route
		if guard.IPFilter.Mode == "allow" || guard.IPFilter.Mode == "deny" {
			m.inboundFilters[guard.Tag] = m.compileSourceFilter(guard.IPFilter, categories)
		}
	}
	m.passthroughMu.Lock()
	for s := range m.passthrough {
		revoked := m.guarded[s.tag]
		if s.email == RouteIdentity {
			revoked = !m.routes[s.tag]
		}
		if revoked || m.inboundFilters[s.tag].check(s.source) != nil {
			s.cancel()
			go s.Close()
		}
	}
	m.passthroughMu.Unlock()
	for _, p := range policies {
		k := key(p.UserUUID, p.InboundID)
		a := m.accounts[k]
		if a == nil {
			a = &account{bucket: rate.NewLimiter(rate.Inf, 65536), sessions: map[*Session]bool{}, usage: Usage{UserUUID: p.UserUUID, InboundID: p.InboundID, PeriodStart: time.Now().UTC(), ResetSequence: "0"}}
			m.accounts[k] = a
		}
		a.mu.Lock()
		if a.policy.CredentialVersion != p.CredentialVersion {
			a.revoke()
		}
		before := a.usage
		now := time.Now().UTC()
		a.filter = m.compileSourceFilter(p.IPFilter, categories)
		a.policy = p
		a.active = true
		limit := rate.Inf
		if p.SpeedLimit > 0 {
			limit = rate.Limit(p.SpeedLimit)
		}
		a.bucket.SetLimit(limit)
		oldReset, _ := strconv.ParseUint(a.usage.ResetSequence, 10, 63)
		newReset, _ := strconv.ParseUint(p.ResetSequence, 10, 63)
		if newReset > oldReset {
			a.usage.Uplink = 0
			a.usage.Downlink = 0
			a.usage.Billed = 0
			a.usage.Remainder = 0
			a.usage.PeriodStart = now
			a.usage.ResetSequence = p.ResetSequence
		}
		if p.MonthlyReset {
			if newReset <= oldReset {
				a.advance(now)
			}
			a.usage.NextReset = nextMonthly(now, p.ResetDay)
		} else {
			a.usage.NextReset = time.Time{}
		}
		if a.state(now) != "active" {
			a.revoke()
		} else {
			var kept int64
			for s := range a.sessions {
				if m.inboundFilters[s.tag].check(s.source) != nil || p.ConnectionLimit > 0 && kept >= p.ConnectionLimit {
					s.cancel()
					go s.Close()
				} else {
					kept++
				}
			}
		}
		a.dirty = a.dirty || before != a.usage || a.usage.State != a.state(now)
		a.mu.Unlock()
		lookup[identity(p.Tag, p.Email)] = a
		active[a] = true
	}
	for _, a := range m.accounts {
		if !active[a] && a.active {
			a.mu.Lock()
			a.active = false
			a.filter = compiledSourceFilter{}
			a.dirty = true
			a.revoke()
			a.mu.Unlock()
		}
	}
	m.sourceCategories = categories
	m.lookup = lookup
	return nil
}
func (m *PolicyManager) SetLease(until time.Time) {
	if until.IsZero() {
		m.lease.Store(nil)
		return
	}
	m.lease.Store(&until)
}
func (m *PolicyManager) SetKeepOffline(keep bool) { m.keepOffline.Store(keep) }
func (m *PolicyManager) KeepOffline() bool        { return m.keepOffline.Load() }
func (m *PolicyManager) LeaseExpired() bool {
	until := m.lease.Load()
	if until == nil {
		return true
	}
	if m.keepOffline.Load() {
		return false
	}
	return !time.Now().Before(*until)
}
func (m *PolicyManager) CloseAll() {
	m.mu.RLock()
	var sessions []*Session
	m.passthroughMu.Lock()
	for s := range m.passthrough {
		sessions = append(sessions, s)
	}
	m.passthroughMu.Unlock()
	for _, a := range m.accounts {
		a.mu.Lock()
		for s := range a.sessions {
			sessions = append(sessions, s)
		}
		a.mu.Unlock()
	}
	m.mu.RUnlock()
	for _, s := range sessions {
		s.cancel()
		go s.Close()
	}
}
func (m *PolicyManager) markPersisted() { now := time.Now(); m.persisted.Store(&now) }
func (m *PolicyManager) Healthy() bool {
	last := m.persisted.Load()
	return !m.fault.Load() && last != nil && time.Since(*last) < 15*time.Second
}

// HealthReason exposes only the storage gate, never account identities or usage.
func (m *PolicyManager) HealthReason() string {
	if m.fault.Load() {
		return "storage_fault"
	}
	last := m.persisted.Load()
	if last == nil {
		return "no_persisted_batch"
	}
	if time.Since(*last) >= 15*time.Second {
		return "persistence_overdue"
	}
	return "healthy"
}

func (m *PolicyManager) Open(ctx context.Context, tag, email, source string, closeConnection func()) (*Session, error) {
	if m.LeaseExpired() || !m.allowClientTraffic() {
		return nil, fmt.Errorf("authorization offline or traffic exhausted")
	}
	m.mu.RLock()
	a := m.lookup[identity(tag, email)]
	revision := m.revision
	route := email == RouteIdentity && m.routes[tag] && m.Healthy()
	if a == nil && !route && (ManagedIdentity(email) || m.guarded[tag]) {
		m.mu.RUnlock()
		return nil, fmt.Errorf("authorization missing")
	}
	if err := m.inboundFilters[tag].check(source); err != nil {
		m.mu.RUnlock()
		return nil, err
	}
	child, cancel := context.WithCancel(ctx)
	s := &Session{manager: m, account: a, ctx: child, cancel: cancel, close: closeConnection, tag: tag, email: email, source: source}
	if a == nil {
		m.passthroughMu.Lock()
		m.passthrough[s] = true
		m.passthroughMu.Unlock()
		m.mu.RUnlock()
	} else {
		a.mu.Lock()
		p := a.policy
		err := a.filter.check(source)
		a.mu.Unlock()
		m.mu.RUnlock()
		if err != nil {
			cancel()
			return nil, err
		}
		var commit func() error
		if p.IPLimit > 0 {
			tx, err := m.store.db.BeginTx(ctx, nil)
			if err != nil {
				cancel()
				return nil, err
			}
			defer tx.Rollback()
			if err := admitSource(ctx, tx, p, source); err != nil {
				cancel()
				return nil, err
			}
			commit = tx.Commit
		}
		m.mu.RLock()
		a.mu.Lock()
		a.advance(time.Now().UTC())
		if ctx.Err() != nil || revision != m.revision || m.LeaseExpired() || !m.allowClientTraffic() || !m.Healthy() || a.state(time.Now().UTC()) != "active" || a.policy.ConnectionLimit > 0 && int64(len(a.sessions)) >= a.policy.ConnectionLimit {
			err = fmt.Errorf("policy rejected connection")
		} else if commit != nil {
			err = commit()
		}
		if err != nil {
			a.mu.Unlock()
			m.mu.RUnlock()
			cancel()
			return nil, err
		}
		a.sessions[s] = true
		a.dirty = true
		a.mu.Unlock()
		m.mu.RUnlock()
	}
	context.AfterFunc(child, s.Close)
	return s, nil
}

func (s *Session) Close() {
	s.once.Do(func() {
		s.cancel()
		if s.account != nil {
			s.account.mu.Lock()
			delete(s.account.sessions, s)
			s.account.dirty = true
			s.account.mu.Unlock()
		} else {
			s.manager.passthroughMu.Lock()
			delete(s.manager.passthrough, s)
			s.manager.passthroughMu.Unlock()
		}
		s.close()
	})
}
func (s *Session) Charge(size int, uplink bool) error {
	if s.manager.LeaseExpired() || !s.manager.allowClientTraffic() {
		s.cancel()
		go s.Close()
		return fmt.Errorf("authorization offline")
	}
	if s.account == nil {
		if s.email == RouteIdentity && !s.manager.Healthy() {
			return fmt.Errorf("ledger not healthy")
		}
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		return nil
	}
	a := s.account
	for left := size; left > 0; {
		n := min(left, 65536)
		if err := a.bucket.WaitN(s.ctx, n); err != nil {
			return err
		}
		a.mu.Lock()
		now := time.Now().UTC()
		a.advance(now)
		if s.manager.LeaseExpired() || !s.manager.allowClientTraffic() || !s.manager.Healthy() || s.ctx.Err() != nil || a.state(now) != "active" {
			a.mu.Unlock()
			return fmt.Errorf("policy inactive")
		}
		bill := a.policy.Direction == "total" || uplink && a.policy.Direction == "upload" || !uplink && a.policy.Direction == "download"
		if bill {
			units := int64(n)*a.policy.Multiplier*a.policy.BillingFactor + a.usage.Remainder
			if a.usage.Billed > int64(^uint64(0)>>1)-units/10000 {
				a.mu.Unlock()
				return fmt.Errorf("usage overflow")
			}
			a.usage.Billed += units / 10000
			a.usage.Remainder = units % 10000
		}
		if uplink {
			if a.usage.Uplink > int64(^uint64(0)>>1)-int64(n) {
				a.mu.Unlock()
				return fmt.Errorf("usage overflow")
			}
			a.usage.Uplink += int64(n)
			if a.observedUp > ^uint64(0)-uint64(n) {
				a.observationOverflow = true
			} else {
				a.observedUp += uint64(n)
			}
		} else {
			if a.usage.Downlink > int64(^uint64(0)>>1)-int64(n) {
				a.mu.Unlock()
				return fmt.Errorf("usage overflow")
			}
			a.usage.Downlink += int64(n)
			if a.observedDown > ^uint64(0)-uint64(n) {
				a.observationOverflow = true
			} else {
				a.observedDown += uint64(n)
			}
		}
		a.dirty = true
		if a.state(now) == "exhausted" {
			a.revoke()
		}
		a.mu.Unlock()
		left -= n
	}
	return nil
}
func (m *PolicyManager) Stop() error {
	m.once.Do(func() { close(m.stop) })
	<-m.done
	return m.stopErr
}
