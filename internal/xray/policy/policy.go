// Package policy is the only managed-user admission, rate and billing gate.
package policy

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
)

type Policy struct {
	BaselineUplink      int64        `json:"baseline_uplink,string"`
	BaselineDownlink    int64        `json:"baseline_downlink,string"`
	BaselineBilled      int64        `json:"baseline_billed_bytes,string"`
	BaselinePeriodStart string       `json:"baseline_period_start"`
	BaselineNextReset   string       `json:"baseline_next_reset"`
	IPLimit             int64        `json:"ip_limit,string"`
	IPFilter            SourceFilter `json:"ip_filter"`
	UserID              string       `json:"user_id"`
	CredentialVersion   int64        `json:"credential_version,string"`
	UserUUID            string       `json:"user_uuid"`
	InboundID           string       `json:"inbound_id"`
	Tag                 string       `json:"tag"`
	Email               string       `json:"email"`
	StartsAt            time.Time    `json:"starts_at"`
	ExpiresAt           time.Time    `json:"expires_at"`
	TrafficLimit        int64        `json:"traffic_limit_bytes,string"`
	SpeedLimit          int64        `json:"speed_limit_bytes,string"`
	ConnectionLimit     int64        `json:"connection_limit,string"`
	Multiplier          int64        `json:"multiplier_units,string"`
	Direction           string       `json:"traffic_direction"`
	MonthlyReset        bool         `json:"monthly_reset"`
	ResetDay            int          `json:"reset_day"`
	ResetSequence       string       `json:"reset_sequence"`
}
type Usage struct {
	UserUUID      string    `json:"user_uuid"`
	InboundID     string    `json:"inbound_id"`
	Uplink        int64     `json:"uplink,string"`
	Downlink      int64     `json:"downlink,string"`
	Billed        int64     `json:"billed_bytes,string"`
	PeriodStart   time.Time `json:"period_start"`
	NextReset     time.Time `json:"next_reset"`
	ResetSequence string    `json:"reset_sequence"`
	Connections   int       `json:"connections"`
	State         string    `json:"state"`
}
type account struct {
	filter                   compiledSourceFilter
	boundIPs                 map[string]struct{}
	standbyIPs               []string
	pending                  int
	finalObserved            bool
	observedUp, observedDown uint64
	observationOverflow      bool
	mu                       sync.Mutex
	policy                   Policy
	usage                    Usage
	limits                   atomic.Pointer[speedLimits]
	sessions                 map[*Session]bool
	active                   bool
	dirty                    bool
}
type PolicyManager struct {
	traffic            clientTraffic
	durableTraffic     TrafficDays
	sourceCategories   map[string]*sourceCategory
	inboundFilters     map[string]compiledSourceFilter
	observationEpoch   string
	observationStarted time.Time
	lease              atomic.Pointer[time.Time]
	keepOffline        atomic.Bool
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
	writeMu            sync.Mutex
	path               string
	writeError         atomic.Bool
	store              *ledgerStore
	durable            map[string]Usage
	lastRevoked        string
}

func New(path string) *PolicyManager {
	m := &PolicyManager{path: path, accounts: map[string]*account{}, lookup: map[string]*account{}, guarded: map[string]bool{}, passthrough: map[*Session]bool{}, stop: make(chan struct{}), done: make(chan struct{}), durable: map[string]Usage{}, durableTraffic: TrafficDays{}}
	m.keepOffline.Store(true)
	m.traffic.days = TrafficDays{}
	m.initObservations()
	m.fault.Store(true)
	if err := m.loadLedger(); err != nil {
		slog.Error("Usage database unavailable, will retry", "event", "billing.load", "cause", logging.Cause(err))
	}
	m.traffic.sample(time.Now())
	go m.runWriter()
	return m
}

// Only the writer retries an unsuccessful startup. Publish the store after loading all counters.
func (m *PolicyManager) loadLedger() error {
	store, b, err := openLedger(m.path)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.durableMu.Lock()
	defer m.durableMu.Unlock()
	m.store = store
	m.durableTraffic = b.Traffic
	m.traffic.mu.Lock()
	maps.Copy(m.traffic.days, b.Traffic)
	m.traffic.publishLocked(time.Now())
	m.traffic.mu.Unlock()
	m.durable = b.Records
	for k, u := range b.Records {
		if u.State != "revoked" {
			m.accounts[k] = newAccount(u)
		}
	}
	m.fault.Store(false)
	slog.Info("Usage ledger ready", "event", "billing.load", "storage", "sqlite", "records", len(m.durable))
	return nil
}

type Session struct {
	manager    *PolicyManager
	account    *account
	ctx        context.Context
	cancel     context.CancelFunc
	close      func()
	once       sync.Once
	tag, email string
	source     netip.Addr
	stop       func() bool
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
		if userErr != nil || userID == 0 || strconv.FormatUint(userID, 10) != p.UserID || err != nil || id == 0 || p.UserUUID == "" || p.Tag == "" || !ManagedIdentity(p.Email) || seen[k] || names[name] || !p.ExpiresAt.After(p.StartsAt) || p.TrafficLimit < 0 || p.SpeedLimit < 0 || p.ConnectionLimit < 0 || p.Multiplier < 1 || p.Multiplier > 100000000 || p.ResetDay < 1 || p.ResetDay > 31 {
			return fmt.Errorf("invalid policy")
		}
		if p.Direction != "upload" && p.Direction != "download" && p.Direction != "total" {
			return fmt.Errorf("invalid billing direction")
		}
		if _, err := strconv.ParseUint(p.ResetSequence, 10, 63); err != nil {
			return fmt.Errorf("invalid reset")
		}
		if p.BaselineUplink < 0 || p.BaselineDownlink < 0 || p.BaselineBilled < 0 {
			return fmt.Errorf("invalid usage baseline")
		}
		for _, stamp := range []string{p.BaselinePeriodStart, p.BaselineNextReset} {
			if stamp != "" {
				if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
					return fmt.Errorf("invalid baseline timestamp")
				}
			}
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

// Timestamps were validated before applying any policy. The controller stores UTC milliseconds.
func (a *account) alignBaseline(now time.Time) {
	p, u := a.policy, &a.usage
	start, _ := time.Parse(time.RFC3339Nano, p.BaselinePeriodStart)
	next, _ := time.Parse(time.RFC3339Nano, p.BaselineNextReset)
	if u.ResetSequence != p.ResetSequence {
		u.Uplink, u.Downlink, u.Billed = 0, 0, 0
		u.PeriodStart, u.NextReset, u.ResetSequence = start.UTC(), next.UTC(), p.ResetSequence
	}
	// A missing database can acquire a provisional start from the cached grant.
	// Only an actual monthly rollover takes precedence over the controller's start.
	if p.MonthlyReset && !u.NextReset.IsZero() && !u.NextReset.After(now) {
		a.advance(now)
	}
	rolled := p.MonthlyReset && u.PeriodStart.After(start) && !next.IsZero() && !u.PeriodStart.Before(next) &&
		(u.PeriodStart.Equal(next) || u.PeriodStart.Equal(nextMonthly(u.PeriodStart.Add(-time.Millisecond), p.ResetDay)))
	if !rolled {
		u.Uplink = max(u.Uplink, p.BaselineUplink)
		u.Downlink = max(u.Downlink, p.BaselineDownlink)
		u.Billed = max(u.Billed, p.BaselineBilled)
		if !start.IsZero() {
			u.PeriodStart = start.UTC()
			if !next.IsZero() {
				u.NextReset = next.UTC()
			}
		}
	}
	if u.PeriodStart.IsZero() {
		u.PeriodStart = now.Truncate(time.Millisecond)
	}
	if p.MonthlyReset {
		a.advance(now)
		base := now
		if u.PeriodStart.After(base) {
			base = u.PeriodStart
		}
		u.NextReset = nextMonthly(base, p.ResetDay)
	} else {
		u.NextReset = time.Time{}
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
	// Categories are immutable after publication except for matcher retries under m.mu.
	m.mu.RLock()
	previous := m.sourceCategories
	accounts := make(map[string]*account, len(policies))
	for _, p := range policies {
		k := key(p.UserUUID, p.InboundID)
		accounts[k] = m.accounts[k]
	}
	m.mu.RUnlock()
	categories := map[string]*sourceCategory{}
	guarded, routes := map[string]bool{}, map[string]bool{}
	inboundFilters := map[string]compiledSourceFilter{}
	for _, guard := range guards {
		guarded[guard.Tag] = true
		routes[guard.Tag] = guard.Route
		inboundFilters[guard.Tag] = compileSourceFilter(guard.IPFilter, categories, previous)
	}
	filters := make([]compiledSourceFilter, len(policies))
	for i, p := range policies {
		filters[i] = compileSourceFilter(p.IPFilter, categories, previous)
		k := key(p.UserUUID, p.InboundID)
		if accounts[k] != nil {
			continue
		}
		m.durableMu.RLock()
		u, found := m.durable[k]
		m.durableMu.RUnlock()
		if !found {
			u = Usage{UserUUID: p.UserUUID, InboundID: p.InboundID}
		}
		accounts[k] = newAccount(u)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	staged, err := m.pendingBindings(policies)
	if err != nil {
		return err
	}
	m.revision++
	lookup := map[string]*account{}
	m.guarded, m.routes, m.inboundFilters = guarded, routes, inboundFilters
	m.passthroughMu.Lock()
	for s := range m.passthrough {
		revoked := m.guarded[s.tag]
		if s.email == RouteIdentity {
			revoked = !m.routes[s.tag]
		}
		if revoked || m.inboundFilters[s.tag].check(s.source) != nil {
			s.cancel()
		}
	}
	m.passthroughMu.Unlock()
	now := time.Now().UTC()
	for i, p := range policies {
		k := key(p.UserUUID, p.InboundID)
		a := m.accounts[k]
		if a == nil {
			a = accounts[k]
			m.accounts[k] = a
		}
		a.mu.Lock()
		if a.policy.CredentialVersion != p.CredentialVersion {
			a.revoke()
		}
		before := a.usage
		a.filter = filters[i]
		recheckIPs := a.recheckIPs(p)
		if bindings, loaded := staged[a]; loaded {
			a.boundIPs, a.standbyIPs = bindings.active, bindings.standby
		} else {
			a.resizeBindings(p)
		}
		if a.policy.SpeedLimit != p.SpeedLimit {
			if old := a.limits.Swap(newSpeedLimits(p.SpeedLimit)); old != nil {
				close(old.changed)
			}
		}
		a.finalObserved = false
		a.policy = p
		a.active = true
		a.alignBaseline(now)
		if a.state(now) != "active" {
			a.revoke()
		} else {
			var kept int64
			for s := range a.sessions {
				if recheckIPs {
					if _, bound := a.boundIPs[s.source.String()]; !bound {
						s.cancel()
						continue
					}
				}
				if m.inboundFilters[s.tag].check(s.source) != nil || a.filter.check(s.source) != nil || p.ConnectionLimit > 0 && kept >= p.ConnectionLimit {
					s.cancel()
				} else {
					kept++
				}
			}
		}
		a.dirty = a.dirty || before != a.usage || a.usage.State != a.state(now)
		a.mu.Unlock()
		lookup[identity(p.Tag, p.Email)] = a
	}
	for k, a := range m.accounts {
		if accounts[k] == nil && a.active {
			a.mu.Lock()
			a.active = false
			a.boundIPs, a.standbyIPs = nil, nil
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
func (m *PolicyManager) LeaseExpired() bool       { return m.LeaseExpiredAt(time.Now()) }
func (m *PolicyManager) LeaseExpiredAt(now time.Time) bool {
	until := m.lease.Load()
	if until == nil {
		return true
	}
	if m.keepOffline.Load() {
		return false
	}
	return !now.Before(*until)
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
	}
}
func newAccount(u Usage) *account {
	return &account{usage: u, sessions: map[*Session]bool{}}
}

// Only initialization failures block managed traffic. The writer retries dirty batches.
func (m *PolicyManager) Healthy() bool { return !m.fault.Load() }

func (m *PolicyManager) HealthReason() string {
	if m.fault.Load() {
		return "storage_fault"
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
	addr, _ := netip.ParseAddr(source)
	addr = addr.Unmap()
	if err := m.inboundFilters[tag].check(addr); err != nil {
		m.mu.RUnlock()
		return nil, err
	}
	child, cancel := context.WithCancel(ctx)
	s := &Session{manager: m, account: a, ctx: child, cancel: cancel, close: closeConnection, tag: tag, email: email, source: addr}
	if a == nil {
		m.passthroughMu.Lock()
		m.passthrough[s] = true
		m.passthroughMu.Unlock()
		m.mu.RUnlock()
	} else {
		a.mu.Lock()
		p := a.policy
		err := a.filter.check(addr)
		var address string
		if err == nil && p.IPLimit > 0 {
			if !addr.IsValid() {
				err = fmt.Errorf("source IP unavailable")
			} else {
				address = addr.String()
			}
		}
		if err == nil {
			err = s.checkAdmission(revision)
		}
		_, bound := a.boundIPs[address]
		if err == nil && address != "" && !bound && int64(len(a.boundIPs)) >= p.IPLimit {
			err = fmt.Errorf("source IP limit reached")
		}
		if err == nil && address != "" && !bound {
			// Reserve a connection slot, but never hold memory locks across SQLite I/O.
			a.pending++
			a.mu.Unlock()
			m.mu.RUnlock()
			err = s.bindSource(p, address, revision)
			m.mu.RLock()
			a.mu.Lock()
			a.pending--
			if err == nil {
				err = s.checkAdmission(revision)
				if _, ok := a.boundIPs[address]; !ok && err == nil {
					err = fmt.Errorf("source binding released")
				}
			}
		}
		if err == nil {
			a.sessions[s] = true
			a.dirty = true
		}
		a.mu.Unlock()
		m.mu.RUnlock()
		if err != nil {
			cancel()
			return nil, err
		}
	}
	s.stop = context.AfterFunc(child, s.Abort)
	return s, nil
}

// Caller holds the manager read lock and the account lock.
func (s *Session) checkAdmission(revision uint64) error {
	m, a := s.manager, s.account
	now := time.Now().UTC()
	a.advance(now)
	if s.ctx.Err() != nil || revision != m.revision || m.LeaseExpiredAt(now) || !m.allowClientTraffic() || !m.Healthy() || a.state(now) != "active" || a.policy.ConnectionLimit > 0 && int64(len(a.sessions)+a.pending) >= a.policy.ConnectionLimit {
		return fmt.Errorf("policy rejected connection")
	}
	return nil
}

func (s *Session) Finish() { s.once.Do(s.detach) }
func (s *Session) Abort() {
	s.once.Do(func() { s.detach(); s.close() })
}

func (s *Session) detach() {
	// The callback may already be running before AfterFunc returns on an
	// already-cancelled parent. Only the normal close path needs to stop it.
	if s.ctx.Err() == nil {
		s.stop()
	}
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
}
func (s *Session) Charge(size int, uplink bool) error {
	if s.account == nil {
		if s.manager.LeaseExpired() || !s.manager.allowClientTraffic() {
			s.Abort()
			return fmt.Errorf("authorization offline")
		}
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
		limits := a.limits.Load()
		n := min(left, maxChargeChunk)
		if limits != nil {
			n = min(n, limits.burst)
			if err := limits.wait(s.ctx, n, uplink); err != nil {
				return err
			}
		}
		a.mu.Lock()
		if limits != a.limits.Load() {
			a.mu.Unlock()
			continue
		}
		now := time.Now().UTC()
		a.advance(now)
		if s.manager.LeaseExpiredAt(now) || !s.manager.allowClientTraffic() || !s.manager.Healthy() || s.ctx.Err() != nil || a.state(now) != "active" {
			a.mu.Unlock()
			s.Abort()
			return fmt.Errorf("policy inactive")
		}
		if (uplink && a.usage.Uplink > math.MaxInt64-int64(n)) || (!uplink && a.usage.Downlink > math.MaxInt64-int64(n)) {
			a.mu.Unlock()
			return fmt.Errorf("usage overflow")
		}
		bill := a.policy.Direction == "total" || uplink && a.policy.Direction == "upload" || !uplink && a.policy.Direction == "download"
		if bill {
			// Difference of cumulative integer charges. Reduce before multiplying to avoid overflow
			// and keep a rate change from repricing previously billed traffic.
			raw := a.usage.Uplink % 10000
			if a.policy.Direction == "download" {
				raw = a.usage.Downlink % 10000
			}
			if a.policy.Direction == "total" {
				raw += a.usage.Downlink % 10000
			}
			factor := a.policy.Multiplier
			fraction := raw * factor % 10000
			charge := (fraction + int64(n)*factor) / 10000
			if remaining := a.policy.TrafficLimit - a.usage.Billed; remaining > 0 && charge >= remaining {
				// Stop at the first byte exhausting the quota, independent of burst size.
				// remaining is bounded by this chunk's charge, so scaling it is safe.
				n = int((remaining*10000 - fraction + factor - 1) / factor)
				charge = (fraction + int64(n)*factor) / 10000
			}
			if a.usage.Billed > math.MaxInt64-charge {
				a.mu.Unlock()
				return fmt.Errorf("usage overflow")
			}
			a.usage.Billed += charge
		}
		if uplink {
			a.usage.Uplink += int64(n)
			if a.observedUp > ^uint64(0)-uint64(n) {
				a.observationOverflow = true
			} else {
				a.observedUp += uint64(n)
			}
		} else {
			a.usage.Downlink += int64(n)
			if a.observedDown > ^uint64(0)-uint64(n) {
				a.observationOverflow = true
			} else {
				a.observedDown += uint64(n)
			}
		}
		a.dirty = true
		if a.policy.TrafficLimit > 0 && a.usage.Billed >= a.policy.TrafficLimit {
			a.revoke()
			if n < left {
				a.mu.Unlock()
				return fmt.Errorf("traffic limit exhausted")
			}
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
