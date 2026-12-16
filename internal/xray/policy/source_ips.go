package policy

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	coregeo "github.com/xtls/xray-core/common/geodata"
)

var sourceGeoToken = regexp.MustCompile(`^geoip:[a-z0-9_.-][a-z0-9_.!-]{0,199}$`)

type sourceCategory struct {
	token   string
	matcher coregeo.IPMatcher
}

// Each active category has one live matcher shared by every referencing policy.
func (category *sourceCategory) load() {
	rules, err := coregeo.ParseIPRules([]string{category.token})
	if err == nil {
		category.matcher, err = coregeo.IPReg.BuildIPMatcher(rules)
	}
	if err != nil {
		category.matcher = nil
	}
}

func (m *PolicyManager) RetrySourceGeoIP() {
	m.mu.RLock()
	var missing []*sourceCategory
	for _, category := range m.sourceCategories {
		if category.matcher == nil {
			missing = append(missing, category)
		}
	}
	m.mu.RUnlock()
	for _, category := range missing {
		loaded := sourceCategory{token: category.token}
		loaded.load()
		if loaded.matcher != nil {
			m.mu.Lock()
			category.matcher = loaded.matcher
			m.mu.Unlock()
		}
	}
}

func (m *PolicyManager) SourceGeoIPReady() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, category := range m.sourceCategories {
		if category.matcher == nil {
			return false
		}
	}
	return true
}

type SourceFilter struct {
	Mode    string   `json:"mode"`
	Entries []string `json:"entries"`
}

func ValidateSourceFilter(f SourceFilter) ([]netip.Prefix, error) {
	if len(f.Entries) > 256 || !slices.Contains([]string{"", "off", "allow", "deny"}, f.Mode) || f.Mode == "allow" && len(f.Entries) == 0 || (f.Mode == "off" || f.Mode == "") && len(f.Entries) > 0 {
		return nil, fmt.Errorf("invalid source IP policy")
	}
	prefixes := make([]netip.Prefix, 0, len(f.Entries))
	for _, entry := range f.Entries {
		if sourceGeoToken.MatchString(entry) {
			continue
		}
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid source prefix")
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func ValidateInboundGuards(guards []InboundGuard) error {
	for _, guard := range guards {
		if _, err := ValidateSourceFilter(guard.IPFilter); err != nil {
			return err
		}
	}
	return nil
}

type compiledSourceFilter struct {
	mode          string
	prefixes      []netip.Prefix
	geoCategories []*sourceCategory
}

// ApplyAuthorization validates both sets of filters before changing live state.
func compileSourceFilter(f SourceFilter, categories, previous map[string]*sourceCategory) compiledSourceFilter {
	prefixes, _ := ValidateSourceFilter(f)
	compiled := compiledSourceFilter{mode: f.Mode, prefixes: prefixes}
	for _, token := range f.Entries {
		if !strings.HasPrefix(token, "geoip:") {
			continue
		}
		category := categories[token]
		if category == nil {
			category = previous[token]
			if category == nil {
				category = &sourceCategory{token: token}
				category.load()
			}
			categories[token] = category
		}
		compiled.geoCategories = append(compiled.geoCategories, category)
	}
	return compiled
}

func (f compiledSourceFilter) check(addr netip.Addr) error {
	if f.mode == "" || f.mode == "off" {
		return nil
	}
	if !addr.IsValid() {
		return fmt.Errorf("source IP unavailable")
	}
	match := slices.ContainsFunc(f.prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
	for _, category := range f.geoCategories {
		if category.matcher == nil {
			return fmt.Errorf("source GeoIP unavailable")
		}
		match = match || category.matcher.Match(addr.AsSlice())
	}
	if (f.mode == "allow") != match {
		return fmt.Errorf("source IP filtered")
	}
	return nil
}

// Historical bindings survive a disabled limit. Only the lexicographically
// first N addresses are active, matching SQLite's ORDER BY on canonical text.
func (a *account) resizeBindings(p Policy) {
	if p.UserID != a.policy.UserID {
		a.boundIPs, a.standbyIPs = nil, nil
		return
	}
	if p.IPLimit == 0 || p.IPLimit == a.policy.IPLimit {
		return
	}
	if int64(len(a.boundIPs)) > p.IPLimit {
		ordered := slices.Sorted(maps.Keys(a.boundIPs))
		a.standbyIPs = append(ordered[p.IPLimit:], a.standbyIPs...)
		active := make(map[string]struct{}, p.IPLimit)
		for _, ip := range ordered[:p.IPLimit] {
			active[ip] = struct{}{}
		}
		a.boundIPs = active
	}
	a.promoteBindings(p.IPLimit)
}

func (a *account) promoteBindings(limit int64) {
	for len(a.standbyIPs) > 0 && int64(len(a.boundIPs)) < limit {
		a.boundIPs[a.standbyIPs[0]] = struct{}{}
		a.standbyIPs = a.standbyIPs[1:]
	}
}

func (a *account) releaseBinding(address string) {
	if _, active := a.boundIPs[address]; active {
		delete(a.boundIPs, address)
		a.promoteBindings(a.policy.IPLimit)
	} else if i, ok := slices.BinarySearch(a.standbyIPs, address); ok {
		a.standbyIPs = slices.Delete(a.standbyIPs, i, i+1)
	}
	if a.policy.IPLimit > 0 {
		for s := range a.sessions {
			if s.source.String() == address {
				s.cancel()
			}
		}
	}
}

type sourceBindings struct {
	active  map[string]struct{}
	standby []string
}

func readBindings(ctx context.Context, conn *sql.Conn, p Policy) (sourceBindings, error) {
	rows, err := conn.QueryContext(ctx, "SELECT address FROM source_ips WHERE user_id=? AND inbound_id=? ORDER BY address", p.UserID, p.InboundID)
	if err != nil {
		return sourceBindings{}, err
	}
	defer rows.Close()
	result := sourceBindings{active: map[string]struct{}{}}
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			return sourceBindings{}, err
		}
		if int64(len(result.active)) < p.IPLimit {
			result.active[address] = struct{}{}
		} else {
			result.standby = append(result.standby, address)
		}
	}
	return result, rows.Err()
}

func (a *account) recheckIPs(p Policy) bool {
	return p.IPLimit > 0 && (a.policy.IPLimit == 0 || p.IPLimit < a.policy.IPLimit || a.policy.UserID != p.UserID)
}

// Called with m.mu held. Only cold accounts with live sessions require I/O.
// Re-evaluate the whole set after acquiring the single connection ahead of m.mu.
// Stage all reads before publishing any part of the authorization.
func (m *PolicyManager) pendingBindings(policies []Policy) (map[*account]sourceBindings, error) {
	var conn *sql.Conn
	var staged map[*account]sourceBindings
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := 0; i < len(policies); i++ {
		p := policies[i]
		a := m.accounts[key(p.UserUUID, p.InboundID)]
		if a == nil || !a.recheckIPs(p) {
			continue
		}
		a.mu.Lock()
		needsLoad := (a.boundIPs == nil || a.policy.UserID != p.UserID) && len(a.sessions) > 0
		a.mu.Unlock()
		if !needsLoad {
			continue
		}
		if conn == nil {
			m.mu.Unlock()
			var err error
			conn, err = m.store.db.Conn(ctx)
			m.mu.Lock()
			if err != nil {
				return nil, err
			}
			defer conn.Close()
			staged = make(map[*account]sourceBindings)
			i = -1
			continue
		}
		bindings, err := readBindings(ctx, conn, p)
		if err != nil {
			return nil, err
		}
		staged[a] = bindings
	}
	return staged, nil
}

// The ledger has one connection. Keep it until the committed binding is visible
// in memory, so a concurrent release cannot invalidate the cache too early.
func (s *Session) bindSource(p Policy, address string, revision uint64) error {
	m, a := s.manager, s.account
	conn, err := m.store.db.Conn(s.ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	m.mu.RLock()
	a.mu.Lock()
	load := a.boundIPs == nil
	a.mu.Unlock()
	m.mu.RUnlock()
	var loaded sourceBindings
	if load {
		loaded, err = readBindings(s.ctx, conn, p)
		if err != nil {
			return err
		}
	}
	m.mu.RLock()
	a.mu.Lock()
	valid := revision == m.revision
	if valid && load {
		a.boundIPs, a.standbyIPs = loaded.active, loaded.standby
	}
	_, exists := a.boundIPs[address]
	full := int64(len(a.boundIPs)) >= p.IPLimit
	a.mu.Unlock()
	m.mu.RUnlock()
	if !valid {
		return fmt.Errorf("authorization changed")
	}
	if exists {
		return nil
	}
	if full {
		return fmt.Errorf("source IP limit reached")
	}
	result, err := conn.ExecContext(s.ctx, `INSERT OR IGNORE INTO source_ips(user_id,inbound_id,address)
 SELECT ?,?,? WHERE (SELECT count(*) FROM source_ips WHERE user_id=? AND inbound_id=?) < ?`, p.UserID, p.InboundID, address, p.UserID, p.InboundID, p.IPLimit)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("source IP limit reached")
	}
	m.mu.RLock()
	a.mu.Lock()
	defer m.mu.RUnlock()
	defer a.mu.Unlock()
	if revision == m.revision {
		a.boundIPs[address] = struct{}{}
		return nil
	}
	if !a.active || a.policy.IPLimit == 0 {
		a.boundIPs, a.standbyIPs = nil, nil
		return nil
	}
	// The insertion committed before the new revision became visible. The
	// opening session may already be cancelled; reconciliation must still run.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	bindings, err := readBindings(ctx, conn, a.policy)
	if err != nil {
		a.boundIPs, a.standbyIPs = nil, nil
		a.revoke()
		return err
	}
	a.boundIPs, a.standbyIPs = bindings.active, bindings.standby
	for session := range a.sessions {
		if _, ok := a.boundIPs[session.source.String()]; !ok {
			session.cancel()
		}
	}
	return nil
}

type SourceRequest struct {
	UserID    string `json:"user_id"`
	InboundID string `json:"inbound_id"`
	Action    string `json:"action"`
	Binding   string `json:"binding"`
	After     string `json:"after"`
}

func (m *PolicyManager) SourceBindings(ctx context.Context, q SourceRequest) (map[string]any, error) {
	if !m.Healthy() || m.store == nil {
		return nil, fmt.Errorf("ledger unavailable")
	}
	db := m.store.db
	if q.Action == "release" && len(q.Binding) == 32 {
		conn, err := db.Conn(ctx)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		var released string
		err = conn.QueryRowContext(ctx, "DELETE FROM source_ips WHERE user_id=? AND inbound_id=? AND binding=? RETURNING address", q.UserID, q.InboundID, q.Binding).Scan(&released)
		if err == sql.ErrNoRows {
			return map[string]any{"status": "confirmed", "binding": q.Binding}, nil
		}
		if err == nil {
			m.mu.RLock()
			for _, a := range m.lookup {
				if a.policy.UserID == q.UserID && a.policy.InboundID == q.InboundID {
					a.mu.Lock()
					a.releaseBinding(released)
					a.mu.Unlock()
				}
			}
			m.mu.RUnlock()
		}
		return map[string]any{"status": "confirmed", "binding": q.Binding}, err
	}
	if q.Action != "list" {
		return nil, fmt.Errorf("invalid source action")
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM source_ips WHERE user_id=? AND inbound_id=?", q.UserID, q.InboundID).Scan(&count); err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, "SELECT address,binding FROM source_ips WHERE user_id=? AND inbound_id=? AND address>? ORDER BY address LIMIT 101", q.UserID, q.InboundID, q.After)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]string{}
	more := false
	for rows.Next() {
		var address, binding string
		if err := rows.Scan(&address, &binding); err != nil {
			return nil, err
		}
		if len(items) == 100 {
			more = true
			break
		}
		items = append(items, map[string]string{"address": address, "binding": binding})
	}
	result := map[string]any{"status": "confirmed", "items": items, "count": count, "more": more}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, a := range m.lookup {
		if a.policy.UserID == q.UserID && a.policy.InboundID == q.InboundID && !m.LeaseExpired() {
			result["ip_limit"] = a.policy.IPLimit
			result["ip_filter"] = a.policy.IPFilter
			for _, category := range a.filter.geoCategories {
				if category.matcher == nil {
					result["missing_geoip"] = category.token
					break
				}
			}
			break
		}
	}
	return result, rows.Err()
}
