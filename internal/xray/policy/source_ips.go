package policy

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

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
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, category := range m.sourceCategories {
		if category.matcher == nil {
			category.load()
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
func (m *PolicyManager) compileSourceFilter(f SourceFilter, categories map[string]*sourceCategory) compiledSourceFilter {
	prefixes, _ := ValidateSourceFilter(f)
	compiled := compiledSourceFilter{mode: f.Mode, prefixes: prefixes}
	for _, token := range f.Entries {
		if !strings.HasPrefix(token, "geoip:") {
			continue
		}
		category := categories[token]
		if category == nil {
			category = m.sourceCategories[token]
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

func (f compiledSourceFilter) check(source string) error {
	if f.mode == "" || f.mode == "off" {
		return nil
	}
	addr, err := netip.ParseAddr(source)
	if err != nil {
		return fmt.Errorf("source IP unavailable")
	}
	addr = addr.Unmap()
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

func admitSource(ctx context.Context, tx *sql.Tx, p Policy, source string) error {
	addr, err := netip.ParseAddr(source)
	if err != nil {
		return fmt.Errorf("source IP unavailable")
	}
	addr = addr.Unmap()
	var allowed int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM source_ips WHERE user_id=? AND inbound_id=? AND address=?)`, p.UserID, p.InboundID, addr.String()).Scan(&allowed); err != nil {
		return err
	}
	if allowed == 1 {
		return nil
	}
	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO source_ips(user_id,inbound_id,address)
 SELECT ?,?,? WHERE (SELECT count(*) FROM source_ips WHERE user_id=? AND inbound_id=?) < ?`, p.UserID, p.InboundID, addr.String(), p.UserID, p.InboundID, p.IPLimit)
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
		_, err := db.ExecContext(ctx, "DELETE FROM source_ips WHERE user_id=? AND inbound_id=? AND binding=?", q.UserID, q.InboundID, q.Binding)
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
