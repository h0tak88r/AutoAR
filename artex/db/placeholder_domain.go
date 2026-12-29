package db

import (
	"net"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// RFC 2606 reserves the .example TLD and the second-level example.{com,org,net}
// domains for documentation and examples. Agents occasionally copy hosts such
// as "subdomain.example.com" out of prompt or skill templates into
// insert_assets, add_task_scope, or network_access, creating bogus assets and
// pending task_scope rows on unrelated engagements (#1583).
//
// .test and .invalid are intentionally excluded because unit tests and local
// labs legitimately use them as synthetic target domains.

var placeholderExampleRoots = []string{
	"example.com",
	"example.org",
	"example.net",
}

func hasURLScheme(s string) bool {
	idx := strings.Index(s, "://")
	if idx <= 0 {
		return false
	}
	for i := 0; i < idx; i++ {
		c := s[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
				return false
			}
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func stripPlaceholderHostPort(v string) string {
	v = strings.TrimSpace(v)
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return v
	}
	for i := 0; i < len(port); i++ {
		c := port[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-') {
			return v
		}
	}
	return host
}

func fallbackURLAuthorityHost(s string) string {
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	} else {
		s = strings.TrimPrefix(s, "//")
	}
	if cut := strings.IndexAny(s, "/?#"); cut >= 0 {
		s = s[:cut]
	}
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = s[at+1:]
	}
	s = stripPlaceholderHostPort(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	return s
}

// NormalizePlaceholderHost extracts and canonicalizes a DNS hostname from a
// bare domain, host:port, wildcard pattern, or URL for RFC 2606 placeholder
// matching. It returns "" for empty strings, IP literals, or inputs that do
// not resolve to a hostname.
func NormalizePlaceholderHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if hasURLScheme(s) || strings.HasPrefix(s, "//") {
		if u, err := url.Parse(s); err == nil {
			h := u.Hostname()
			if h == "" {
				return ""
			}
			s = h
		} else {
			s = fallbackURLAuthorityHost(s)
			if s == "" {
				return ""
			}
		}
	}
	s = stripPlaceholderHostPort(s)
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimLeft(s, ".")
	s = idnaDotReplacer.Replace(s)
	s = strings.TrimRight(s, ".")
	if s == "" {
		return ""
	}
	if strings.ContainsAny(s, " \t\r\n/@?#\\:") {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	if ascii, err := idna.Lookup.ToASCII(s); err == nil && ascii != "" {
		s = ascii
	} else {
		s = canonicalInterceptDomainPerLabel(s)
	}
	s = strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "."))
	if s == "" {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	return s
}

func isPlaceholderHost(h string) bool {
	if h == "" {
		return false
	}
	if h == "example" || strings.HasSuffix(h, ".example") {
		return true
	}
	for _, reserved := range placeholderExampleRoots {
		if h == reserved || strings.HasSuffix(h, "."+reserved) {
			return true
		}
	}
	return false
}

// IsPlaceholderExampleDomain reports whether raw names an RFC 2606 reserved
// example domain (example.com, example.org, example.net, the .example TLD, or
// any subdomain under them), matched strictly on DNS label boundaries.
func IsPlaceholderExampleDomain(raw string) bool {
	return isPlaceholderHost(NormalizePlaceholderHost(raw))
}

func isPlaceholderAllowRule(r AssetInterceptRule) bool {
	switch r.Kind {
	case "exact_domain", "domain_suffix", "exact_url", "fuzzy_domain", "fuzzy_url":
		return IsPlaceholderExampleDomain(r.Pattern)
	default:
		return false
	}
}

func (s *AssetStore) companyScopeCoversPlaceholder(taskID, companyID int64, host string) (covered, hasNonExample bool, err error) {
	ruleCount := 0
	q := s.scopeQuerier()

	checkRows := func(query string, args ...any) (bool, error) {
		rows, qErr := q.Query(query, args...)
		if qErr != nil {
			return false, qErr
		}
		defer rows.Close()
		for rows.Next() {
			var kind, val string
			if scanErr := rows.Scan(&kind, &val); scanErr != nil {
				return false, scanErr
			}
			ruleCount++
			if kind == "domain" {
				d := NormalizePlaceholderHost(val)
				if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
					return true, nil
				}
				if d != "" && !isPlaceholderHost(d) {
					hasNonExample = true
				}
			} else {
				hasNonExample = true
			}
		}
		return false, rows.Err()
	}

	if hit, qErr := checkRows(`SELECT kind, COALESCE(domain,'') FROM company_scope WHERE company_id=$1`, companyID); qErr != nil {
		return false, false, qErr
	} else if hit {
		return true, false, nil
	}

	if hit, qErr := checkRows(`SELECT kind, value FROM task_scope_egress WHERE task_id=$1 AND company_id=$2`, taskID, companyID); qErr != nil {
		return false, false, qErr
	} else if hit {
		return true, false, nil
	}

	if ruleCount == 0 {
		hasNonExample = true
	}
	return false, hasNonExample, nil
}

func (s *AssetStore) loadTaskAllowRules(taskID int64) ([]AssetInterceptRule, error) {
	rows, err := s.scopeQuerier().Query(
		`SELECT id, enabled, kind, pattern, COALESCE(note,'') FROM task_intercept_rules WHERE task_id=$1 AND action='allow' AND enabled = TRUE ORDER BY id`,
		taskID,
	)
	if err != nil {
		return nil, err
	}
	rules, err := appendBlockRules(nil, rows)
	if err != nil {
		return nil, err
	}
	for i := range rules {
		rules[i].Action = "allow"
	}
	return rules, nil
}

// ShouldRejectPlaceholderDomain reports whether raw is an RFC 2606 placeholder
// example domain that should be refused for taskID because the task already has
// non-example declared/approved scope and none of that scope covers raw.
//
// Zero-false-positive rules:
//   - Non-placeholder hosts return (false, nil) immediately with zero DB queries.
//   - taskID <= 0 returns (false, nil).
//   - Tasks with no non-example declared/approved scope (e.g., brand-new unscoped
//     tasks or test tasks scoped only to example.*) return (false, nil).
//   - Tasks whose declared/approved scope (including company scope and enabled
//     task allow rules) covers the placeholder host return (false, nil).
//   - Database lookup errors are returned so callers can fail closed.
func (s *AssetStore) ShouldRejectPlaceholderDomain(taskID int64, raw string) (bool, error) {
	host := NormalizePlaceholderHost(raw)
	if !isPlaceholderHost(host) {
		return false, nil
	}
	if taskID <= 0 || s == nil || (s.tx == nil && s.db == nil) {
		return false, nil
	}
	rows, err := s.ListTaskScope(taskID)
	if err != nil {
		return false, err
	}

	hasNonExampleDeclared := false
	for _, r := range rows {
		// Unapproved auto rows never count as declared scope and must neither
		// trigger rejection nor exempt a placeholder domain.
		if r.Source == "auto" && !r.ApprovedByOperator {
			continue
		}
		switch r.Kind {
		case "root_domain", "subdomain":
			d := NormalizePlaceholderHost(r.Domain)
			if d == "" {
				continue
			}
			if host == d || strings.HasSuffix(host, "."+d) {
				return false, nil
			}
			if !isPlaceholderHost(d) {
				hasNonExampleDeclared = true
			}
		case "exact_host":
			d := NormalizePlaceholderHost(r.Domain)
			if d == "" {
				continue
			}
			if host == d {
				return false, nil
			}
			if !isPlaceholderHost(d) {
				hasNonExampleDeclared = true
			}
		case "company":
			if r.CompanyID == nil || *r.CompanyID <= 0 {
				continue
			}
			covered, nonExample, qErr := s.companyScopeCoversPlaceholder(taskID, *r.CompanyID, host)
			if qErr != nil {
				return false, qErr
			}
			if covered {
				return false, nil
			}
			if nonExample {
				hasNonExampleDeclared = true
			}
		case "ip", "cidr", "icp", "keyword", "app":
			hasNonExampleDeclared = true
		}
	}

	allowRules, err := s.loadTaskAllowRules(taskID)
	if err != nil {
		return false, err
	}
	if len(allowRules) > 0 {
		var urls []string
		if trimmed := strings.TrimSpace(raw); hasURLScheme(trimmed) || strings.HasPrefix(trimmed, "//") {
			urls = []string{trimmed}
		}
		if _, _, hit := matchAssetInterceptRules(allowRules, []string{host}, nil, urls, false); hit {
			return false, nil
		}
		for _, r := range allowRules {
			if !isPlaceholderAllowRule(r) {
				hasNonExampleDeclared = true
				break
			}
		}
	}

	return hasNonExampleDeclared, nil
}
