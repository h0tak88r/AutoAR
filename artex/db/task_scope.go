package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// TaskScope is one row of a task's test scope — coverage scope, not enforced: it is
// the coverage denominator and the filter for asset queries, and nothing blocks a
// tool call outside it. Rows come from insertAssets / intent asset_ids (source='auto',
// conservative, one per explicitly-inserted asset), from the add_task_scope tool
// (source='agent': the goal targets the decomposer registers, or planner widening),
// or from the operator (source='manual'). An auto row counts toward coverage only
// under a declared domain or IP root (a non-auto root_domain/subdomain/ip/cidr row),
// see declaredScopeFilter.
type TaskScope struct {
	ID        int64  `json:"id"`
	TaskID    int64  `json:"task_id"`
	Kind      string `json:"kind"` // company|root_domain|subdomain|exact_host|ip|cidr|icp|keyword|app
	CompanyID *int64 `json:"company_id,omitempty"`
	// CompanyName is resolved for kind=company so callers can label a scope row
	// without a second lookup. Empty when the row is not a company reference.
	CompanyName        string `json:"company_name,omitempty"`
	Domain             string `json:"domain,omitempty"`
	Net                string `json:"net,omitempty"`
	Value              string `json:"value,omitempty"`
	Port               int    `json:"port,omitempty"`
	Source             string `json:"source"`
	Reason             string `json:"reason,omitempty"`
	Expanded           bool   `json:"expanded,omitempty"`
	ApprovedByOperator bool   `json:"approved_by_operator"`
	// ApprovedRequest is set by AddOperatorScope when the written row equals or
	// covers a row an agent requested that was still waiting for the operator.
	ApprovedRequest bool `json:"-"`
}

// stripHostPort drops a trailing :port from a host:port / ip:port / [ipv6]:port
// value, returning the bare host. Bare hosts, bare IPs (v4 or v6, whose colons make
// them ambiguous), and anything not in host:port form are returned unchanged. Scope
// is host/net based, so the port from a target like "10.0.188.136:3000" or
// "api.example.com:8080" is simply discarded rather than baked into the key.
func stripHostPort(v string) string {
	v = strings.TrimSpace(v)
	if host, _, err := net.SplitHostPort(v); err == nil {
		return host
	}
	return v
}

// NormalizeTaskScopeDomain returns the exact domain key that AddAgentScope and
// AddOperatorScope store for a domain-based task_scope kind ("root_domain",
// "subdomain", or "exact_host"), applying stripHostPort, DomainKey, and (for
// root_domain) RootDomain extraction.
func NormalizeTaskScopeDomain(kind, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("value must not be empty")
	}
	switch kind {
	case "root_domain":
		d := DomainKey(stripHostPort(value))
		if strings.Contains(d, "=") {
			return "", fmt.Errorf("invalid root domain: %s", value)
		}
		root, _ := RootDomain(d)
		if root == "" {
			root = d
		}
		if root == "" {
			return "", fmt.Errorf("invalid root domain: %s", value)
		}
		return root, nil
	case "subdomain":
		d := DomainKey(stripHostPort(value))
		if d == "" || strings.Contains(d, "=") {
			return "", fmt.Errorf("invalid subdomain: %s", value)
		}
		return d, nil
	case "exact_host":
		d := DomainKey(stripHostPort(value))
		if d == "" || net.ParseIP(d) != nil || strings.ContainsAny(d, "*= \t") || strings.HasPrefix(d, ".") || strings.Contains(d, "..") {
			return "", fmt.Errorf("invalid exact host: %s", value)
		}
		return d, nil
	default:
		return "", fmt.Errorf("unsupported kind: %s", kind)
	}
}

// ipToHostCIDR turns a bare IP into its single-host CIDR (/32 or /128). "" if invalid.
// The address is written in canonical form: an IPv4-mapped IPv6 address as its
// IPv4 address, IPv6 in lower case and compressed. The cidr cast rejects a v4
// prefix length on an IPv6 spelling, and one network must have one key.
func ipToHostCIDR(ip string) string {
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil {
		return ""
	}
	if v4 := p.To4(); v4 != nil {
		return v4.String() + "/32"
	}
	return p.String() + "/128"
}

// parseScopePort parses a numeric TCP/UDP port in 1..65535 or the standard
// HTTP/HTTPS service names ("http" -> 80, "https" -> 443, case-insensitive).
func parseScopePort(raw string) (int, error) {
	switch strings.ToLower(raw) {
	case "http":
		return 80, nil
	case "https":
		return 443, nil
	}
	if raw == "" {
		return 0, fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", raw)
		}
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", raw)
	}
	return p, nil
}

// splitCIDRPort splits an IPv4 or IPv6 CIDR with an optional trailing :port
// ("10.0.0.0/24:8080", "2001:db8::/32:8443", "[2001:db8::1]/128:8443",
// "[2001:db8::/32]:8443"). It returns ok=false when raw does not name a valid
// CIDR prefix (for example a URL with a scheme or a path-bearing string), and
// returns ok=true with a non-nil error when the CIDR prefix is valid but the
// port suffix is invalid.
func splitCIDRPort(raw string) (cidrStr string, port int, ok bool, err error) {
	v := strings.TrimSpace(raw)
	if v == "" || hasURLScheme(v) || !strings.Contains(v, "/") {
		return "", 0, false, nil
	}
	if strings.HasPrefix(v, "[") {
		closeIdx := strings.IndexByte(v, ']')
		if closeIdx <= 1 {
			return "", 0, false, nil
		}
		inside := v[1:closeIdx]
		rest := v[closeIdx+1:]
		if strings.HasPrefix(rest, "/") {
			afterSlash := rest[1:]
			if strings.Contains(afterSlash, "/") {
				return "", 0, false, nil
			}
			if colon := strings.IndexByte(afterSlash, ':'); colon >= 0 {
				cidrStr = inside + "/" + afterSlash[:colon]
				if _, perr := netip.ParsePrefix(cidrStr); perr != nil {
					return "", 0, false, nil
				}
				p, perr := parseScopePort(afterSlash[colon+1:])
				if perr != nil {
					return "", 0, true, perr
				}
				return cidrStr, p, true, nil
			}
			cidrStr = inside + "/" + afterSlash
			if _, perr := netip.ParsePrefix(cidrStr); perr != nil {
				return "", 0, false, nil
			}
			return cidrStr, 0, true, nil
		}
		if strings.Contains(inside, "/") {
			if _, perr := netip.ParsePrefix(inside); perr != nil {
				return "", 0, false, nil
			}
			if rest == "" {
				return inside, 0, true, nil
			}
			if strings.HasPrefix(rest, ":") {
				p, perr := parseScopePort(rest[1:])
				if perr != nil {
					return "", 0, true, perr
				}
				return inside, p, true, nil
			}
		}
		return "", 0, false, nil
	}
	slash := strings.IndexByte(v, '/')
	before, after := v[:slash], v[slash+1:]
	if strings.Contains(after, "/") {
		return "", 0, false, nil
	}
	if colon := strings.IndexByte(after, ':'); colon >= 0 {
		cidrStr = before + "/" + after[:colon]
		if _, perr := netip.ParsePrefix(cidrStr); perr != nil {
			return "", 0, false, nil
		}
		p, perr := parseScopePort(after[colon+1:])
		if perr != nil {
			return "", 0, true, perr
		}
		return cidrStr, p, true, nil
	}
	if _, perr := netip.ParsePrefix(v); perr != nil {
		return "", 0, false, nil
	}
	return v, 0, true, nil
}

// splitScopeDomainPort extracts the host and optional numeric port from a
// domain, host:port, or URL string. Bare hosts return port 0. Invalid port
// suffixes (":0", ":65536", ":-1", ":abc", ":") return a validation error.
func splitScopeDomainPort(raw string) (host string, port int, err error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", 0, fmt.Errorf("value must not be empty")
	}
	if hasURLScheme(v) {
		u, uerr := url.Parse(v)
		if uerr != nil || u.Host == "" {
			return "", 0, fmt.Errorf("invalid domain URL: %s", raw)
		}
		if strings.HasSuffix(u.Host, ":") {
			return "", 0, fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", "")
		}
		if ps := u.Port(); ps != "" {
			p, perr := parseScopePort(ps)
			if perr != nil {
				return "", 0, perr
			}
			port = p
		}
		return u.Hostname(), port, nil
	}
	if strings.Contains(v, ":") {
		h, ps, serr := net.SplitHostPort(v)
		if serr != nil {
			return "", 0, fmt.Errorf("invalid host:port %q: %w", raw, serr)
		}
		p, perr := parseScopePort(ps)
		if perr != nil {
			return "", 0, perr
		}
		return h, p, nil
	}
	return v, 0, nil
}

// parseTaskScopeDomain parses a domain-based task_scope input ("root_domain",
// "subdomain", or "exact_host") with an optional :port suffix or URL wrapper.
func parseTaskScopeDomain(kind, value string) (domain string, port int, err error) {
	host, port, err := splitScopeDomainPort(value)
	if err != nil {
		return "", 0, err
	}
	d := DomainKey(host)
	switch kind {
	case "root_domain":
		if d == "" || strings.ContainsAny(d, "=: \t/") {
			return "", 0, fmt.Errorf("invalid root domain: %s", value)
		}
		root, _ := RootDomain(d)
		if root == "" {
			root = d
		}
		if root == "" {
			return "", 0, fmt.Errorf("invalid root domain: %s", value)
		}
		return root, port, nil
	case "subdomain":
		if d == "" || strings.ContainsAny(d, "=: \t/") {
			return "", 0, fmt.Errorf("invalid subdomain: %s", value)
		}
		return d, port, nil
	case "exact_host":
		if d == "" || net.ParseIP(d) != nil || strings.ContainsAny(d, "*=: \t/") || strings.HasPrefix(d, ".") || strings.Contains(d, "..") {
			return "", 0, fmt.Errorf("invalid exact host: %s", value)
		}
		return d, port, nil
	default:
		return "", 0, fmt.Errorf("unsupported kind: %s", kind)
	}
}

// FormatScopeDomainWire renders a normalized domain scope entry in the
// canonical wire spelling read by sandbox.NewEgressPolicy:
//   - port == 0: "example.com" or "=api.example.com"
//   - port >  0: "example.com:8443" or "=api.example.com:8443"
func FormatScopeDomainWire(domain string, exact bool, port int) string {
	d := strings.TrimSpace(domain)
	if d == "" {
		return ""
	}
	if exact && !strings.HasPrefix(d, "=") {
		d = "=" + d
	}
	if port > 0 && port <= 65535 {
		return d + ":" + strconv.Itoa(port)
	}
	return d
}

// FormatScopeCIDRWire renders a normalized IP/CIDR scope entry in the
// canonical wire spelling read by sandbox.NewEgressPolicy:
//   - port == 0: "10.0.0.2/32", "10.0.0.0/24", "2001:db8::1/128"
//   - port >  0: "10.0.0.2/32:19321", "10.0.0.0/24:8080", "[2001:db8::1]/128:8443"
func FormatScopeCIDRWire(netStr string, port int) string {
	c := strings.TrimSpace(netStr)
	if c == "" {
		return ""
	}
	if port <= 0 || port > 65535 {
		return c
	}
	if pfx, err := netip.ParsePrefix(c); err == nil {
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		pfx = pfx.Masked()
		if pfx.Addr().Is6() {
			return fmt.Sprintf("[%s]/%d:%d", pfx.Addr().String(), pfx.Bits(), port)
		}
		return fmt.Sprintf("%s:%d", pfx.String(), port)
	}
	if addr, err := netip.ParseAddr(c); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		if addr.Is6() {
			return fmt.Sprintf("[%s]/128:%d", addr.String(), port)
		}
		return fmt.Sprintf("%s/32:%d", addr.String(), port)
	}
	return c
}

// parseTaskScopeIPCIDR validates and canonicalizes an ip/cidr task-scope entry
// using the same breadth guardrails as company scope (ParseScopeLine: IPv4 >=
// /16, IPv6 >= /32, IPv4-mapped IPv6 >= /112, and no IPv6 prefix covering
// ::ffff:0.0.0.0). Any value containing "/" must parse directly as a CIDR
// prefix so URLs or path-bearing strings are rejected before ParseScopeLine.
func parseTaskScopeIPCIDR(kind, value string) (normKind, normNet string, err error) {
	normKind, normNet, _, err = parseTaskScopeIPCIDRPort(kind, value)
	return normKind, normNet, err
}

// parseTaskScopeIPCIDRPort is parseTaskScopeIPCIDR with optional port parsing
// ("10.0.0.2:19321", "[2001:db8::1]:8443", "10.0.0.0/24:8080",
// "[2001:db8::1]/128:8443", or bare "http://10.0.0.2:19321" with no path).
func parseTaskScopeIPCIDRPort(kind, value string) (normKind, normNet string, port int, err error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", "", 0, fmt.Errorf("invalid ip/cidr: %s", value)
	}
	var cidrStr string
	switch {
	case hasURLScheme(v):
		u, uerr := url.Parse(v)
		if uerr != nil || u.Host == "" {
			return "", "", 0, fmt.Errorf("invalid ip/cidr: %s", value)
		}
		// Reject URLs carrying a path, query, or fragment (e.g. http://10.0.0.1/path).
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return "", "", 0, fmt.Errorf("invalid ip/cidr: %s", value)
		}
		if strings.HasSuffix(u.Host, ":") {
			return "", "", 0, fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", "")
		}
		if ps := u.Port(); ps != "" {
			p, perr := parseScopePort(ps)
			if perr != nil {
				return "", "", 0, perr
			}
			port = p
		}
		cidrStr = ipToHostCIDR(u.Hostname())
		if cidrStr == "" {
			return "", "", 0, fmt.Errorf("invalid ip/cidr: %s", value)
		}
	case strings.Contains(v, "/"):
		var ok bool
		cidrStr, port, ok, err = splitCIDRPort(v)
		if err != nil {
			return "", "", 0, err
		}
		if !ok {
			return "", "", 0, fmt.Errorf("invalid ip/cidr: %s", value)
		}
	default:
		var host string
		if strings.HasPrefix(v, "[") {
			if h, ps, serr := net.SplitHostPort(v); serr == nil {
				p, perr := parseScopePort(ps)
				if perr != nil {
					return "", "", 0, perr
				}
				host, port = h, p
			} else if strings.HasSuffix(v, "]") && !strings.Contains(v[1:len(v)-1], "]") {
				host = v[1 : len(v)-1]
			} else {
				return "", "", 0, fmt.Errorf("invalid ip/cidr: %s", value)
			}
		} else if addr, aerr := netip.ParseAddr(v); aerr == nil && addr.Zone() == "" {
			host = v
		} else if strings.Contains(v, ":") {
			h, ps, serr := net.SplitHostPort(v)
			if serr != nil {
				return "", "", 0, fmt.Errorf("invalid ip/cidr: %s", value)
			}
			p, perr := parseScopePort(ps)
			if perr != nil {
				return "", "", 0, perr
			}
			host, port = h, p
		} else {
			host = v
		}
		cidrStr = ipToHostCIDR(host)
		if cidrStr == "" {
			return "", "", 0, fmt.Errorf("invalid ip/cidr: %s", value)
		}
	}
	parsed, err := ParseScopeLine(cidrStr)
	if err != nil {
		return "", "", 0, err
	}
	if parsed.Kind != "ip" && parsed.Kind != "cidr" {
		return "", "", 0, fmt.Errorf("invalid ip/cidr: %s", value)
	}
	return hostPrefixKind(kind, parsed.Net), parsed.Net, port, nil
}

// hostPrefixKind classifies a full-length prefix (/32 or /128) as kind "ip"
// and any wider prefix as kind "cidr", so a single host always hits the same
// task_scope unique key across agent, auto, operator, and asset write-back paths.
func hostPrefixKind(kind, cidr string) string {
	if kind != "cidr" && kind != "ip" {
		return kind
	}
	if _, ipnet, err := net.ParseCIDR(cidr); err == nil {
		if ones, bits := ipnet.Mask.Size(); ones == bits {
			return "ip"
		}
		return "cidr"
	}
	return kind
}

// upsertTaskScope inserts one scope row idempotently (uq_task_scope). A duplicate is
// silently ignored. taskID<=0 or empty kind → no-op.
func (s *AssetStore) upsertTaskScopeResult(ts TaskScope) (bool, error) {
	if ts.TaskID <= 0 || ts.Kind == "" {
		return false, nil
	}
	ts.Kind = hostPrefixKind(ts.Kind, ts.Net)
	var domainVal, netVal, companyVal, valueVal any
	if ts.Domain != "" {
		domainVal = ts.Domain
	}
	if ts.Net != "" {
		netVal = ts.Net
	}
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyVal = *ts.CompanyID
	}
	if ts.Value != "" {
		valueVal = ts.Value
	}
	src := ts.Source
	if src == "" {
		src = "auto"
	}
	query := `
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, port, source, reason, expanded, approved_by_operator)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,$8,NULLIF($9,''),$10,$11)
ON CONFLICT DO NOTHING`
	if ts.ApprovedByOperator {
		// Operator or Turbo path may promote an existing unapproved coverage row to
		// approved_by_operator=true (and clear expanded). Non-Turbo agent/auto paths
		// never enter this branch and always use ON CONFLICT DO NOTHING with false.
		if src == "manual" {
			query = `
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, port, source, reason, expanded, approved_by_operator)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,$8,NULLIF($9,''),false,true)
ON CONFLICT (task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''), port)
DO UPDATE SET approved_by_operator = TRUE, source = 'manual', expanded = FALSE
WHERE NOT task_scope.approved_by_operator OR task_scope.source <> 'manual' OR task_scope.expanded`
		} else {
			query = `
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, port, source, reason, expanded, approved_by_operator)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,$8,NULLIF($9,''),false,true)
ON CONFLICT (task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''), port)
DO UPDATE SET
	approved_by_operator = TRUE,
	source = ` + turboPromotedSourceSQL("task_scope.source", "task_scope.approved_by_operator", "task_scope.expanded") + `,
	expanded = FALSE
WHERE NOT task_scope.approved_by_operator OR task_scope.expanded`
		}
	}
	var (
		result sql.Result
		err    error
	)
	if ts.ApprovedByOperator {
		if s.tx != nil {
			result, err = s.tx.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, ts.Port, src, ts.Reason)
		} else {
			result, err = s.db.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, ts.Port, src, ts.Reason)
		}
	} else if s.tx != nil {
		result, err = s.tx.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, ts.Port, src, ts.Reason, ts.Expanded, false)
	} else {
		result, err = s.db.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, ts.Port, src, ts.Reason, ts.Expanded, false)
	}
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows > 0, err
}

func (s *AssetStore) upsertTaskScope(ts TaskScope) error {
	_, err := s.upsertTaskScopeResult(ts)
	return err
}

// AddAutoScope records the conservative task scope implied by ONE explicitly-inserted
// asset item (source='auto'). MUST be called only from insertAssets' top-level loop —
// never from a db-layer side effect (linkHostAssets), so derived assets do not blindly expand the scope.
// Rule: scope granularity follows the asset's own type. taskID<=0 → no-op.
// The asset comes from target-derived content, so the row counts toward coverage and
// list_untested_assets only under a declared domain or IP root (declaredScopeFilter).
// The row is stored without a reason; the agent write paths call AddAutoScopeWithReason.
func (s *AssetStore) AddAutoScope(taskID int64, assetType, domain, rawURL, ip string) error {
	return s.AddAutoScopeWithReason(taskID, assetType, domain, rawURL, ip, "")
}

// AddAutoScopeWithReason is AddAutoScope with the row's origin stored as its reason.
// source='auto' says only that the row was derived from an asset registered through
// insert_assets or targeted by an intent. It does not say how that asset was found,
// so the reason is the row's only record of what produced it (#1583). A row that
// already exists keeps the reason of its first writer.
func (s *AssetStore) AddAutoScopeWithReason(taskID int64, assetType, domain, rawURL, ip, reason string) error {
	if s == nil || taskID <= 0 {
		return nil
	}
	if s.tx == nil && s.db != nil {
		// One transaction for the Turbo check and the write (see AddAgentScope).
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck
		scoped := &AssetStore{db: s.db, company: s.company, tx: tx}
		if err := scoped.AddAutoScopeWithReason(taskID, assetType, domain, rawURL, ip, reason); err != nil {
			return err
		}
		return tx.Commit()
	}
	var ts TaskScope
	switch assetType {
	case "root_domain":
		if d := DomainKey(domain); d != "" {
			ts = TaskScope{TaskID: taskID, Kind: "root_domain", Domain: d}
		}
	case "subdomain":
		if d := DomainKey(domain); d != "" {
			ts = TaskScope{TaskID: taskID, Kind: "subdomain", Domain: d}
		}
	case "service", "endpoint":
		host := domain
		if host == "" && rawURL != "" {
			host, _, _ = parseURL(normalizeURL(rawURL))
		}
		host = DomainKey(host)
		if host != "" && net.ParseIP(host) == nil {
			ts = TaskScope{TaskID: taskID, Kind: "subdomain", Domain: host}
		} else if c := ipToHostCIDR(ip); c != "" {
			// IP-literal host or no host -> fall back to ip scope if we have one.
			ts = TaskScope{TaskID: taskID, Kind: "ip", Net: c}
		}
	case "ip":
		if c := ipToHostCIDR(ip); c != "" {
			ts = TaskScope{TaskID: taskID, Kind: "ip", Net: c}
		}
	}
	if ts.Kind == "" {
		return nil
	}
	ts.Source = "auto"
	ts.Reason = strings.TrimSpace(reason)
	promote, err := s.shouldTurboPromote(taskID, ts)
	if err != nil {
		return err
	}
	if promote {
		ts.ApprovedByOperator = true
		ts.Expanded = false
		if ts.Kind == "ip" {
			if promoted, err := promoteSingleHostIP(s.execer(), taskID, ts.Net, ts.Port, DecidedByTurbo); err != nil {
				return err
			} else if promoted {
				return nil
			}
		}
	}
	return s.upsertTaskScope(ts)
}

// AddOperatorScope records an operator-approved task_scope row from an
// authenticated operator API/UI path. This is the ONLY scope-addition helper
// that sets approved_by_operator=true (in addition to TaskCreateOptions.CompanyIDs
// at task creation). AddAgentScope and AddAutoScope always leave it false.
// The task_scope row and a company grant's egress snapshot commit together.
func (s *AssetStore) AddOperatorScope(taskID int64, kind, value, reason string) (TaskScope, error) {
	return s.AddOperatorScopeWithPort(taskID, kind, value, 0, reason)
}

// AddOperatorScopeWithPort is AddOperatorScope with an optional explicit port
// restriction (0 = all ports or use inline value:port; 1..65535 = exact port).
func (s *AssetStore) AddOperatorScopeWithPort(taskID int64, kind, value string, port int, reason string) (TaskScope, error) {
	if s.tx != nil {
		if err := lockTaskRowForScopeWrite(s.tx, taskID); err != nil {
			return TaskScope{TaskID: taskID, Kind: kind, Port: port, Source: "manual", Reason: reason, ApprovedByOperator: true}, err
		}
		return s.addScopeInternal(taskID, kind, value, port, reason, "manual", true, false)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return TaskScope{TaskID: taskID, Kind: kind, Port: port, Source: "manual", Reason: reason, ApprovedByOperator: true}, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskRowForScopeWrite(tx, taskID); err != nil {
		return TaskScope{TaskID: taskID, Kind: kind, Port: port, Source: "manual", Reason: reason, ApprovedByOperator: true}, err
	}
	scoped := &AssetStore{db: s.db, company: s.company, tx: tx}
	ts, err := scoped.addScopeInternal(taskID, kind, value, port, reason, "manual", true, false)
	if err != nil {
		return ts, err
	}
	return ts, tx.Commit()
}

// lockTaskRowForScopeWrite takes the tasks row FOR KEY SHARE before an operator
// scope write locks any task_scope row. The write needs that row lock anyway
// (the foreign keys of task_scope and task_scope_egress take it), and taking it
// first keeps the order every other path uses: tasks row, then the per-task
// decision lock, then task_scope rows. Otherwise an approval holding a scope
// row could wait for a retarget or Turbo switch holding the tasks row, which
// waits for a deletion holding the decision lock, which waits for that row.
func lockTaskRowForScopeWrite(tx *sql.Tx, taskID int64) error {
	_, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR KEY SHARE`, taskID)
	return err
}

// AddAgentScope parses a (kind,value) pair and records it as task scope. On
// non-Turbo tasks approved_by_operator is ALWAYS false (coverage-only); on a
// Turbo task rows that pass hard-deny and asset block checks are promoted to
// approved_by_operator=true with source='turbo' so workers are not blocked by
// egress 403s. Call AddOperatorScope from operator API/UI handlers when
// granting operator-approved scope. The Turbo check and the write share one
// transaction, so an operator deleting the covering grant meanwhile is either
// seen by the check or waits for the write to commit.
func (s *AssetStore) AddAgentScope(taskID int64, kind, value, reason, source string) (TaskScope, error) {
	return s.AddAgentScopeWithPort(taskID, kind, value, 0, reason, source)
}

// AddAgentScopeWithPort is AddAgentScope with an optional explicit port restriction.
func (s *AssetStore) AddAgentScopeWithPort(taskID int64, kind, value string, port int, reason, source string) (TaskScope, error) {
	if taskID > 0 && s.tx == nil && s.db != nil {
		tx, err := s.db.Begin()
		if err != nil {
			return TaskScope{TaskID: taskID, Kind: kind, Port: port, Source: source, Reason: reason}, err
		}
		defer tx.Rollback() //nolint:errcheck
		scoped := &AssetStore{db: s.db, company: s.company, tx: tx}
		ts, err := scoped.addScopeInternal(taskID, kind, value, port, reason, source, false, true)
		if err != nil {
			return ts, err
		}
		return ts, tx.Commit()
	}
	return s.addScopeInternal(taskID, kind, value, port, reason, source, false, true)
}

func (s *AssetStore) lookupTaskScope(ts TaskScope, forUpdate bool) (found bool, source string, approved, expanded bool, err error) {
	var companyID int64
	if ts.CompanyID != nil {
		companyID = *ts.CompanyID
	}
	q := `SELECT source, approved_by_operator, COALESCE(expanded, false)
FROM task_scope
WHERE task_id=$1
  AND kind=$2
  AND COALESCE(domain,'')=$3
  AND COALESCE(net::text,'')=COALESCE(NULLIF($4,'')::cidr::text,'')
  AND COALESCE(company_id,0)=$5
  AND COALESCE(value,'')=$6
  AND port=$7`
	if forUpdate && s.tx != nil {
		q += ` FOR UPDATE`
	}
	err = s.scopeQuerier().QueryRow(q, ts.TaskID, ts.Kind, ts.Domain, ts.Net, companyID, ts.Value, ts.Port).Scan(&source, &approved, &expanded)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", false, false, nil
	}
	if err != nil {
		return false, "", false, false, err
	}
	return true, source, approved, expanded, nil
}

func (s *AssetStore) addScopeInternal(taskID int64, kind, value string, explicitPort int, reason, source string, approvedByOperator, allowTurbo bool) (TaskScope, error) {
	if source == "" {
		source = "agent"
	}
	ts := TaskScope{TaskID: taskID, Kind: kind, Source: source, Reason: reason, ApprovedByOperator: approvedByOperator}
	if taskID <= 0 {
		return ts, fmt.Errorf("task_id is required")
	}
	if explicitPort < 0 || explicitPort > 65535 {
		return ts, fmt.Errorf("invalid port %d: must be between 0 and 65535", explicitPort)
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return ts, fmt.Errorf("value must not be empty")
	}
	var parsedPort int
	switch kind {
	case "company":
		if explicitPort > 0 {
			return ts, fmt.Errorf("port is only supported for host, IP, and CIDR scope entries")
		}
		if s.company == nil {
			return ts, fmt.Errorf("company store is not enabled")
		}
		var comp *Company
		var err error
		if id, e := strconv.ParseInt(value, 10, 64); e == nil {
			comp, err = s.company.GetCompany(id)
		} else {
			comp, err = s.company.GetCompanyByName(value)
		}
		if err != nil {
			return ts, err
		}
		if comp == nil {
			return ts, fmt.Errorf("company does not exist: %s (confirm with list_companies first, or create the company)", value)
		}
		ts.CompanyID = &comp.ID
	case "root_domain", "subdomain", "exact_host":
		d, p, err := parseTaskScopeDomain(kind, value)
		if err != nil {
			return ts, err
		}
		ts.Domain = d
		parsedPort = p
		if kind == "exact_host" {
			ts.Kind = "exact_host"
		}
	case "ip", "cidr":
		normKind, normNet, p, err := parseTaskScopeIPCIDRPort(ts.Kind, value)
		if err != nil {
			return ts, err
		}
		// Store the canonical masked network, not the value as typed: the cidr
		// cast rejects host bits right of the mask (192.168.1.10/24), and
		// ParseScopeLine enforces the shared /16 (IPv4) / /32 (IPv6) breadth
		// guardrails.
		ts.Net = normNet
		parsedPort = p
		// Classify by prefix length, not by the presence of "/": a single-host
		// prefix (/32 or /128) is kind "ip", anything wider is "cidr". The agent
		// path stores a single host as kind "ip" (ipToHostCIDR always adds /32),
		// so an operator approving that same host (which arrives here as
		// "147.0.0.1/32" and would otherwise be misclassified as "cidr") must
		// land on the same kind, or the upsert's ON CONFLICT (which keys on kind)
		// inserts a duplicate instead of promoting the pending row, and the
		// scope-approval banner never clears.
		ts.Kind = normKind
	case "icp", "keyword":
		if explicitPort > 0 {
			return ts, fmt.Errorf("port is only supported for host, IP, and CIDR scope entries")
		}
		parsed, err := ParseScopeInput(ScopeInput{Kind: kind, Value: value})
		if err != nil {
			return ts, err
		}
		ts.Value = parsed.Value
	case "app":
		if explicitPort > 0 {
			return ts, fmt.Errorf("port is only supported for host, IP, and CIDR scope entries")
		}
		pkg, err := NormalizeAndroidPackage(value)
		if err != nil {
			return ts, err
		}
		ts.Value = pkg
	default:
		return ts, fmt.Errorf("unsupported kind: %s (company/root_domain/subdomain/exact_host/ip/cidr/icp/keyword/app)", kind)
	}
	if parsedPort > 0 && explicitPort > 0 && parsedPort != explicitPort {
		return ts, fmt.Errorf("conflicting port: value specifies port %d but port field specifies %d", parsedPort, explicitPort)
	}
	if parsedPort > 0 {
		ts.Port = parsedPort
	} else {
		ts.Port = explicitPort
	}
	operatorApproved := approvedByOperator
	if operatorApproved {
		// Read before the write: afterwards the request row is approved too.
		rows, err := s.ListTaskScope(taskID)
		if err != nil {
			return ts, err
		}
		for _, r := range rows {
			if r.Source == "agent" && !r.ApprovedByOperator &&
				(scopeRowCovers(ts, r) || (r.Kind == ts.Kind && r.Domain != "" && r.Domain == ts.Domain && scopePortCovers(ts.Port, r.Port))) {
				ts.ApprovedRequest = true
				break
			}
		}
	}
	turboPromoted := false
	promote := false
	if !approvedByOperator && allowTurbo {
		var err error
		if promote, err = s.shouldTurboPromote(taskID, ts); err != nil {
			return ts, err
		}
	}
	if promote {
		approvedByOperator = true
		turboPromoted = true
		ts.ApprovedByOperator = true
		ts.Source = DecidedByTurbo
		ts.Expanded = false
	}
	if source == "agent" && !ts.ApprovedByOperator {
		expanded, err := s.scopeExpansionTolerant(taskID, ts)
		if err != nil {
			return ts, err
		}
		ts.Expanded = expanded
	}
	if approvedByOperator && ts.Kind == "ip" {
		// A host row written before single-host prefixes were normalized is
		// stored as kind "cidr" with a /32 or /128 mask. The upsert conflict
		// key includes kind, so approving the bare host as "ip" would insert a
		// twin and leave the old row unapproved: the scope banner would keep
		// asking for the same host after every refresh (#1268). Drop a legacy
		// cidr twin when an ip row already exists, and normalize the row that
		// remains so later lookups see one approved single-host grant.
		promoted, err := promoteSingleHostIP(s.execer(), taskID, ts.Net, ts.Port, ts.Source)
		if err != nil {
			return ts, err
		}
		if promoted {
			ts.Kind = "ip"
			if turboPromoted {
				if found, persistedSrc, persistedApproved, persistedExpanded, err := s.lookupTaskScope(ts, false); err != nil {
					return ts, err
				} else if found {
					ts.Source = persistedSrc
					ts.ApprovedByOperator = persistedApproved
					ts.Expanded = persistedExpanded
				}
			}
			return ts, nil
		}
	}
	shouldSnapshotCompany := operatorApproved && ts.Kind == "company" && ts.CompanyID != nil
	if turboPromoted && ts.Kind == "company" && ts.CompanyID != nil {
		found, _, existingApproved, _, err := s.lookupTaskScope(ts, true)
		if err != nil {
			return ts, err
		}
		// Only snapshot when creating or newly promoting an eligible company link;
		// do not refresh/expand an already-approved grant when the agent repeats it.
		shouldSnapshotCompany = !found || !existingApproved
	}
	wrote, err := s.upsertTaskScopeResult(ts)
	if err != nil {
		return ts, err
	}
	// Read the row back after a Turbo write, and when the write changed nothing:
	// a repeat of an entry that is already stored reports its stored state
	// (for one Turbo approved earlier, source turbo and approved), not the
	// pending state of the insert that conflicted.
	if turboPromoted || !wrote {
		if found, persistedSrc, persistedApproved, persistedExpanded, err := s.lookupTaskScope(ts, false); err != nil {
			return ts, err
		} else if found {
			ts.Source = persistedSrc
			ts.ApprovedByOperator = persistedApproved
			ts.Expanded = persistedExpanded
		}
	}
	if shouldSnapshotCompany {
		// Freeze the inventory this approval covers. The sandbox proxy reads the
		// snapshot, so a later agent write to company_scope cannot widen it.
		// Re-approving the same company via operator action refreshes the snapshot.
		var ex egressExecer = s.db
		if s.tx != nil {
			ex = s.tx
		}
		if err := snapshotCompanyEgress(ex, taskID, []int64{*ts.CompanyID}); err != nil {
			return ts, fmt.Errorf("record company egress snapshot: %w", err)
		}
	}
	return ts, nil
}

// scopeExpansionTolerant classifies candidate with isScopeExpansion. When the
// declared scope cannot be read, coverage is unknown and the addition is
// recorded as an expansion rather than as in-scope. Inside a transaction the
// read runs under a savepoint, so its failure does not abort the write that
// follows. The returned error is only for a failed savepoint statement.
func (s *AssetStore) scopeExpansionTolerant(taskID int64, candidate TaskScope) (bool, error) {
	if s.tx == nil {
		expanded, err := s.isScopeExpansion(taskID, candidate)
		if err != nil {
			return true, nil
		}
		return expanded, nil
	}
	if _, err := s.tx.Exec(`SAVEPOINT scope_expansion_read`); err != nil {
		return true, err
	}
	expanded, err := s.isScopeExpansion(taskID, candidate)
	if err != nil {
		if _, rbErr := s.tx.Exec(`ROLLBACK TO SAVEPOINT scope_expansion_read`); rbErr != nil {
			return true, rbErr
		}
		expanded = true
	}
	if _, err := s.tx.Exec(`RELEASE SAVEPOINT scope_expansion_read`); err != nil {
		return true, err
	}
	return expanded, nil
}

// isScopeExpansion reports whether adding candidate widens an already-declared
// task scope. It reads through the store's transaction when there is one, so a
// scope write never waits for a second pool connection while holding its own. When the task has no declared scope yet (initial goal registration)
// it returns false. When covered by an existing declared root_domain, company,
// cidr/ip, or exact entry it returns false; otherwise true.
func (s *AssetStore) isScopeExpansion(taskID int64, candidate TaskScope) (bool, error) {
	existing, err := s.ListTaskScope(taskID)
	if err != nil {
		return false, err
	}
	var declared []TaskScope
	for _, r := range existing {
		if r.Source != "auto" {
			declared = append(declared, r)
		}
	}
	if len(declared) == 0 {
		return false, nil
	}
	for _, r := range declared {
		if scopeRowCovers(r, candidate) {
			return false, nil
		}
	}
	// Also check if candidate's domain is owned by an already-declared company scope.
	if candidate.Domain != "" && s.company != nil {
		for _, r := range declared {
			if r.Kind == "company" && r.CompanyID != nil && *r.CompanyID > 0 {
				var matched int
				err := s.scopeQuerier().QueryRow(
					`SELECT 1 FROM company_scope WHERE company_id=$1 AND kind='domain' AND ($2 = domain OR right($2, length(domain)+1) = '.' || domain) LIMIT 1`,
					*r.CompanyID, candidate.Domain,
				).Scan(&matched)
				if err == nil && matched == 1 {
					return false, nil
				}
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					// Report it: inside a transaction the failed query has
					// aborted it, and scopeExpansionTolerant must roll back.
					return true, err
				}
			}
		}
	}
	return true, nil
}

// scopePortCovers reports whether an existing scope row's port restriction
// covers candidate's port: port 0 (all ports) covers any port, while a
// non-zero port covers only that exact port (never port 0 or another port).
func scopePortCovers(existingPort, candPort int) bool {
	return existingPort == 0 || existingPort == candPort
}

func scopeRowCovers(existing, cand TaskScope) bool {
	switch cand.Kind {
	case "root_domain", "subdomain":
		if existing.Domain == "" || cand.Domain == "" || !scopePortCovers(existing.Port, cand.Port) {
			return false
		}
		if existing.Kind == "root_domain" {
			return cand.Domain == existing.Domain || strings.HasSuffix(cand.Domain, "."+existing.Domain)
		}
		if existing.Kind == "subdomain" {
			return cand.Domain == existing.Domain
		}
	case "exact_host":
		eDom := strings.TrimRight(strings.ToLower(strings.TrimSpace(existing.Domain)), ".")
		cDom := strings.TrimRight(strings.ToLower(strings.TrimSpace(cand.Domain)), ".")
		if eDom == "" || cDom == "" || !scopePortCovers(existing.Port, cand.Port) {
			return false
		}
		if existing.Kind == "root_domain" {
			return cDom == eDom || strings.HasSuffix(cDom, "."+eDom)
		}
		if existing.Kind == "subdomain" || existing.Kind == "exact_host" {
			return cDom == eDom
		}
	case "ip", "cidr":
		if existing.Net == "" || cand.Net == "" || !scopePortCovers(existing.Port, cand.Port) {
			return false
		}
		_, eNet, eErr := net.ParseCIDR(existing.Net)
		cIP, cNet, cErr := net.ParseCIDR(cand.Net)
		if eErr != nil || cErr != nil {
			return false
		}
		eOnes, eBits := eNet.Mask.Size()
		cOnes, cBits := cNet.Mask.Size()
		return eBits == cBits && eOnes <= cOnes && eNet.Contains(cIP)
	case "company":
		return existing.Kind == "company" && existing.CompanyID != nil && cand.CompanyID != nil && *existing.CompanyID == *cand.CompanyID
	case "icp", "keyword", "app":
		return existing.Kind == cand.Kind && strings.EqualFold(existing.Value, cand.Value)
	}
	return false
}

// DeleteTaskScope removes a single scope row by id, scoped to the given task.
// Returns whether a row was actually deleted. Deleting a company grant also
// drops its materialized task_scope_egress entries: leaving them would keep the
// task's egress proxy open after the operator revoked the company.
func (s *AssetStore) DeleteTaskScope(taskID, scopeID int64) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	// A Turbo decision that read this row as a grant commits first.
	if err := lockTaskScopeDecisions(context.Background(), tx, taskID); err != nil {
		return false, err
	}
	var kind string
	var companyID sql.NullInt64
	err = tx.QueryRow(`DELETE FROM task_scope WHERE id=$1 AND task_id=$2 RETURNING kind, company_id`, scopeID, taskID).
		Scan(&kind, &companyID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if kind == "company" && companyID.Valid {
		if _, err := tx.Exec(`DELETE FROM task_scope_egress WHERE task_id=$1 AND company_id=$2`, taskID, companyID.Int64); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// ListTaskScope returns all scope rows for a task.
func (s *AssetStore) ListTaskScope(taskID int64) ([]TaskScope, error) {
	rows, err := s.scopeQuerier().Query(`
SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), COALESCE(ts.port,0), ts.source, COALESCE(ts.reason,''), COALESCE(ts.expanded,false),
       COALESCE(ts.approved_by_operator,false)
FROM task_scope ts
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 ORDER BY ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var t TaskScope
		var cid int64
		if err := rows.Scan(&t.ID, &t.Kind, &cid, &t.CompanyName, &t.Domain, &t.Net, &t.Value, &t.Port, &t.Source, &t.Reason, &t.Expanded, &t.ApprovedByOperator); err != nil {
			return nil, err
		}
		t.TaskID = taskID
		if cid > 0 {
			t.CompanyID = &cid
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CoverageAsset is one in-scope asset (used for the untested backlog sample).
type CoverageAsset struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// CoverageByType is per-asset-type coverage: total in scope vs tested.
type CoverageByType struct {
	Type   string `json:"type"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// Coverage is a task's rough asset test coverage — a reference figure for the agent,
// NOT a precise metric. Denominator = assets matching a declared task_scope row or an
// auto row under a declared domain or IP root (declaredScopeFilter); Tested = those anchored to at
// least one fact node in the exploration.
type Coverage struct {
	Enabled     bool             `json:"enabled"`     // whether the asset coverage feature is on; when false the other fields are zero
	ScopeRows   int              `json:"scope_rows"`  // 0 → scope not anchored
	Denominator int              `json:"denominator"` // number of assets in scope
	Tested      int              `json:"tested"`      // tested (approximate)
	Pct         *float64         `json:"pct"`         // coverage; null when the denominator is 0
	ByType      []CoverageByType `json:"by_type"`     // total/tested per asset type
	// Coverage ledger (entries, gaps, unexamined, findings_by_class, completeness),
	// flattened into the same document; nil when the feature is off.
	*CoverageLedger
	Frontier *CoverageFrontierReport `json:"frontier,omitempty"`
}

// CoverageEnabled reports whether a task has the asset-coverage feature turned on
// (tasks.coverage_enabled). A missing row stays enabled, which is the historical
// default for unknown and legacy tasks. taskID<=0 stays enabled. A query error is
// returned with enabled=true so a database blip does not turn the feature off.
func (s *AssetStore) CoverageEnabled(taskID int64) (bool, error) {
	if taskID <= 0 {
		return true, nil
	}
	var enabled bool
	err := s.db.QueryRow(`SELECT COALESCE(coverage_enabled,true) FROM tasks WHERE id=$1`, taskID).Scan(&enabled)
	if err == sql.ErrNoRows {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	return enabled, nil
}

// declaredScopeFilter keeps a task_scope row ts in the coverage match only when it is
// declared (source<>'auto': goal targets registered through add_task_scope, or manual
// scope) or when it is an auto row under a domain or IP root the same task declared:
// the same or a deeper domain of a declared root_domain/subdomain, or a net inside a
// declared ip/cidr. A declared company, icp or keyword row is not a root here. Auto
// rows come from target-derived content (insert_assets, intent asset_ids), so
// anything else stays out of the coverage denominator and list_untested_assets.
const declaredScopeFilter = `(ts.source <> 'auto' OR EXISTS (
    SELECT 1 FROM task_scope d
    WHERE d.task_id = ts.task_id AND d.source <> 'auto'
      AND (d.port = 0 OR d.port = ts.port)
      AND (
         (d.kind IN ('root_domain','subdomain') AND ts.domain IS NOT NULL
          AND (ts.domain = d.domain OR right(ts.domain, length(d.domain)+1) = '.' || d.domain))
      OR (d.kind = 'exact_host' AND ts.kind = 'exact_host'
          AND rtrim(lower(btrim(ts.domain)), '.') <> ''
          AND rtrim(lower(btrim(ts.domain)), '.') = rtrim(lower(btrim(d.domain)), '.'))
      OR (d.kind IN ('ip','cidr') AND ts.net IS NOT NULL AND ts.net <<= d.net)
    )
  ))`

// Keep the owner with each match so both coverage queries can apply their
// company boundary to the entire union, including overlapping scope kinds.
// An asset that only AutoAR knows is left out until a node of a hunt is about it.
const coverageScopeMatches = `
scope_all AS (
  SELECT a.id, a.company_id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM scope_rows ts JOIN assets a ON a.company_id = ts.company_id
  WHERE ts.kind='company'
  UNION
  SELECT a.id, a.company_id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM scope_rows ts JOIN assets a ON a.root_domain = ts.domain
  WHERE ts.kind='root_domain' AND ` + assetMatchesScopePortTS + `
  UNION
  SELECT a.id, a.company_id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM scope_rows ts JOIN assets a ON a.domain = ts.domain
  WHERE ts.kind='subdomain' AND ` + assetMatchesScopePortTS + `
  UNION
  SELECT a.id, a.company_id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM scope_rows ts JOIN assets a
    ON ` + normAssetDomain + ` <> ''
   AND ` + normAssetDomain + ` = rtrim(lower(btrim(ts.domain)), '.')
  WHERE ts.kind='exact_host' AND ` + assetMatchesScopePortTS + `
  UNION
  SELECT a.id, a.company_id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  ` + contextIPMatch + `
  UNION
  SELECT a.id, a.company_id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  ` + contextICPMatch + `
),
scope_matches AS (
  SELECT m.* FROM scope_all m WHERE NOT EXISTS (SELECT 1 FROM assets a WHERE a.id=m.id AND ` + onlyAutoARKnows + `
    AND NOT EXISTS (SELECT 1 FROM exploration_anchors x WHERE x.asset_id=a.id))
)`

// task_scope→assets match predicate, reused by the count / by-type / untested queries. $1=taskID.
const covTargetCTE = `
context_tasks AS (
  SELECT t.id AS task_id
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=$1
),
` + contextDomainRowsDeclaredCTE + `,
scope_rows AS (
  SELECT ts.*
  FROM task_scope ts
  WHERE ts.task_id = $1 AND ` + declaredScopeFilter + `
),
` + coverageScopeMatches + `,
target AS (
  SELECT a.id, a.type, a.label
  FROM scope_matches a
  WHERE NOT EXISTS (SELECT 1 FROM task_scope tc
                    WHERE tc.task_id=$1 AND tc.kind='company' AND tc.company_id IS NOT NULL AND tc.approved_by_operator=true)
     OR a.company_id IS NULL
     OR a.company_id IN (SELECT tc.company_id FROM task_scope tc
                         WHERE tc.task_id=$1 AND tc.kind='company' AND tc.company_id IS NOT NULL AND tc.approved_by_operator=true)
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = $2 AND en.kind = 'fact'
)`

// TaskCoverage computes rough per-type coverage for a task. taskID indexes
// task_scope + assets; expID indexes the fact anchors. Reference figure only.
func (s *AssetStore) TaskCoverage(taskID, expID int64) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	_ = s.db.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&cov.ScopeRows)
	return s.readCoverage(cov, `WITH `+covTargetCTE+`
SELECT t.type, count(*) AS total,
       count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) AS tested
FROM target t GROUP BY t.type ORDER BY t.type`, taskID, expID)
}

func (s *AssetStore) readCoverage(cov *Coverage, query string, args ...any) (*Coverage, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var bt CoverageByType
		if err := rows.Scan(&bt.Type, &bt.Total, &bt.Tested); err != nil {
			return nil, err
		}
		cov.ByType = append(cov.ByType, bt)
		cov.Denominator += bt.Total
		cov.Tested += bt.Tested
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cov.Denominator > 0 {
		p := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &p
	}
	return cov, nil
}

// ---------------------------------------------------------------------------
// Coverage graph — a force-directed view of a task's in-scope assets.
// ---------------------------------------------------------------------------

// CoverageGraphNode is one node of the asset coverage graph. Node identity is a
// string key: an asset row is "a:<id>", a company is "c:<id>", and a root domain
// with no asset row of its own is the synthetic "r:<domain>". Out-of-scope
// connector nodes (roots pulled in only to link subdomains, and the companies
// above them) carry InScope=false and are rendered gray.
type CoverageGraphNode struct {
	Key         string `json:"key"`
	Kind        string `json:"kind"` // company|root_domain|subdomain|ip|service|app|endpoint
	Label       string `json:"label"`
	Tested      bool   `json:"tested"`
	InScope     bool   `json:"in_scope"`
	AssetID     int64  `json:"asset_id,omitempty"` // 0 for company / synthetic root
	CompanyID   int64  `json:"company_id,omitempty"`
	Domain      string `json:"domain,omitempty"`
	RootDomain  string `json:"root_domain,omitempty"`
	IP          string `json:"ip,omitempty"`
	URL         string `json:"url,omitempty"`
	Port        int    `json:"port,omitempty"`
	ServiceType string `json:"service_type,omitempty"`
	AppName     string `json:"app_name,omitempty"`
	PageTitle   string `json:"page_title,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
}

// CoverageGraphEdge is a child→parent containment link (endpoint→service→
// subdomain/ip→root_domain→company, app→company).
type CoverageGraphEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// CoverageGraphData is the whole graph for one task.
type CoverageGraphData struct {
	Nodes []CoverageGraphNode `json:"nodes"`
	Edges []CoverageGraphEdge `json:"edges"`
}

func assetKey(id int64) string   { return "a:" + strconv.FormatInt(id, 10) }
func companyKey(id int64) string { return "c:" + strconv.FormatInt(id, 10) }

// hostPortOf returns the (host, port) a service / endpoint node hangs off — the
// domain if set, otherwise the URL host, otherwise the IP. A missing port comes
// from the URL, also when the domain is set.
func hostPortOf(n *CoverageGraphNode) (string, int) {
	host, port := n.Domain, n.Port
	if n.URL != "" && (host == "" || port == 0) {
		h, p, _ := parseURL(normalizeURL(n.URL))
		if host == "" {
			host = h
		}
		if port == 0 {
			port = p
		}
	}
	if host == "" {
		host = n.IP
	}
	return host, port
}

// servicePort returns the port of the service that an endpoint belongs to. A ws or
// wss URL without a port is stored without one, because defaultPort knows only http
// and https, but its endpoint belongs to port 80 or 443. hostPortOf does not add
// that port, because it is used for services too: a wss service would then take
// endpoints of the https service.
func servicePort(n *CoverageGraphNode) int {
	_, port := hostPortOf(n)
	if port == 0 {
		switch _, _, scheme := parseURL(normalizeURL(n.URL)); scheme {
		case "WS":
			return 80
		case "WSS":
			return 443
		}
	}
	return port
}

// BuildCoverageGraph assembles the full coverage graph for a task and its direct
// read-only sources: every in-scope asset plus connector root domains/companies,
// with current-or-source fact anchors reflected in Tested. The legacy expID
// argument is retained for API compatibility; the task registry is authoritative.
func (s *AssetStore) BuildCoverageGraph(taskID, _ int64) (*CoverageGraphData, error) {
	g := &CoverageGraphData{Nodes: []CoverageGraphNode{}, Edges: []CoverageGraphEdge{}}
	if taskID <= 0 {
		return g, nil
	}
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,''), COALESCE(a.page_title,''), COALESCE(a.status_code,0),
       (a.id IN (SELECT asset_id FROM tested)) AS tested
FROM assets a JOIN target t ON t.id = a.id
ORDER BY a.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byKey := map[string]*CoverageGraphNode{}
	rootByDomain := map[string]string{} // root domain → node key
	subByDomain := map[string]string{}  // subdomain    → node key
	ipByAddr := map[string]string{}     // ip literal   → node key
	svcByHostPort := map[string]string{}
	svcByHost := map[string]string{}
	companyIDs := map[int64]bool{} // referenced company ids (need a node)

	add := func(n CoverageGraphNode) *CoverageGraphNode {
		if _, ok := byKey[n.Key]; ok {
			return byKey[n.Key]
		}
		g.Nodes = append(g.Nodes, n)
		p := &g.Nodes[len(g.Nodes)-1]
		byKey[n.Key] = p
		return p
	}

	for rows.Next() {
		var n CoverageGraphNode
		var companyID int64
		if err := rows.Scan(&n.AssetID, &n.Kind, &companyID,
			&n.Domain, &n.RootDomain, &n.IP, &n.URL, &n.Port, &n.ServiceType,
			&n.AppName, &n.PageTitle, &n.StatusCode, &n.Tested); err != nil {
			return nil, err
		}
		n.Key = assetKey(n.AssetID)
		n.CompanyID = companyID
		n.InScope = true
		n.Label = coverageNodeLabel(&n)
		p := add(n)
		switch n.Kind {
		case "root_domain":
			if n.Domain != "" {
				rootByDomain[n.Domain] = p.Key
			}
		case "subdomain":
			if n.Domain != "" {
				subByDomain[n.Domain] = p.Key
			}
		case "ip":
			if n.IP != "" {
				ipByAddr[n.IP] = p.Key
			}
		case "service":
			host, port := hostPortOf(p)
			if host != "" {
				svcByHost[host] = p.Key
				svcByHostPort[host+"|"+strconv.Itoa(port)] = p.Key
			}
		}
		if companyID > 0 {
			companyIDs[companyID] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Connector root domains: any subdomain whose root domain is not itself an
	// in-scope node. Pull the real asset row if one exists (so the drawer shows
	// real detail), else synthesize a bare "r:<domain>" placeholder. Both gray.
	missingRoots := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind == "subdomain" && n.RootDomain != "" {
			if _, ok := rootByDomain[n.RootDomain]; !ok {
				missingRoots[n.RootDomain] = true
			}
		}
	}
	// One query for every missing root instead of one per root.
	roots := make([]string, 0, len(missingRoots))
	for root := range missingRoots {
		roots = append(roots, root)
	}
	sort.Strings(roots)
	type rootRow struct{ id, companyID int64 }
	rootRows := map[string]rootRow{}
	if len(roots) > 0 {
		rrows, err := s.db.Query(`SELECT domain, id, COALESCE(company_id,0) FROM assets
WHERE type='root_domain' AND domain=ANY($1::text[]) ORDER BY id`, roots)
		if err != nil {
			return nil, err
		}
		for rrows.Next() {
			var domain string
			var r rootRow
			if err := rrows.Scan(&domain, &r.id, &r.companyID); err != nil {
				rrows.Close()
				return nil, err
			}
			if _, ok := rootRows[domain]; !ok {
				rootRows[domain] = r
			}
		}
		err = rrows.Err()
		rrows.Close()
		if err != nil {
			return nil, err
		}
	}
	for _, root := range roots {
		var node CoverageGraphNode
		if r, ok := rootRows[root]; ok && r.id > 0 {
			node = CoverageGraphNode{Key: assetKey(r.id), Kind: "root_domain", AssetID: r.id,
				CompanyID: r.companyID, Domain: root, Label: root}
			if r.companyID > 0 {
				companyIDs[r.companyID] = true
			}
		} else {
			node = CoverageGraphNode{Key: "r:" + root, Kind: "root_domain", Domain: root, Label: root}
		}
		add(node)
		rootByDomain[root] = node.Key
	}

	// Company nodes for every referenced company id — always gray context. One
	// query for all of them; an id with no company row gets no node.
	ids := make([]int64, 0, len(companyIDs))
	for id := range companyIDs {
		if _, ok := byKey[companyKey(id)]; !ok {
			ids = append(ids, id)
		}
	}
	if len(ids) > 0 {
		crows, err := s.db.Query(`SELECT id, name FROM companies WHERE id=ANY($1::bigint[]) ORDER BY id`, ids)
		if err != nil {
			return nil, err
		}
		for crows.Next() {
			var id int64
			var name string
			if err := crows.Scan(&id, &name); err != nil {
				crows.Close()
				return nil, err
			}
			add(CoverageGraphNode{Key: companyKey(id), Kind: "company", CompanyID: id,
				Label: name, AssetID: 0})
		}
		err = crows.Err()
		crows.Close()
		if err != nil {
			return nil, err
		}
	}

	// Derived containment edges (only when the parent node exists).
	link := func(childKey, parentKey string) {
		if parentKey == "" || parentKey == childKey {
			return
		}
		if _, ok := byKey[parentKey]; !ok {
			return
		}
		g.Edges = append(g.Edges, CoverageGraphEdge{Src: childKey, Dst: parentKey})
	}
	firstOf := func(keys ...string) string {
		for _, k := range keys {
			if k != "" {
				if _, ok := byKey[k]; ok {
					return k
				}
			}
		}
		return ""
	}
	for i := range g.Nodes {
		n := &g.Nodes[i]
		switch n.Kind {
		case "subdomain":
			link(n.Key, rootByDomain[n.RootDomain])
		case "root_domain", "app", "ip":
			if n.CompanyID > 0 {
				link(n.Key, companyKey(n.CompanyID))
			}
		case "service":
			link(n.Key, firstOf(subByDomain[n.Domain], ipByAddr[n.IP], rootByDomain[n.RootDomain]))
		case "endpoint":
			host, port := hostPortOf(n)
			parent := firstOf(
				svcByHostPort[host+"|"+strconv.Itoa(port)],
				svcByHostPort[host+"|"+strconv.Itoa(servicePort(n))], svcByHost[host],
				subByDomain[host], subByDomain[n.Domain], ipByAddr[host], ipByAddr[n.IP],
				rootByDomain[n.RootDomain])
			link(n.Key, parent)
		}
	}
	return g, nil
}

// coverageNodeLabel picks the human label for a coverage-graph node.
func coverageNodeLabel(n *CoverageGraphNode) string {
	switch n.Kind {
	case "endpoint", "service":
		if n.URL != "" {
			return n.URL
		}
	case "app":
		if n.AppName != "" {
			return n.AppName
		}
	}
	for _, v := range []string{n.URL, n.Domain, n.IP, n.AppName, n.RootDomain} {
		if v != "" {
			return v
		}
	}
	return n.Key
}

// ListUntestedAssets returns a task's in-scope, not-yet-tested assets, optionally
// filtered by asset type, paginated. Returns the page + the total count. limit<=0 → 10.
func (s *AssetStore) ListUntestedAssets(taskID, expID int64, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	args := []any{taskID, expID}
	if typ != "" {
		typeFilter = " AND t.type = $3"
		args = append(args, typ)
	}
	var total int
	_ = s.db.QueryRow(`WITH `+covTargetCTE+`
SELECT count(*) FROM target t WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total)
	pageArgs := append(append([]any{}, args...), limit, offset)
	limPos := strconv.Itoa(len(args) + 1)
	offPos := strconv.Itoa(len(args) + 2)
	out, err := queryList(s.db, scanCoverageAsset, `WITH `+covTargetCTE+`
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY t.id LIMIT $`+limPos+` OFFSET $`+offPos, pageArgs...)
	return out, total, err
}

func scanCoverageAsset(rows *sql.Rows) (CoverageAsset, error) {
	var a CoverageAsset
	err := rows.Scan(&a.ID, &a.Type, &a.Label)
	return a, err
}

// NormalizeAndroidPackage validates and folds an Android application package id
// used by task_scope kind='app' (for example com.example.lab). Package ids are
// lower-case dot-separated identifiers; the app scope row is a coverage root for
// APK surface candidates, never an egress grant.
func NormalizeAndroidPackage(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" || len(p) > 200 || strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".") || strings.Contains(p, "..") {
		return "", fmt.Errorf("invalid Android package id: %q", raw)
	}
	parts := strings.Split(p, ".")
	if len(parts) < 2 {
		return "", fmt.Errorf("invalid Android package id %q: expected at least two dot-separated segments", raw)
	}
	for _, part := range parts {
		if part == "" {
			return "", fmt.Errorf("invalid Android package id: %q", raw)
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			alpha := (c >= 'a' && c <= 'z') || c == '_'
			digit := c >= '0' && c <= '9'
			if i == 0 && !alpha {
				return "", fmt.Errorf("invalid Android package id %q: each segment must start with a letter or underscore", raw)
			}
			if !alpha && !digit {
				return "", fmt.Errorf("invalid Android package id: %q", raw)
			}
		}
	}
	return p, nil
}

// AppInDeclaredScope reports whether the task has a declared (non-auto) app
// scope row for the Android package. Auto rows never declare an app root.
func (s *AssetStore) AppInDeclaredScope(taskID int64, pkg string) (bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return false, nil
	}
	p, err := NormalizeAndroidPackage(pkg)
	if err != nil {
		return false, err
	}
	var ok bool
	err = s.db.QueryRow(`SELECT EXISTS (
  SELECT 1 FROM task_scope
  WHERE task_id=$1 AND kind='app' AND source <> 'auto' AND value=$2
)`, taskID, p).Scan(&ok)
	return ok, err
}

// HostInDeclaredScope reports whether host (a hostname or an IP literal) is
// covered by a declared (non-auto) domain or IP root of the task. Company, ICP,
// keyword and app rows do not cover hosts by themselves; auto rows never declare
// a root.
func (s *AssetStore) HostInDeclaredScope(taskID int64, host string) (bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return false, nil
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false, nil
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		rows, err := s.db.Query(`SELECT COALESCE(net::text,'') FROM task_scope
WHERE task_id=$1 AND source <> 'auto' AND kind IN ('ip','cidr')`, taskID)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				return false, err
			}
			pfx, err := netip.ParsePrefix(raw)
			if err == nil && pfx.Contains(addr) {
				return true, nil
			}
		}
		return false, rows.Err()
	}
	if strings.ContainsAny(h, " \t\r\n/:@") {
		return false, nil
	}
	rows, err := s.db.Query(`SELECT kind, COALESCE(domain,'') FROM task_scope
WHERE task_id=$1 AND source <> 'auto' AND kind IN ('root_domain','subdomain','exact_host')`, taskID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, raw string
		if err := rows.Scan(&kind, &raw); err != nil {
			return false, err
		}
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if d == "" {
			continue
		}
		if h == d || (kind == "root_domain" && strings.HasSuffix(h, "."+d)) {
			return true, nil
		}
	}
	return false, rows.Err()
}
