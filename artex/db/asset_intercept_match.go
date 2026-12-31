package db

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// Matching/enforcement layer for asset interception rules. asset_intercept.go only
// stores rules; this file matches a target asset's domain/IP/URL candidates against
// the enabled rules. Called by agent tools (add_intent, insert_assets) before
// dispatching an intent / inserting assets; a hit means rejection.

// CanonicalInterceptDomain canonicalizes one side of a domain comparison: trim,
// lower-case, drop one trailing dot, and map to IDNA ASCII (a name IDNA cannot
// map, such as a fuzzy pattern with a leading dot, is compared as written).
// Targets are canonicalized by the intercept layer with the same spelling, so a
// rule stored as "Example.COM." must still match "example.com".
//
// It never refuses a name: the matcher calls it on targets too, and a malformed
// target must still meet the rules. Patterns are checked before they are stored
// by ValidInterceptDomain.
//
// The IDNA profile is idna.Lookup, the one intercept.NormalizeTarget uses. It
// applies the STD3 rules, so a label with an underscore ("_dmarc.example.com")
// is refused by the profile and the name is compared lower-cased as written.
func CanonicalInterceptDomain(s string) string {
	d, _ := canonicalInterceptDomain(s)
	return d
}

// canonicalInterceptDomain is CanonicalInterceptDomain; mapped is false when
// the IDNA profile refused the name and it was kept as written.
func canonicalInterceptDomain(s string) (d string, mapped bool) {
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if d == "" {
		return "", false
	}
	if ascii, err := idna.Lookup.ToASCII(d); err == nil && ascii != "" {
		return ascii, true
	}
	return d, false
}

// idnaDotReplacer normalizes Unicode IDNA label separators to ASCII ".".
var idnaDotReplacer = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")

// canonicalInterceptDomainPerLabel canonicalizes each DNS label independently
// through idna.Lookup.ToASCII, keeping only labels refused by IDNA (such as an
// underscore, leading hyphen, or invalid punycode label) lower-cased as
// written. Block-rule matching uses this as a fallback alongside whole-name
// CanonicalInterceptDomain so an IDN block rule still matches hosts carrying a
// refused sibling label; allow rules keep whole-name matching only.
func canonicalInterceptDomainPerLabel(s string) string {
	d := strings.TrimSpace(s)
	if d == "" {
		return ""
	}
	d = strings.TrimSuffix(idnaDotReplacer.Replace(strings.ToLower(d)), ".")
	if d == "" {
		return ""
	}
	labels := strings.Split(d, ".")
	for i, l := range labels {
		if l == "" {
			continue
		}
		if ascii, err := idna.Lookup.ToASCII(l); err == nil && ascii != "" {
			labels[i] = ascii
		}
	}
	return strings.Join(labels, ".")
}

func domainSuffixPatternPerLabel(s string) string {
	return canonicalInterceptDomainPerLabel(DomainOfSuffix(s))
}

// ValidInterceptDomain checks an exact_domain pattern (and the domain of a
// domain_suffix pattern) before it is stored, and returns the canonical form,
// which is always CanonicalInterceptDomain's. It refuses:
//   - whitespace or a control character inside the name;
//   - an empty label: a leading dot, "a..example.com", or more than one
//     trailing dot ("example.com.." is refused, not shortened: one trailing
//     dot is the DNS root, a second one is a typo, and the intercept layer
//     drops only one);
//   - a single label ("com"): it would match nothing as an exact_domain, and
//     as a domain_suffix it would cover a whole TLD, so it is refused;
//   - an IP literal, or a name whose last label is all digits: IPs are
//     exact_ip or cidr rules, and the intercept layer reads such a host as
//     an address;
//   - a URL or wildcard character ("*", "/" or ":"): exact_domain and
//     domain_suffix take a host name, not a URL or a pattern, and such a rule
//     would be stored and never match;
//   - a name with non-ASCII characters, or an "xn--" label, that the IDNA
//     profile refuses (for example an underscore in an internationalized
//     label): such a name has no single canonical spelling, so a rule written
//     in Unicode would miss the punycode target and the reverse.
//
// An ASCII name without an "xn--" label that the profile refuses (an
// underscore, a leading or trailing hyphen, "--" in the third and fourth
// positions) is kept lower-cased as written, as before: lower-casing is all the
// profile would do to it, so the rule and the target spell it the same way.
func ValidInterceptDomain(s string) (string, error) {
	return validInterceptDomain(s, func(string) bool { return false })
}

// reservedNames are the single labels that name no public domain: special-use names
// (RFC 2606, 6761, 6762, 7686) and "internal", which ICANN keeps for private use.
var reservedNames = map[string]bool{"example": true, "internal": true, "invalid": true,
	"local": true, "localhost": true, "onion": true, "test": true}

// ValidBlockDomain is ValidInterceptDomain for the domain of a new block rule. It also
// takes a reserved name such as "localhost" or "test". Any other single label is a whole
// TLD, which is more likely a typing error.
func ValidBlockDomain(s string) (string, error) {
	return validInterceptDomain(s, func(label string) bool { return reservedNames[label] })
}

// StoredBlockDomain is ValidInterceptDomain for the domain of a block rule that is
// already stored, maybe from before the names were checked. It takes every single label:
// the target gate and the egress policy both enforce one, and enforcing it only denies more.
// A hexadecimal number is refused as a decimal one is: the gate reads it as an IP address.
func StoredBlockDomain(s string) (string, error) {
	return validInterceptDomain(s, func(label string) bool {
		digits, hex := strings.CutPrefix(label, "0x")
		return !hex || strings.Trim(digits, "0123456789abcdef") != ""
	})
}

func validInterceptDomain(s string, singleLabel func(string) bool) (string, error) {
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("contains whitespace or a control character")
		}
	}
	d, mapped := canonicalInterceptDomain(s)
	if d == "" {
		return "", fmt.Errorf("empty domain")
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", fmt.Errorf("is an IP address (use exact_ip or cidr)")
	}
	labels := strings.Split(d, ".")
	for _, l := range labels {
		if l == "" {
			return "", fmt.Errorf("has an empty label (leading, doubled or extra trailing dot)")
		}
	}
	if len(labels) < 2 && !singleLabel(d) {
		return "", fmt.Errorf("is a single label, not a domain (e.g. example.com)")
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", fmt.Errorf("looks like an IP address (use exact_ip or cidr)")
	}
	if strings.ContainsAny(d, "*/:") {
		return "", fmt.Errorf("contains a URL or wildcard character (*, / or :)")
	}
	if !mapped {
		for _, r := range d {
			if r > unicode.MaxASCII {
				return "", fmt.Errorf("is not a valid internationalized domain name")
			}
		}
		for _, l := range labels {
			if strings.HasPrefix(l, "xn--") {
				return "", fmt.Errorf("has an invalid punycode label: %s", l)
			}
		}
	}
	return d, nil
}

// ValidFuzzyDomainPattern checks a fuzzy_domain pattern before it is stored and
// returns its canonical form. A fuzzy pattern is a substring, so a leading or
// trailing dot and a single label stay valid (".gov.cn", "example"); whitespace,
// control characters and an empty label inside it ("a..b") are refused.
func ValidFuzzyDomainPattern(s string) (string, error) {
	t := strings.TrimSpace(s)
	for _, r := range t {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("contains whitespace or a control character")
		}
	}
	if strings.Contains(t, "..") {
		return "", fmt.Errorf("has an empty label (doubled dot)")
	}
	d := CanonicalInterceptDomain(t)
	if d == "" {
		return "", fmt.Errorf("empty domain")
	}
	// Canonicalisation maps the ideographic and fullwidth dots to ".", so a
	// fullwidth "。。" only becomes a doubled dot here. Check the canonical
	// form too, or such a pattern is stored as "a..example.com".
	if strings.Contains(d, "..") {
		return "", fmt.Errorf("has an empty label (doubled dot)")
	}
	return d, nil
}

// DomainSuffixPattern canonicalizes a domain_suffix pattern: the domain itself,
// with one leading "*." or "." dropped, so "*.Example.com" and ".example.com"
// both mean example.com and its subdomains. Empty when nothing is left.
func DomainSuffixPattern(s string) string {
	return CanonicalInterceptDomain(DomainOfSuffix(s))
}

// ValidDomainSuffixPattern is DomainSuffixPattern for a pattern about to be
// stored: the domain left once the prefix is dropped must pass
// ValidInterceptDomain.
func ValidDomainSuffixPattern(s string) (string, error) {
	return ValidInterceptDomain(DomainOfSuffix(s))
}

// DomainOfSuffix drops one leading "*." or "." from a domain_suffix pattern.
func DomainOfSuffix(s string) string {
	d := strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(d, "*."); ok {
		return rest
	}
	return strings.TrimPrefix(d, ".")
}

// CanonicalInterceptIP canonicalizes one side of an IP comparison: IPv4-mapped
// IPv6 addresses are unmapped and any zone is dropped, so "0:0:0:0:0:0:0:1"
// and "::1" compare equal. ok is false when s is not an IP literal.
func CanonicalInterceptIP(s string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	return a.Unmap().WithZone("").String(), true
}

// AssetInterceptKindLabel returns the human-readable label for kind, used in
// explanatory messages to the agent.
func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "Domain (exact)"
	case "exact_ip":
		return "IP (exact)"
	case "exact_url":
		return "URL (exact)"
	case "domain_suffix":
		return "Domain (suffix)"
	case "fuzzy_domain":
		return "Domain (fuzzy)"
	case "fuzzy_ip":
		return "IP (fuzzy)"
	case "fuzzy_url":
		return "URL (fuzzy)"
	case "cidr":
		return "CIDR range"
	}
	return kind
}

// Reason returns a readable hit reason, e.g.: Matched asset interception rule [Domain (fuzzy): .gov.cn] (note).
func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("Matched asset interception rule [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += " (" + note + ")"
	}
	return s
}

// matchOne checks whether a single enabled rule matches the given domain/IP/URL
// candidates, and returns the concrete matched value.
//
// Domains and IPs are canonicalized on BOTH sides before comparing: the target
// candidates come from the intercept layer in canonical form (lower-case IDNA
// names, unmapped IP literals), but an operator rule can be stored with any
// equivalent spelling (upper case, a trailing dot, a fully expanded IPv6
// address). Comparing the raw strings let such a block rule silently fail open.
//
// URL rules match the URL string as given, with no normalisation. Known limit:
// exact_url misses any other spelling of the same URL (case, percent-encoding
// such as %2F, a trailing slash, an added query, /./), and fuzzy_url misses an
// encoded form of its substring. At tool dispatch the string is the URL the
// call declares (intercept, targetCheck.run).
func matchOne(r AssetInterceptRule, domains, ips, urls []string, allowPerLabel bool) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	perLabel := allowPerLabel && r.Action != "allow"
	switch r.Kind {
	case "exact_domain":
		want := CanonicalInterceptDomain(p)
		wantPL := ""
		if perLabel {
			wantPL = canonicalInterceptDomainPerLabel(p)
		}
		if want == "" && wantPL == "" {
			return "", false
		}
		for _, d := range domains {
			if want != "" && CanonicalInterceptDomain(d) == want {
				return d, true
			}
			if wantPL != "" && canonicalInterceptDomainPerLabel(d) == wantPL {
				return d, true
			}
		}
	case "exact_ip":
		want, ok := CanonicalInterceptIP(p)
		if !ok {
			return "", false
		}
		for _, ip := range ips {
			if got, ok := CanonicalInterceptIP(ip); ok && got == want {
				return ip, true
			}
		}
	case "exact_url":
		for _, u := range urls {
			if strings.TrimSpace(u) == p {
				return u, true
			}
		}
	case "domain_suffix":
		// The domain and its subdomains, on a label boundary: "example.com"
		// matches "a.example.com" but not "a.example.com.evil.net" or
		// "badexample.com", which fuzzy_domain's substring match lets through.
		want := DomainSuffixPattern(p)
		wantPL := ""
		if perLabel {
			wantPL = domainSuffixPatternPerLabel(p)
		}
		if want == "" && wantPL == "" {
			return "", false
		}
		for _, d := range domains {
			if want != "" {
				if cd := CanonicalInterceptDomain(d); cd == want || strings.HasSuffix(cd, "."+want) {
					return d, true
				}
			}
			if wantPL != "" {
				if cd := canonicalInterceptDomainPerLabel(d); cd == wantPL || strings.HasSuffix(cd, "."+wantPL) {
					return d, true
				}
			}
		}
	case "fuzzy_domain":
		lp := CanonicalInterceptDomain(p)
		lpPL := ""
		if perLabel {
			lpPL = canonicalInterceptDomainPerLabel(p)
		}
		if lp == "" && lpPL == "" {
			return "", false
		}
		for _, d := range domains {
			if lp != "" {
				if cd := CanonicalInterceptDomain(d); cd != "" && strings.Contains(cd, lp) {
					return d, true
				}
			}
			if lpPL != "" {
				if cd := canonicalInterceptDomainPerLabel(d); cd != "" && strings.Contains(cd, lpPL) {
					return d, true
				}
			}
		}
	case "fuzzy_ip":
		// A substring of the address as written and of its canonical form, so
		// "0:0:0:0:0:0:0:1" and "::0001" meet a "::1" rule. A pattern that is a
		// whole address is canonicalized too; a partial one ("10.0.") is not.
		lp := strings.ToLower(p)
		if c, ok := CanonicalInterceptIP(p); ok {
			lp = c
		}
		for _, ip := range ips {
			raw := strings.ToLower(strings.TrimSpace(ip))
			if raw == "" {
				continue
			}
			if strings.Contains(raw, lp) {
				return ip, true
			}
			if c, ok := CanonicalInterceptIP(raw); ok && strings.Contains(c, lp) {
				return ip, true
			}
		}
	case "fuzzy_url":
		lp := strings.ToLower(p)
		for _, u := range urls {
			if u != "" && strings.Contains(strings.ToLower(u), lp) {
				return u, true
			}
		}
	case "cidr":
		_, ipnet, err := net.ParseCIDR(p)
		if err != nil {
			return "", false
		}
		for _, ip := range ips {
			// Canonical first: net.ParseIP refuses a zone-qualified address.
			if c, ok := CanonicalInterceptIP(ip); ok && ipnet.Contains(net.ParseIP(c)) {
				return ip, true
			}
		}
	}
	return "", false
}

// MatchAssetInterceptRules returns the first enabled rule matching the given
// domain/IP/URL candidates, plus the concrete matched value.
// Used by insert_assets and block-rule checks; block rules also compare IDN
// domains label by label so a single IDNA-refused label cannot evade a block
// rule, while allow rules remain strictly whole-name.
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	return matchAssetInterceptRules(rules, domains, ips, urls, true)
}

func matchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string, allowPerLabel bool) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, r.notSpared(domains), ips, urls, allowPerLabel); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

// interceptCandidates extracts a persisted asset's domain/IP/URL candidates for
// interception matching. A URL's host is split out and classified, so service
// assets that only carry a URL can still be hit by domain/IP rules.
func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, a.Domain)
	add(&domains, a.RootDomain)
	for _, d := range a.BoundDomains {
		add(&domains, d)
	}
	add(&ips, a.IP)
	add(&urls, a.URL)
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if _, ok := CanonicalInterceptIP(h); ok {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// InterceptLabel returns a short identifier for the asset, used in explanatory
// messages to the agent.
func (a *Asset) InterceptLabel() string {
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("Asset #%d[%s] %s", a.ID, a.Type, target)
}

// hasEnabledRule reports whether the rule set contains any enabled rule.
func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// AssetGateDecision is the result of the "intercept first, then allow" gate over
// a set of candidate strings.
type AssetGateDecision struct {
	Allowed bool
	Reason  string // rejection reason (without the asset identifier); empty when Allowed=true
}

// EvaluateAssetGate performs the task-level gate decision:
//  1. Any enabled blockRules hit → reject (interception reason).
//  2. Otherwise, if allowRules has enabled entries and none match → reject (outside the allowed scope).
//  3. Otherwise allow.
//
// When allowRules is empty / has no enabled entries, the allow gate is inert
// (i.e. no whitelist, everything is allowed), so that "no allow rules
// configured" does not block every asset.
func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	if rule, _, ok := matchAssetInterceptRules(blockRules, domains, ips, urls, true); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	if hasEnabledRule(allowRules) {
		if _, _, ok := matchAssetInterceptRules(allowRules, domains, ips, urls, false); !ok {
			return AssetGateDecision{Allowed: false, Reason: "Not in the task's allowed (whitelist) scope; testing is not permitted"}
		}
	}
	return AssetGateDecision{Allowed: true}
}

// AssetInterceptHit describes an asset rejected by the gate (interception hit or
// outside the allowed scope).
type AssetInterceptHit struct {
	Asset  *Asset
	Reason string // readable reason
}

// Describe returns a readable explanation: asset info + reason.
func (h AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
}

// ListAssetInterceptRules is a pass-through of the *DB method of the same name,
// so callers that only hold an AssetStore (e.g. agent tools) can also read rules.
func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return s.db.ListAssetInterceptRules()
}

// CheckAssetsIntercept loads assets by id, runs the "intercept first, then allow"
// gate on each, and returns all rejected assets. Interception rules = global ∪
// task-level block; allow rules = task-level allow (this task only).
// Returns fast when there are no ids. Uses the global GetByIDs (not filtered by
// task scope) so interception is never weakened by scope.
func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, allowRules, err := s.HuntRules(taskID)
	if err != nil {
		return nil, err
	}
	// No interception rules and no enabled allow rules → nothing to decide, allow all.
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	var hits []AssetInterceptHit
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		if d := EvaluateAssetGate(a.spareRoot(blockRules), allowRules, domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}
