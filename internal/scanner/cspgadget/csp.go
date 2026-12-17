package cspgadget

// CSP parsing and script-source matching, after CSP Level 3
// (https://www.w3.org/TR/CSP3/): which directive governs a <script src>,
// how host-, scheme- and keyword-sources match a URL, and how several
// enforced policies combine (a script must pass every one of them).

import (
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Policy is one parsed Content-Security-Policy.
type Policy struct {
	Raw    string `json:"raw"`
	Origin string `json:"origin"` // header | meta | report-only
	// Directives maps a lower-cased directive name to its source tokens. A
	// directive that appears twice keeps its first value, as browsers do.
	Directives map[string][]string `json:"-"`
}

// ParsePolicy parses one serialized policy (directives separated by ";").
func ParsePolicy(raw, origin string) Policy {
	p := Policy{Raw: strings.TrimSpace(raw), Origin: origin, Directives: map[string][]string{}}
	for _, part := range strings.Split(raw, ";") {
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if _, dup := p.Directives[name]; dup {
			continue
		}
		p.Directives[name] = fields[1:]
	}
	return p
}

// ParseHeader splits a Content-Security-Policy header value into its policies:
// one header can carry several, separated by commas.
func ParseHeader(values []string, origin string) []Policy {
	var out []Policy
	for _, v := range values {
		for _, raw := range strings.Split(v, ",") {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			out = append(out, ParsePolicy(raw, origin))
		}
	}
	return out
}

// Source is one parsed source expression of a script directive.
type Source struct {
	Raw        string `json:"raw"`
	Scheme     string `json:"scheme,omitempty"`
	Host       string `json:"host,omitempty"` // "*" any host; "*.x.com" subdomains of x.com
	Port       string `json:"port,omitempty"` // "" default, "*" any
	Path       string `json:"path,omitempty"`
	SchemeOnly bool   `json:"scheme_only,omitempty"`
}

// Wildcard reports whether the source matches every subdomain of a domain.
func (s Source) Wildcard() bool { return strings.HasPrefix(s.Host, "*.") }

// ScriptPolicy is what one policy says about loading scripts.
type ScriptPolicy struct {
	Policy        Policy   `json:"-"`
	Directive     string   `json:"directive"` // script-src-elem | script-src | default-src | "" (scripts unrestricted)
	Value         string   `json:"value"`     // the directive line as served
	Sources       []Source `json:"sources,omitempty"`
	Self          bool     `json:"self,omitempty"`
	None          bool     `json:"none,omitempty"`
	UnsafeInline  bool     `json:"unsafe_inline,omitempty"`
	UnsafeEval    bool     `json:"unsafe_eval,omitempty"`
	StrictDynamic bool     `json:"strict_dynamic,omitempty"`
	Nonce         bool     `json:"nonce,omitempty"`
	Hash          bool     `json:"hash,omitempty"`
}

// scriptDirectives is the fallback order for a <script src> fetch.
var scriptDirectives = []string{"script-src-elem", "script-src", "default-src"}

// Script reads the directive that governs script elements in p.
func Script(p Policy) ScriptPolicy {
	sp := ScriptPolicy{Policy: p}
	var toks []string
	for _, d := range scriptDirectives {
		if v, ok := p.Directives[d]; ok {
			sp.Directive, toks = d, v
			break
		}
	}
	if sp.Directive == "" {
		return sp
	}
	sp.Value = strings.TrimSpace(sp.Directive + " " + strings.Join(toks, " "))
	for _, t := range toks {
		lt := strings.ToLower(t)
		switch {
		case lt == "'self'":
			sp.Self = true
		case lt == "'none'":
			sp.None = true
		case lt == "'unsafe-inline'":
			sp.UnsafeInline = true
		case lt == "'unsafe-eval'":
			sp.UnsafeEval = true
		case lt == "'strict-dynamic'":
			sp.StrictDynamic = true
		case strings.HasPrefix(lt, "'nonce-"):
			sp.Nonce = true
		case strings.HasPrefix(lt, "'sha256-"), strings.HasPrefix(lt, "'sha384-"), strings.HasPrefix(lt, "'sha512-"):
			sp.Hash = true
		case strings.HasPrefix(lt, "'"):
			// 'unsafe-hashes', 'wasm-unsafe-eval', 'report-sample', … — no URL effect.
		default:
			if s, ok := parseSource(t); ok {
				sp.Sources = append(sp.Sources, s)
			}
		}
	}
	return sp
}

// parseSource parses a scheme-source or host-source expression.
func parseSource(tok string) (Source, bool) {
	s := Source{Raw: tok}
	if strings.HasSuffix(tok, ":") && !strings.Contains(tok, "/") {
		s.Scheme, s.SchemeOnly = strings.ToLower(strings.TrimSuffix(tok, ":")), true
		return s, s.Scheme != ""
	}
	rest := tok
	if i := strings.Index(rest, "://"); i >= 0 {
		s.Scheme, rest = strings.ToLower(rest[:i]), rest[i+3:]
	}
	hostport := rest
	if i := strings.Index(rest, "/"); i >= 0 {
		s.Path, hostport = rest[i:], rest[:i]
	}
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		s.Port, hostport = hostport[i+1:], hostport[:i]
	}
	s.Host = strings.ToLower(hostport)
	return s, s.Host != ""
}

func defaultPort(scheme string) string {
	switch scheme {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	}
	return ""
}

func urlPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return defaultPort(strings.ToLower(u.Scheme))
}

// schemeMatches applies CSP's scheme rule, which lets http sources load https
// (and ws → wss) but never the other way.
func schemeMatches(sourceScheme, urlScheme string) bool {
	switch {
	case sourceScheme == urlScheme:
		return true
	case sourceScheme == "http" && urlScheme == "https":
		return true
	case sourceScheme == "ws" && (urlScheme == "wss" || urlScheme == "http" || urlScheme == "https"):
		return true
	case sourceScheme == "wss" && urlScheme == "https":
		return true
	}
	return false
}

// Matches reports whether source s allows u on a page served from page.
func (s Source) Matches(u, page *url.URL) bool {
	us := strings.ToLower(u.Scheme)
	if s.SchemeOnly {
		return schemeMatches(s.Scheme, us)
	}
	if s.Scheme != "" {
		if !schemeMatches(s.Scheme, us) {
			return false
		}
	} else {
		ps := "https"
		if page != nil {
			ps = strings.ToLower(page.Scheme)
		}
		// A scheme-less source takes the page's scheme, http pages also
		// allowing the https upgrade.
		if !(us == ps || (ps == "http" && us == "https")) {
			return false
		}
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case s.Host == "*":
	case s.Wildcard():
		if !strings.HasSuffix(host, s.Host[1:]) {
			return false
		}
	default:
		if host != s.Host {
			return false
		}
	}
	// CSP3 port-part matching: an empty source port matches only the URL
	// scheme's default port; a number matches that port, explicit or default.
	switch s.Port {
	case "*":
	case "":
		if urlPort(u) != defaultPort(us) {
			return false
		}
	default:
		if urlPort(u) != s.Port {
			return false
		}
	}
	if s.Path != "" && s.Path != "/" {
		up := u.EscapedPath()
		if strings.HasSuffix(s.Path, "/") {
			if !strings.HasPrefix(up, s.Path) {
				return false
			}
		} else if up != s.Path {
			return false
		}
	}
	return true
}

func sameOrigin(u, page *url.URL) bool {
	if page == nil {
		return false
	}
	us, ps := strings.ToLower(u.Scheme), strings.ToLower(page.Scheme)
	if !strings.EqualFold(u.Hostname(), page.Hostname()) {
		return false
	}
	if us == ps && urlPort(u) == urlPort(page) {
		return true
	}
	// 'self' also matches the https upgrade of an http page on default ports.
	return ps == "http" && us == "https" && urlPort(page) == "80" && urlPort(u) == "443"
}

// Allows reports whether this policy lets a script from u run on page.
// programmatic is true for a script element created by an already-trusted
// script (document.createElement, jQuery's script transport): 'strict-dynamic'
// trusts those whatever their URL and ignores host and scheme sources for the
// rest. It returns the source expression that matched.
func (sp ScriptPolicy) Allows(u, page *url.URL, programmatic bool) (bool, string) {
	if sp.Directive == "" {
		return true, "(no script directive)"
	}
	if sp.None && len(sp.Sources) == 0 && !sp.Self && !sp.StrictDynamic {
		return false, ""
	}
	if sp.StrictDynamic {
		if programmatic {
			return true, "'strict-dynamic'"
		}
		return false, ""
	}
	if sp.Self && sameOrigin(u, page) {
		return true, "'self'"
	}
	for _, s := range sp.Sources {
		if s.Matches(u, page) {
			return true, s.Raw
		}
	}
	return false, ""
}

// InlineAllowed reports whether inline script runs: 'unsafe-inline' counts
// only when no nonce, hash or 'strict-dynamic' is present.
func (sp ScriptPolicy) InlineAllowed() bool {
	if sp.Directive == "" {
		return true
	}
	return sp.UnsafeInline && !sp.Nonce && !sp.Hash && !sp.StrictDynamic
}

// EvalAllowed reports whether eval / new Function run.
func (sp ScriptPolicy) EvalAllowed() bool {
	return sp.Directive == "" || sp.UnsafeEval
}

// CSP is the combined view of every enforced policy on a page.
type CSP struct {
	Policies   []ScriptPolicy `json:"policies,omitempty"`
	ReportOnly []string       `json:"report_only,omitempty"`
}

// NewCSP builds the enforced view from header and <meta> policies.
// Report-only policies are kept for the record but never enforced.
func NewCSP(enforced []Policy, reportOnly []Policy) CSP {
	c := CSP{}
	for _, p := range enforced {
		c.Policies = append(c.Policies, Script(p))
	}
	for _, p := range reportOnly {
		c.ReportOnly = append(c.ReportOnly, p.Raw)
	}
	return c
}

// restricting returns the policies that restrict scripts at all.
func (c CSP) restricting() []ScriptPolicy {
	var out []ScriptPolicy
	for _, p := range c.Policies {
		if p.Directive != "" {
			out = append(out, p)
		}
	}
	return out
}

// Restricts reports whether any enforced policy limits script sources.
func (c CSP) Restricts() bool { return len(c.restricting()) > 0 }

// Allows reports whether every enforced policy lets a script from u run, and
// the source of the first restricting policy that matched.
func (c CSP) Allows(u, page *url.URL, programmatic bool) (bool, string) {
	matched := ""
	for _, p := range c.restricting() {
		ok, src := p.Allows(u, page, programmatic)
		if !ok {
			return false, ""
		}
		if matched == "" {
			matched = src
		}
	}
	if matched == "" {
		matched = "(no script restriction)"
	}
	return true, matched
}

// InlineAllowed reports whether every enforced policy lets inline script run.
func (c CSP) InlineAllowed() bool {
	for _, p := range c.restricting() {
		if !p.InlineAllowed() {
			return false
		}
	}
	return true
}

// EvalAllowed reports whether every enforced policy allows eval.
func (c CSP) EvalAllowed() bool {
	for _, p := range c.restricting() {
		if !p.EvalAllowed() {
			return false
		}
	}
	return true
}

// StrictDynamic reports whether some enforced policy uses 'strict-dynamic'.
func (c CSP) StrictDynamic() bool {
	for _, p := range c.restricting() {
		if p.StrictDynamic {
			return true
		}
	}
	return false
}

// Line is the script directive of each restricting policy, for evidence.
func (c CSP) Line() string {
	var parts []string
	for _, p := range c.restricting() {
		parts = append(parts, p.Value)
	}
	return strings.Join(parts, " | ")
}

// unlistedHost stands for a host nobody would put in a CSP: a policy that
// allows it allows scripts from anywhere. .invalid never resolves (RFC 2606).
var unlistedHost = &url.URL{Scheme: "https", Host: "autoar-unlisted.invalid", Path: "/x.js"}

// Flags lists what a hunter wants to know about the script policy.
func (c CSP) Flags(page *url.URL) []string {
	if !c.Restricts() {
		if len(c.ReportOnly) > 0 {
			return []string{"csp:report-only"}
		}
		return []string{"csp:none"}
	}
	var flags []string
	if ok, src := c.Allows(unlistedHost, page, false); ok {
		flags = append(flags, "csp:any-host:"+src)
	}
	if c.InlineAllowed() {
		flags = append(flags, "csp:unsafe-inline")
	}
	if c.EvalAllowed() {
		flags = append(flags, "csp:unsafe-eval")
	}
	if c.StrictDynamic() {
		flags = append(flags, "csp:strict-dynamic")
	}
	seen := map[string]bool{}
	for _, p := range c.restricting() {
		if p.StrictDynamic {
			continue // host sources are ignored
		}
		for _, s := range p.Sources {
			if !s.Wildcard() || seen[s.Raw] {
				continue
			}
			seen[s.Raw] = true
			kind := "third-party"
			if FirstParty(strings.TrimPrefix(s.Host, "*."), pageHost(page)) {
				kind = "first-party"
			}
			flags = append(flags, "csp:wildcard-"+kind+":"+s.Raw)
		}
	}
	return flags
}

func pageHost(page *url.URL) string {
	if page == nil {
		return ""
	}
	return strings.ToLower(page.Hostname())
}

// registrable returns the registrable domain of host (example.co.uk for
// a.b.example.co.uk), or host itself when it has none (an IP, localhost).
func registrable(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if r, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return r
	}
	return host
}

// FirstParty reports whether two hosts share a registrable domain.
func FirstParty(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return registrable(a) == registrable(b)
}
