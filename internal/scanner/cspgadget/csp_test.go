package cspgadget

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return u
}

func cspOf(header ...string) CSP {
	return NewCSP(ParseHeader(header, "header"), nil)
}

func TestParseHeaderSplitsPoliciesAndKeepsFirstDuplicate(t *testing.T) {
	ps := ParseHeader([]string{"script-src 'self'; script-src *; object-src 'none', default-src https:"}, "header")
	if len(ps) != 2 {
		t.Fatalf("want 2 policies, got %d", len(ps))
	}
	if got := ps[0].Directives["script-src"]; !reflect.DeepEqual(got, []string{"'self'"}) {
		t.Fatalf("duplicate directive: want first value kept, got %v", got)
	}
	if got := ps[1].Directives["default-src"]; !reflect.DeepEqual(got, []string{"https:"}) {
		t.Fatalf("second policy: got %v", got)
	}
}

func TestScriptDirectiveFallbackOrder(t *testing.T) {
	cases := map[string]string{
		"default-src 'self'": "default-src",
		"default-src 'self'; script-src https://a.example":   "script-src",
		"script-src 'self'; script-src-elem https://b.x.com": "script-src-elem",
		"img-src *": "",
	}
	for raw, want := range cases {
		if got := Script(ParsePolicy(raw, "header")).Directive; got != want {
			t.Errorf("%q: directive = %q, want %q", raw, got, want)
		}
	}
}

func TestSourceMatching(t *testing.T) {
	page := mustURL(t, "https://app.example.com/docs")
	cases := []struct {
		src, u string
		want   bool
	}{
		{"https://*.example.org", "https://cdn.example.org/a.js", true},
		{"https://*.example.org", "https://example.org/a.js", false}, // wildcard never matches the apex
		{"https://*.example.org", "https://a.b.example.org/a.js", true},
		{"*.example.org", "https://cdn.example.org/a.js", true}, // scheme-less takes the page's https
		{"*.example.org", "http://cdn.example.org/a.js", false},
		{"http://cdn.example.org", "https://cdn.example.org/a.js", true}, // http source allows the https upgrade
		{"https://cdn.example.org", "http://cdn.example.org/a.js", false},
		{"https://cdn.example.org", "https://cdn.example.org:8443/a.js", false},
		{"https://cdn.example.org:8443", "https://cdn.example.org:8443/a.js", true},
		{"https://cdn.example.org:*", "https://cdn.example.org:9000/a.js", true},
		{"https://cdn.example.org/lib/", "https://cdn.example.org/lib/x.js", true},
		{"https://cdn.example.org/lib/", "https://cdn.example.org/other/x.js", false},
		{"https://cdn.example.org/lib/x.js", "https://cdn.example.org/lib/x.js", true},
		{"https://cdn.example.org/lib/x.js", "https://cdn.example.org/lib/y.js", false},
		{"https:", "https://anything.example.net/x.js", true},
		{"https:", "http://anything.example.net/x.js", false},
		{"*", "https://anything.example.net/x.js", true},
		{"CDN.Example.ORG", "https://cdn.example.org/x.js", true},
	}
	for _, c := range cases {
		s, ok := parseSource(c.src)
		if !ok {
			t.Fatalf("parseSource(%q) failed", c.src)
		}
		if got := s.Matches(mustURL(t, c.u), page); got != c.want {
			t.Errorf("%s vs %s = %v, want %v", c.src, c.u, got, c.want)
		}
	}
}

func TestAllowsSelfAndStrictDynamic(t *testing.T) {
	page := mustURL(t, "https://app.example.com/")
	self := cspOf("script-src 'self'")
	if ok, src := self.Allows(mustURL(t, "https://app.example.com/x.js"), page, false); !ok || src != "'self'" {
		t.Fatalf("'self' same origin: ok=%v src=%q", ok, src)
	}
	if ok, _ := self.Allows(mustURL(t, "https://cdn.example.com/x.js"), page, false); ok {
		t.Fatal("'self' must not allow another host")
	}

	sd := cspOf("script-src 'nonce-abc' 'strict-dynamic' https://cdn.example.org 'unsafe-inline'")
	gadget := mustURL(t, "https://cdn.example.org/jsonp?cb=x")
	if ok, _ := sd.Allows(gadget, page, false); ok {
		t.Fatal("'strict-dynamic' ignores host sources for parser-inserted scripts")
	}
	if ok, src := sd.Allows(mustURL(t, "https://attacker.example.net/x.js"), page, true); !ok || src != "'strict-dynamic'" {
		t.Fatalf("'strict-dynamic' trusts programmatic inserts: ok=%v src=%q", ok, src)
	}
	if sd.InlineAllowed() {
		t.Fatal("'unsafe-inline' is ignored next to a nonce / 'strict-dynamic'")
	}
}

func TestMultiplePoliciesMustAllAllow(t *testing.T) {
	page := mustURL(t, "https://app.example.com/")
	c := NewCSP(append(ParseHeader([]string{"script-src *"}, "header"), ParsePolicy("script-src 'self' https://cdn.example.org", "meta")), nil)
	if ok, _ := c.Allows(mustURL(t, "https://evil.example.net/x.js"), page, false); ok {
		t.Fatal("the stricter policy must win")
	}
	if ok, src := c.Allows(mustURL(t, "https://cdn.example.org/x.js"), page, false); !ok || src != "*" {
		t.Fatalf("both allow: ok=%v src=%q", ok, src)
	}
}

func TestInlineAndEval(t *testing.T) {
	if !cspOf("script-src 'self' 'unsafe-inline'").InlineAllowed() {
		t.Fatal("unsafe-inline without nonce")
	}
	if cspOf("script-src 'self' 'unsafe-inline' 'sha256-AAAA'").InlineAllowed() {
		t.Fatal("a hash neutralizes unsafe-inline")
	}
	if !cspOf("default-src 'self' 'unsafe-eval'").EvalAllowed() {
		t.Fatal("unsafe-eval")
	}
	if cspOf("script-src 'self'").EvalAllowed() {
		t.Fatal("no unsafe-eval")
	}
	if !cspOf("img-src *").InlineAllowed() || cspOf("img-src *").Restricts() {
		t.Fatal("a policy without script directives does not restrict scripts")
	}
}

func TestFlags(t *testing.T) {
	page := mustURL(t, "https://app.example.com/")
	flags := cspOf("script-src 'self' https://*.example.com https://*.vendor.example.net 'unsafe-inline' 'unsafe-eval'").Flags(page)
	want := []string{
		"csp:unsafe-inline",
		"csp:unsafe-eval",
		"csp:wildcard-first-party:https://*.example.com",
		"csp:wildcard-third-party:https://*.vendor.example.net",
	}
	if !reflect.DeepEqual(flags, want) {
		t.Fatalf("flags = %v\nwant %v", flags, want)
	}
	if got := cspOf("script-src https: 'self'").Flags(page); len(got) == 0 || !strings.HasPrefix(got[0], "csp:any-host:https:") {
		t.Fatalf("scheme source allows any host: %v", got)
	}
	if got := NewCSP(nil, ParseHeader([]string{"script-src 'self'"}, "report-only")).Flags(page); !reflect.DeepEqual(got, []string{"csp:report-only"}) {
		t.Fatalf("report-only: %v", got)
	}
	if got := NewCSP(nil, nil).Flags(page); !reflect.DeepEqual(got, []string{"csp:none"}) {
		t.Fatalf("none: %v", got)
	}
}

func TestFirstParty(t *testing.T) {
	if !FirstParty("a.example.co.uk", "b.c.example.co.uk") {
		t.Fatal("same registrable domain under a multi-label suffix")
	}
	if FirstParty("example.co.uk", "other.co.uk") {
		t.Fatal("different registrable domains")
	}
}
