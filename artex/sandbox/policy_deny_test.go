package sandbox

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func fixedResolver(hosts map[string]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		if ip, ok := hosts[host]; ok {
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		}
		return nil, errors.New("nxdomain")
	}
}

// TestEgressDenyRulesNarrowAllowlists pins the block-wins contract for the
// sandbox side of #802: a rule denies even when the same host or address is
// allowed, and any resolved address covered by a rule denies the whole name.
func TestEgressDenyRulesNarrowAllowlists(t *testing.T) {
	pol, err := NewEgressPolicy("task-802", []string{"example.com"}, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{
		{Kind: "exact_domain", Pattern: "Admin.Example.COM."},
		{Kind: "domain_suffix", Pattern: "*.blocked.example.com"},
		{Kind: "fuzzy_domain", Pattern: "EVIL"},
		{Kind: "exact_ip", Pattern: "203.0.113.5"},
		{Kind: "cidr", Pattern: "198.51.100.0/24"},
	}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	pol.Resolver = fixedResolver(map[string]string{
		"www.example.com":        "93.184.216.34",
		"notblocked.example.com": "93.184.216.35",
		"ipdeny.example.com":     "203.0.113.5",
		"cidrdeny.example.com":   "198.51.100.7",
	})

	denied := []string{
		"admin.example.com",     // exact, and inside the allowed suffix
		"blocked.example.com",   // suffix root
		"a.blocked.example.com", // suffix subdomain
		"evil.example.com",      // fuzzy
		"not-evil.example.com",  // fuzzy is a substring match, case-folded
		"ipdeny.example.com",    // resolves to the blocked exact IP
		"cidrdeny.example.com",  // resolves into the blocked CIDR
		"203.0.113.5",           // literal IP, exact block wins over the allowed CIDR
		"198.51.100.9",          // literal IP inside the blocked CIDR
	}
	for _, h := range denied {
		if _, err := pol.ResolveAndCheck(context.Background(), h); err == nil {
			t.Errorf("%q was allowed despite a block rule", h)
		}
	}

	allowed := []string{
		"www.example.com",
		"notblocked.example.com", // does not end on the .blocked.example.com label boundary
		"203.0.113.6",            // inside the allowed CIDR, no block matches
	}
	for _, h := range allowed {
		if _, err := pol.ResolveAndCheck(context.Background(), h); err != nil {
			t.Errorf("%q denied but no block rule matches: %v", h, err)
		}
	}

	for _, raw := range []string{
		"https://admin.example.com/",
		"https://203.0.113.5/",
		"https://cidrdeny.example.com/",
	} {
		if err := pol.CheckURL(context.Background(), raw); err == nil {
			t.Errorf("CheckURL(%q) allowed despite a block rule", raw)
		}
	}
	for _, raw := range []string{
		"https://www.example.com/",
		"http://203.0.113.6/",
	} {
		if err := pol.CheckURL(context.Background(), raw); err != nil {
			t.Errorf("CheckURL(%q) denied but no block rule matches: %v", raw, err)
		}
	}
}

func TestEgressDenyEmptyIsNoOp(t *testing.T) {
	pol, err := NewEgressPolicy("task-802", []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny(nil); err != nil {
		t.Fatalf("SetDeny(nil): %v", err)
	}
	pol.Resolver = fixedResolver(map[string]string{"www.example.com": "93.184.216.34"})
	if _, err := pol.ResolveAndCheck(context.Background(), "www.example.com"); err != nil {
		t.Fatalf("allowed host denied with no block rules: %v", err)
	}
}

// TestSetDenyRejectsInvalidRules keeps the fail-closed path honest: a rule that
// cannot be parsed must be an error, not a silently dropped block.
func TestSetDenyRejectsInvalidRules(t *testing.T) {
	cases := []DenyRule{
		{Kind: "exact_url", Pattern: "https://example.com/admin"},
		{Kind: "cidr", Pattern: "not-a-cidr"},
		{Kind: "exact_ip", Pattern: "not-an-ip"},
		{Kind: "exact_domain", Pattern: ""},
		{Kind: "exact_domain", Pattern: "   "},
		{Kind: "", Pattern: "example.com"},
		{Kind: strings.Repeat("x", MaxDenyKindBytes+1), Pattern: "example.com"},
	}
	for _, tc := range cases {
		pol, err := NewEgressPolicy("task-802", nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := pol.SetDeny([]DenyRule{tc}); err == nil {
			t.Errorf("SetDeny(%+v) = nil, want an error", tc)
		}
	}
}

// TestScopeFingerprintIncludesDenyRules is the regression for the stale-proxy
// case: saving a block rule while a worker exists must change the fingerprint,
// otherwise ensureTask keeps the old proxy and the rule silently does nothing.
func TestScopeFingerprintIncludesDenyRules(t *testing.T) {
	without := scopeFingerprint([]string{"example.com"}, []string{"203.0.113.0/24"}, nil)
	with := scopeFingerprint([]string{"example.com"}, []string{"203.0.113.0/24"}, []DenyRule{
		{Kind: "exact_domain", Pattern: "admin.example.com"},
	})
	if without == with {
		t.Fatal("scopeFingerprint ignored the deny rules")
	}
	a := scopeFingerprint(nil, nil, []DenyRule{
		{Kind: "domain_suffix", Pattern: "b.example"},
		{Kind: "exact_domain", Pattern: "a.example"},
	})
	b := scopeFingerprint(nil, nil, []DenyRule{
		{Kind: "exact_domain", Pattern: "a.example"},
		{Kind: "domain_suffix", Pattern: "b.example"},
	})
	if a != b {
		t.Fatalf("scopeFingerprint is order-dependent: %q != %q", a, b)
	}
}

// TestDenyDomainCanonicalizesIDNA keeps both sides of the comparison on the
// same spelling: the intercept layer stores punycode, while a URL or rule may
// arrive in Unicode or vice versa.
func TestDenyDomainCanonicalizesIDNA(t *testing.T) {
	for _, tc := range []struct {
		rule string
		url  string
	}{
		{"bücher.example", "https://xn--bcher-kva.example/"},
		{"xn--bcher-kva.example", "https://bücher.example/"},
	} {
		pol, err := NewEgressPolicy("idna", []string{"example"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := pol.SetDeny([]DenyRule{{Kind: "exact_domain", Pattern: tc.rule}}); err != nil {
			t.Fatalf("SetDeny(%q): %v", tc.rule, err)
		}
		if err := pol.CheckURL(context.Background(), tc.url); err == nil {
			t.Errorf("CheckURL(%q) allowed with deny rule %q", tc.url, tc.rule)
		}
	}
}

// TestDenyAddrDropsZone makes a zoned IPv6 literal and a bare one compare
// equal: the zone names an interface, not a different host.
func TestDenyAddrDropsZone(t *testing.T) {
	pol, err := NewEgressPolicy("zone", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{{Kind: "exact_ip", Pattern: "fe80::1%eth0"}}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	for _, raw := range []string{"fe80::1", "fe80::1%lo0"} {
		if _, hit := pol.deniedAddr(netip.MustParseAddr(raw)); !hit {
			t.Errorf("deniedAddr(%s) missed the exact_ip rule", raw)
		}
	}
}

// TestAllowsDomainHonorsDenyRules is the pre-resolution half of the fix: enrich
// asks AllowsDomain before it emits a DNS query, so a blocked name must be
// refused there even though it sits inside an allowed suffix.
func TestAllowsDomainHonorsDenyRules(t *testing.T) {
	pol, err := NewEgressPolicy("allow-domain", []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{{Kind: "exact_domain", Pattern: "secret.example.com"}}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	if pol.AllowsDomain("secret.example.com") {
		t.Fatal("AllowsDomain allowed a name covered by a block rule")
	}
	if !pol.AllowsDomain("www.example.com") {
		t.Fatal("AllowsDomain denied an allowed name")
	}
	if pol.HostInScope("secret.example.com") {
		t.Fatal("HostInScope allowed a name covered by a block rule")
	}
}

// TestDenyCIDRIPv4MappedPrefix keeps a mapped prefix comparable: SetDeny stores
// 4-byte prefixes while deniedAddr compares unmapped addresses, so
// ::ffff:198.51.100.0/120 previously never matched anything.
func TestDenyCIDRIPv4MappedPrefix(t *testing.T) {
	pol, err := NewEgressPolicy("mapped", []string{"example.com"}, []string{"198.51.100.0/24", "64:ff9b::/96"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{{Kind: "cidr", Pattern: "::ffff:198.51.100.0/120"}}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	for _, raw := range []string{"198.51.100.5", "::ffff:198.51.100.5", "::FFFF:198.51.100.200"} {
		if _, hit := pol.deniedAddr(netip.MustParseAddr(raw)); !hit {
			t.Errorf("deniedAddr(%s) missed the mapped CIDR", raw)
		}
	}
	if _, hit := pol.deniedAddr(netip.MustParseAddr("198.51.101.5")); hit {
		t.Error("deniedAddr matched an address outside the mapped CIDR")
	}
}

// TestDenyAddrDecodesNAT64: a NAT64 gateway reaches 93.184.216.34 through
// 64:ff9b::5db8:d822, so a rule written against the IPv4 literal must win.
func TestDenyAddrDecodesNAT64(t *testing.T) {
	pol, err := NewEgressPolicy("nat64-deny", nil, []string{"64:ff9b::/96"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{
		{Kind: "exact_ip", Pattern: "93.184.216.34"},
		{Kind: "cidr", Pattern: "198.51.100.0/24"},
	}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	nat64 := func(v4 string) netip.Addr {
		addr := netip.MustParseAddr(v4).As4()
		b := nat64WKP.Addr().As16()
		copy(b[12:], addr[:])
		return netip.AddrFrom16(b)
	}
	for _, v4 := range []string{"93.184.216.34", "198.51.100.7"} {
		if _, hit := pol.deniedAddr(nat64(v4)); !hit {
			t.Errorf("deniedAddr(%s) missed the rule for %s", nat64(v4), v4)
		}
	}
	if _, hit := pol.deniedAddr(nat64("93.184.216.35")); hit {
		t.Error("deniedAddr decoded the wrong IPv4 address")
	}
}

// TestResolveAndCheckMultiAddressPartialBlock: one blocked answer denies the
// whole name, even when another answer is in scope.
func TestResolveAndCheckMultiAddressPartialBlock(t *testing.T) {
	pol, err := NewEgressPolicy("multi", []string{"example.com"}, []string{"93.184.216.0/24", "198.51.100.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{{Kind: "exact_ip", Pattern: "198.51.100.7"}}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("93.184.216.34"),
			netip.MustParseAddr("198.51.100.7"),
		}, nil
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "mixed.example.com"); err == nil {
		t.Fatal("name with one blocked answer was allowed")
	}
}

// TestSetDenyIsAtomic: a bad rule must leave the previously installed set in
// place rather than half-clearing it.
func TestSetDenyIsAtomic(t *testing.T) {
	pol, err := NewEgressPolicy("atomic", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{{Kind: "exact_domain", Pattern: "kept.example"}}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	if err := pol.SetDeny([]DenyRule{
		{Kind: "exact_domain", Pattern: "new.example"},
		{Kind: "cidr", Pattern: "not-a-cidr"},
	}); err == nil {
		t.Fatal("SetDeny accepted an invalid rule")
	}
	if _, hit := pol.deniedDomain("kept.example"); !hit {
		t.Fatal("failed SetDeny dropped the previously installed rule")
	}
	if _, hit := pol.deniedDomain("new.example"); hit {
		t.Fatal("failed SetDeny installed a rule from the invalid batch")
	}
}

// TestDenyDomainRejectsNonHostPatterns: a pattern no host name can contain is a
// typo or a URL pasted into the wrong column, not a block.
func TestDenyDomainRejectsNonHostPatterns(t *testing.T) {
	for _, tc := range []DenyRule{
		{Kind: "exact_domain", Pattern: "https://evil.example/"},
		{Kind: "exact_domain", Pattern: "evil.example:443"},
		{Kind: "exact_domain", Pattern: "*"},
		{Kind: "domain_suffix", Pattern: "evil.example*"},
		{Kind: "fuzzy_domain", Pattern: "evil.example/admin"},
	} {
		pol, err := NewEgressPolicy("pattern", nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := pol.SetDeny([]DenyRule{tc}); err == nil {
			t.Errorf("SetDeny(%+v) = nil, want an error", tc)
		}
	}
}

// TestScopeFingerprintIsUnambiguous: two different policies must not share a
// fingerprint just because a value contains the old field separator.
func TestScopeFingerprintIsUnambiguous(t *testing.T) {
	type fp struct {
		domains, cidrs []string
		deny           []DenyRule
		label          string
	}
	cases := []fp{
		{[]string{"a,b"}, nil, nil, `domains ["a,b"]`},
		{[]string{"a", "b"}, nil, nil, `domains ["a","b"]`},
		{[]string{"a"}, []string{"b,c"}, nil, `cidr "b,c"`},
		{[]string{"a"}, []string{"b", "c"}, nil, `cidrs "b","c"`},
		{[]string{"a|b"}, nil, nil, `domain "a|b"`},
		{[]string{"a"}, nil, []DenyRule{{Kind: "exact_domain", Pattern: "b"}}, `deny kind/pattern split`},
		{[]string{"a"}, nil, []DenyRule{{Kind: "exact_domain:b", Pattern: "c"}}, `deny kind with colon`},
	}
	seen := map[string]string{}
	for _, c := range cases {
		got := scopeFingerprint(c.domains, c.cidrs, c.deny)
		if prev, ok := seen[got]; ok {
			t.Fatalf("fingerprint collision between %s and %s", prev, c.label)
		}
		seen[got] = c.label
	}
}

// TestRefreshCarriesDenyRules: a mid-run policy rebuild must keep the block
// rules, including one added after the policy was built.
func TestRefreshCarriesDenyRules(t *testing.T) {
	build := func(deny []DenyRule) *EgressPolicy {
		pol, err := NewEgressPolicy("refresh", []string{"example.com"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := pol.SetDeny(deny); err != nil {
			t.Fatal(err)
		}
		return pol
	}
	pol := build([]DenyRule{{Kind: "exact_domain", Pattern: "old.example.com"}})
	fresh := build([]DenyRule{{Kind: "exact_domain", Pattern: "old.example.com"}})
	pol.Reload = func(context.Context) (*EgressPolicy, error) { return fresh, nil }
	if pol.AllowsDomain("old.example.com") {
		t.Fatal("block rule lost across a refresh")
	}
	fresh = build([]DenyRule{
		{Kind: "exact_domain", Pattern: "old.example.com"},
		{Kind: "exact_domain", Pattern: "new.example.com"},
	})
	if pol.AllowsDomain("new.example.com") {
		t.Fatal("block rule added mid-run was not applied")
	}
	if !pol.AllowsDomain("www.example.com") {
		t.Fatal("refresh denied an allowed name")
	}
}

func TestCheckURLPinnedStopsBlockedPinnedAddrAfterDNSChange(t *testing.T) {
	addrA := netip.MustParseAddr("203.0.113.10")
	addrB := netip.MustParseAddr("203.0.113.20")
	privA := netip.MustParseAddr("127.0.0.1")

	build := func(domains, cidrs []string, deny []DenyRule) *EgressPolicy {
		pol, err := NewEgressPolicy("pinned-recheck", domains, cidrs, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := pol.SetDeny(deny); err != nil {
			t.Fatal(err)
		}
		// DNS now resolves app.example.com to allowed address B.
		pol.Resolver = fixedResolver(map[string]string{"app.example.com": addrB.String()})
		return pol
	}

	ctx := context.Background()
	fresh := build([]string{"example.com"}, []string{"127.0.0.1/32"}, nil)
	pol := build([]string{"example.com"}, []string{"127.0.0.1/32"}, nil)
	pol.Reload = func(context.Context) (*EgressPolicy, error) { return fresh, nil }

	// Baseline: pinned A and scoped loopback A are both allowed.
	if err := pol.CheckURLPinned(ctx, "https://app.example.com/go", addrA); err != nil {
		t.Fatalf("CheckURLPinned(allowed A) = %v, want nil", err)
	}
	if err := pol.CheckURLPinned(ctx, "http://app.example.com/go", privA); err != nil {
		t.Fatalf("CheckURLPinned(scoped loopback A) = %v, want nil", err)
	}

	// Operator blocks A while DNS points to allowed B: CheckURL sees B and passes,
	// but CheckURLPinned must reject the socket's pinned destination A.
	fresh = build([]string{"example.com"}, []string{"127.0.0.1/32"}, []DenyRule{{Kind: "exact_ip", Pattern: addrA.String()}})
	if err := pol.CheckURL(ctx, "https://app.example.com/go"); err != nil {
		t.Fatalf("CheckURL(rebound to B) = %v, want nil", err)
	}
	if err := pol.CheckURLPinned(ctx, "https://app.example.com/go", addrA); err == nil {
		t.Fatal("CheckURLPinned allowed blocked pinned IP A after DNS changed to B")
	}

	// Operator withdraws loopback scope CIDR while DNS points to public B:
	// CheckURL sees B and passes, but CheckURLPinned must reject pinned loopback A.
	fresh = build([]string{"example.com"}, nil, nil)
	if err := pol.CheckURL(ctx, "http://app.example.com/go"); err != nil {
		t.Fatalf("CheckURL(rebound to public B) = %v, want nil", err)
	}
	if err := pol.CheckURLPinned(ctx, "http://app.example.com/go", privA); err == nil {
		t.Fatal("CheckURLPinned allowed private pinned IP A after scope CIDR withdrawal")
	}

	// Domain block rule or domain removal also rejects even when pinned IP is public.
	fresh = build([]string{"example.com"}, nil, []DenyRule{{Kind: "exact_domain", Pattern: "app.example.com"}})
	if err := pol.CheckURLPinned(ctx, "https://app.example.com/go", addrA); err == nil {
		t.Fatal("CheckURLPinned allowed blocked domain with public pinned IP")
	}

	// Literal IP URL must match the pinned IP.
	fresh = build(nil, []string{"203.0.113.0/24"}, nil)
	if err := pol.CheckURLPinned(ctx, "https://203.0.113.20/go", addrA); err == nil {
		t.Fatal("CheckURLPinned allowed mismatched literal IP URL and pinned IP")
	}
	if err := pol.CheckURLPinned(ctx, "https://203.0.113.20/go", addrB); err != nil {
		t.Fatalf("CheckURLPinned(matching literal IP) = %v, want nil", err)
	}
}

// TestDeniedAddrMatches6to4 verifies that IPv4 exact_ip and cidr deny rules
// also match the 6to4 (2002::/16) representation of those IPv4 addresses across
// deniedAddr, ResolveAndCheck, CheckURL, and CheckURLPinned.
func TestDeniedAddrMatches6to4(t *testing.T) {
	pol, err := NewEgressPolicy("6to4-deny", nil, []string{"2002::/16"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{
		{Kind: "exact_ip", Pattern: "203.0.113.10"},
		{Kind: "cidr", Pattern: "198.51.100.0/24"},
	}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	ctx := context.Background()
	for _, tc := range []struct {
		raw  string
		kind string
	}{
		{"2002:cb00:710a::1", "exact_ip"},
		{"2002:cb00:710a:abcd::9", "exact_ip"},
		{"2002:c633:6407::1", "cidr"},
	} {
		addr := netip.MustParseAddr(tc.raw)
		if r, hit := pol.deniedAddr(addr); !hit || r.Kind != tc.kind {
			t.Errorf("deniedAddr(%s) = (%+v, %v), want (%s, true)", tc.raw, r, hit, tc.kind)
		}
		if _, err := pol.ResolveAndCheck(ctx, tc.raw); err == nil {
			t.Errorf("ResolveAndCheck(%s) allowed despite IPv4 deny rule", tc.raw)
		}
		if err := pol.CheckURL(ctx, "http://["+tc.raw+"]/"); err == nil {
			t.Errorf("CheckURL(%s) allowed despite IPv4 deny rule", tc.raw)
		}
		if err := pol.CheckURLPinned(ctx, "http://["+tc.raw+"]/", addr); err == nil {
			t.Errorf("CheckURLPinned(%s) allowed despite IPv4 deny rule", tc.raw)
		}
	}
	// Neighboring public 6to4 IP not matching any deny rule stays allowed.
	const okAddr = "2002:cb00:710b::1"
	if _, hit := pol.deniedAddr(netip.MustParseAddr(okAddr)); hit {
		t.Errorf("deniedAddr(%s) unexpectedly matched", okAddr)
	}
	if _, err := pol.ResolveAndCheck(ctx, okAddr); err != nil {
		t.Errorf("ResolveAndCheck(%s) = %v, want allowed", okAddr, err)
	}
}

// TestDenyDomainPerLabelIDNAFallback verifies that a domain deny rule still
// blocks a raw Unicode hostname carrying a sibling label refused by whole-name
// IDNA (underscore, leading hyphen, invalid punycode, hyphens at positions 3-4,
// or Unicode dot separators), while allowlists remain strictly whole-name and
// unrelated domains stay unaffected.
func TestDenyDomainPerLabelIDNAFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("domain_suffix IDN rule blocks hosts with IDNA-refused sibling labels", func(t *testing.T) {
		for _, rulePattern := range []string{"bücher.example", "xn--bcher-kva.example", "*.bücher.example"} {
			// Include the Unicode parent in ScopeDomains so domainAllowed would
			// otherwise accept "_bad.bücher.example" via its literal spelling.
			pol, err := NewEgressPolicy("idna-per-label", []string{"bücher.example", "example"}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := pol.SetDeny([]DenyRule{{Kind: "domain_suffix", Pattern: rulePattern}}); err != nil {
				t.Fatalf("SetDeny(%q): %v", rulePattern, err)
			}
			pol.Resolver = fixedResolver(map[string]string{
				"www.example":                "93.184.216.34",
				"_bad.notbücher.example":     "93.184.216.35",
				"_bad.bücher.example":        "93.184.216.36",
				"-bad.bücher.example":        "93.184.216.36",
				"xn--zzzz.bücher.example":    "93.184.216.36",
				"ab--cd.bücher.example":      "93.184.216.36",
				"_bad.xn--bcher-kva.example": "93.184.216.36",
			})

			blockedHosts := []string{
				"_bad.bücher.example",
				"_BAD.BÜCHER.EXAMPLE.",
				"-bad.bücher.example",
				"xn--zzzz.bücher.example",
				"ab--cd.bücher.example",
				"_bad.bücher\u3002example",
				"_bad.bücher\uff0eexample",
				"_bad.bücher\uff61example",
				"_bad.bücher.example\u3002",
				"_bad.xn--bcher-kva.example",
			}
			for _, h := range blockedHosts {
				if _, hit := pol.deniedDomain(h); !hit {
					t.Errorf("rule %q: deniedDomain(%q) = false, want true", rulePattern, h)
				}
				if pol.HostInScope(h) {
					t.Errorf("rule %q: HostInScope(%q) = true, want false", rulePattern, h)
				}
				if pol.AllowsDomain(h) {
					t.Errorf("rule %q: AllowsDomain(%q) = true, want false", rulePattern, h)
				}
				if _, err := pol.ResolveAndCheck(ctx, h); err == nil {
					t.Errorf("rule %q: ResolveAndCheck(%q) allowed, want denied", rulePattern, h)
				}
				if err := pol.CheckURL(ctx, "https://"+h+"/"); err == nil {
					t.Errorf("rule %q: CheckURL(%q) allowed, want denied", rulePattern, h)
				}
				if err := pol.CheckURLPinned(ctx, "https://"+h+"/", netip.MustParseAddr("93.184.216.36")); err == nil {
					t.Errorf("rule %q: CheckURLPinned(%q) allowed, want denied", rulePattern, h)
				}
			}

			// Label boundary must still be preserved: notbücher.example is a
			// distinct domain, not a subdomain of bücher.example.
			for _, h := range []string{"www.example", "notbücher.example", "_bad.notbücher.example"} {
				if _, hit := pol.deniedDomain(h); hit {
					t.Errorf("rule %q: deniedDomain(%q) unexpectedly matched", rulePattern, h)
				}
			}
			if _, err := pol.ResolveAndCheck(ctx, "www.example"); err != nil {
				t.Errorf("rule %q: ResolveAndCheck(www.example) = %v, want allowed", rulePattern, err)
			}
		}
	})

	t.Run("ASCII domain_suffix blocks refused label with Unicode dot separators", func(t *testing.T) {
		pol, err := NewEgressPolicy("idna-ascii-dot", []string{"example"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := pol.SetDeny([]DenyRule{{Kind: "domain_suffix", Pattern: "denied.example"}}); err != nil {
			t.Fatal(err)
		}
		for _, h := range []string{
			"_bad\u3002denied\u3002example",
			"-bad\uff0edenied\uff0eexample",
			"xn--zzzz\uff61denied\uff61example",
			"_bad.denied.example\u3002",
		} {
			if _, hit := pol.deniedDomain(h); !hit {
				t.Errorf("deniedDomain(%q) = false, want true", h)
			}
			if _, err := pol.ResolveAndCheck(ctx, h); err == nil {
				t.Errorf("ResolveAndCheck(%q) allowed, want denied", h)
			}
		}
		if _, hit := pol.deniedDomain("_bad\u3002notdenied\u3002example"); hit {
			t.Error("deniedDomain matched unrelated host with Unicode dots")
		}
	})

	t.Run("exact_domain and fuzzy_domain match across per-label IDNA spellings", func(t *testing.T) {
		pol, err := NewEgressPolicy("idna-exact-fuzzy", []string{"bücher.example", "example"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := pol.SetDeny([]DenyRule{
			{Kind: "exact_domain", Pattern: "_sip.bücher.example"},
			{Kind: "fuzzy_domain", Pattern: "münchen"},
		}); err != nil {
			t.Fatal(err)
		}
		for _, h := range []string{
			"_sip.xn--bcher-kva.example",
			"_SIP.XN--BCHER-KVA.EXAMPLE.",
			"_sip.bücher.example",
			"_bad.münchen.example",
			"-bad.münchen\u3002example",
			"xn--zzzz.xn--mnchen-3ya.example",
		} {
			if _, hit := pol.deniedDomain(h); !hit {
				t.Errorf("deniedDomain(%q) = false, want true", h)
			}
		}
		if _, hit := pol.deniedDomain("_other.xn--bcher-kva.example"); hit {
			t.Error("exact_domain _sip.bücher.example unexpectedly matched _other sibling")
		}
	})
}

func TestEgressPolicySetFailClosed(t *testing.T) {
	ctx := context.Background()
	pol, err := NewEgressPolicy("fail-closed", []string{"app.example"}, []string{"172.16.0.0/12"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = fixedResolver(map[string]string{
		"app.example": "172.20.0.10",
	})
	pol.ADBEndpoints = []netip.AddrPort{netip.MustParseAddrPort("172.20.0.10:5555")}
	pol.ADBSerial = "emulator-5554"

	pol.SetFailClosed("runner infrastructure never-list unavailable")

	if pol.HostInScope("172.20.0.10") || pol.HostInScope("app.example") {
		t.Fatal("HostInScope returned true while fail-closed")
	}
	if pol.AllowsDomain("app.example") {
		t.Fatal("AllowsDomain returned true while fail-closed")
	}
	for name, check := range map[string]func() error{
		"ResolveAndCheck IP": func() error {
			_, err := pol.ResolveAndCheck(ctx, "172.20.0.10")
			return err
		},
		"ResolveAndCheck domain": func() error {
			_, err := pol.ResolveAndCheck(ctx, "app.example")
			return err
		},
		"Check SOCKS5 ADB": func() error {
			_, err := pol.Check(ctx, "172.20.0.10", 5555, "socks5")
			return err
		},
		"CheckURL IP": func() error {
			return pol.CheckURL(ctx, "http://172.20.0.10/")
		},
		"CheckURL domain": func() error {
			return pol.CheckURL(ctx, "http://app.example/")
		},
		"CheckURLPinned": func() error {
			return pol.CheckURLPinned(ctx, "http://172.20.0.10/", netip.MustParseAddr("172.20.0.10"))
		},
	} {
		err := check()
		if err == nil || !errors.Is(err, ErrEgressDenied) {
			t.Errorf("%s: err = %v, want ErrEgressDenied", name, err)
		}
	}

	// Reload returning a healthy policy clears fail-closed mode across all checks
	// including HostInScope and AllowsDomain.
	recovered := false
	pol.Reload = func(context.Context) (*EgressPolicy, error) {
		fresh, err := NewEgressPolicy("fail-closed", []string{"app.example"}, []string{"172.16.0.0/12"}, nil)
		if err != nil {
			return nil, err
		}
		if !recovered {
			fresh.SetFailClosed("still undiscovered")
		} else {
			fresh.Never = []netip.Prefix{netip.MustParsePrefix("172.28.0.0/16")}
		}
		return fresh, nil
	}
	if pol.HostInScope("172.20.0.10") {
		t.Fatal("HostInScope allowed IP while Reload still failed closed")
	}
	recovered = true
	if !pol.HostInScope("172.20.0.10") || pol.HostInScope("172.28.0.9") {
		t.Fatal("HostInScope did not reflect recovered Reload policy")
	}
	if !pol.AllowsDomain("app.example") {
		t.Fatal("AllowsDomain did not reflect recovered Reload policy")
	}
	if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
		t.Fatalf("ResolveAndCheck(172.20.0.10) after recovery = %v, want allowed", err)
	}
	if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
		t.Fatal("ResolveAndCheck(172.28.0.9) allowed despite recovered Never prefix")
	}

	// Direct SetFailClosed("") clears fail-closed mode when Reload is nil.
	pol.Reload = nil
	pol.SetFailClosed("")
	if !pol.HostInScope("172.20.0.10") {
		t.Fatal("HostInScope remained blocked after SetFailClosed(\"\")")
	}
	if _, err := pol.ResolveAndCheck(ctx, "172.20.0.10"); err != nil {
		t.Fatalf("ResolveAndCheck after clearing fail-closed = %v, want allowed", err)
	}
}
