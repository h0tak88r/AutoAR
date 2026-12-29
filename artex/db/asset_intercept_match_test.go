package db

import "testing"

func rule(kind, pattern string, enabled bool) AssetInterceptRule {
	return AssetInterceptRule{Kind: kind, Pattern: pattern, Enabled: enabled}
}

func TestMatchAssetInterceptRules(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		rules   []AssetInterceptRule
		domains []string
		ips     []string
		urls    []string
		want    bool
		wantVal string
	}{
		{"built-in fuzzy government domain hit", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
			[]string{"www.beijing.gov.cn"}, nil, nil, true, "www.beijing.gov.cn"},
		{"fuzzy education domain hit", []AssetInterceptRule{rule("fuzzy_domain", ".edu", true)},
			[]string{"mit.edu"}, nil, nil, true, "mit.edu"},
		{"exact domain hit is case-insensitive", []AssetInterceptRule{rule("exact_domain", "Example.com", true)},
			[]string{"example.com"}, nil, nil, true, "example.com"},
		{"exact domain does not hit subdomain", []AssetInterceptRule{rule("exact_domain", "example.com", true)},
			[]string{"a.example.com"}, nil, nil, false, ""},
		{"exact IP hit", []AssetInterceptRule{rule("exact_ip", "203.0.113.5", true)},
			nil, []string{"203.0.113.5"}, nil, true, "203.0.113.5"},
		// GHSA-3vq4/GHSA-v6j2: a non-canonical rule spelling must still match a
		// canonical target instead of failing open.
		{"exact IP fully expanded IPv6 rule", []AssetInterceptRule{rule("exact_ip", "0:0:0:0:0:0:0:1", true)},
			nil, []string{"::1"}, nil, true, "::1"},
		{"exact IP mapped IPv4 rule", []AssetInterceptRule{rule("exact_ip", "::FFFF:203.0.113.5", true)},
			nil, []string{"203.0.113.5"}, nil, true, "203.0.113.5"},
		{"exact IP zone-qualified target", []AssetInterceptRule{rule("exact_ip", "fe80::1", true)},
			nil, []string{"fe80::1%eth0"}, nil, true, "fe80::1%eth0"},
		{"non-IP exact rule never matches", []AssetInterceptRule{rule("exact_ip", "01.02.03.04", true)},
			nil, []string{"1.2.3.4"}, nil, false, ""},
		{"exact domain rule with trailing dot", []AssetInterceptRule{rule("exact_domain", "Example.COM.", true)},
			[]string{"example.com"}, nil, nil, true, "example.com"},
		{"exact domain rule against uppercase target", []AssetInterceptRule{rule("exact_domain", "example.com", true)},
			[]string{"EXAMPLE.com."}, nil, nil, true, "EXAMPLE.com."},
		{"exact domain IDNA rule", []AssetInterceptRule{rule("exact_domain", "bücher.example", true)},
			[]string{"xn--bcher-kva.example"}, nil, nil, true, "xn--bcher-kva.example"},
		{"fuzzy domain uppercase trailing-dot rule", []AssetInterceptRule{rule("fuzzy_domain", "EXAMPLE.COM.", true)},
			[]string{"api.example.com"}, nil, nil, true, "api.example.com"},
		{"domain suffix hits the domain itself", []AssetInterceptRule{rule("domain_suffix", "example.com", true)},
			[]string{"EXAMPLE.com."}, nil, nil, true, "EXAMPLE.com."},
		{"domain suffix hits a subdomain", []AssetInterceptRule{rule("domain_suffix", "example.com", true)},
			[]string{"a.b.example.com"}, nil, nil, true, "a.b.example.com"},
		{"domain suffix wildcard spelling", []AssetInterceptRule{rule("domain_suffix", "*.Example.COM.", true)},
			[]string{"api.example.com"}, nil, nil, true, "api.example.com"},
		{"domain suffix leading-dot spelling", []AssetInterceptRule{rule("domain_suffix", ".example.com", true)},
			[]string{"api.example.com"}, nil, nil, true, "api.example.com"},
		{"domain suffix IDNA rule", []AssetInterceptRule{rule("domain_suffix", "bücher.example", true)},
			[]string{"shop.xn--bcher-kva.example"}, nil, nil, true, "shop.xn--bcher-kva.example"},
		// Where fuzzy_domain's substring match hits, a label-boundary suffix must not.
		{"domain suffix misses a name that only contains it", []AssetInterceptRule{rule("domain_suffix", "example.com", true)},
			[]string{"a.example.com.evil.net"}, nil, nil, false, ""},
		{"domain suffix misses a longer last label", []AssetInterceptRule{rule("domain_suffix", "example.com", true)},
			[]string{"a.example.community"}, nil, nil, false, ""},
		{"domain suffix misses a longer first label", []AssetInterceptRule{rule("domain_suffix", "example.com", true)},
			[]string{"badexample.com"}, nil, nil, false, ""},
		{"domain suffix misses the parent domain", []AssetInterceptRule{rule("domain_suffix", "api.example.com", true)},
			[]string{"example.com"}, nil, nil, false, ""},
		{"fuzzy domain hits a name that only contains it", []AssetInterceptRule{rule("fuzzy_domain", ".example.com", true)},
			[]string{"a.example.com.evil.net"}, nil, nil, true, "a.example.com.evil.net"},
		{"empty domain suffix no hit", []AssetInterceptRule{rule("domain_suffix", "*.", true)},
			[]string{"example.com"}, nil, nil, false, ""},
		{"fuzzy IP uppercase rule", []AssetInterceptRule{rule("fuzzy_ip", "FE80::", true)},
			nil, []string{"fe80::1"}, nil, true, "fe80::1"},
		{"fuzzy IP prefix hit", []AssetInterceptRule{rule("fuzzy_ip", "203.0.113.", true)},
			nil, []string{"203.0.113.99"}, nil, true, "203.0.113.99"},
		// Another spelling of the same address must not slip past a fuzzy rule,
		// whichever side carries it.
		{"fuzzy IP fully expanded IPv6 target", []AssetInterceptRule{rule("fuzzy_ip", "::1", true)},
			nil, []string{"0:0:0:0:0:0:0:1"}, nil, true, "0:0:0:0:0:0:0:1"},
		{"fuzzy IP zero-padded IPv6 target", []AssetInterceptRule{rule("fuzzy_ip", "::1", true)},
			nil, []string{"::0001"}, nil, true, "::0001"},
		{"fuzzy IP padded uppercase IPv6 target", []AssetInterceptRule{rule("fuzzy_ip", "2001:db8::", true)},
			nil, []string{"2001:0DB8:0000:0000:0000:0000:0000:0005"}, nil, true, "2001:0DB8:0000:0000:0000:0000:0000:0005"},
		{"fuzzy IP fully expanded IPv6 rule", []AssetInterceptRule{rule("fuzzy_ip", "0:0:0:0:0:0:0:1", true)},
			nil, []string{"::1"}, nil, true, "::1"},
		{"fuzzy IP mapped IPv4 target", []AssetInterceptRule{rule("fuzzy_ip", "203.0.113.5", true)},
			nil, []string{"::ffff:cb00:7105"}, nil, true, "::ffff:cb00:7105"},
		{"fuzzy IP zone-qualified target", []AssetInterceptRule{rule("fuzzy_ip", "fe80::1", true)},
			nil, []string{"FE80:0:0:0:0:0:0:1%eth0"}, nil, true, "FE80:0:0:0:0:0:0:1%eth0"},
		{"fuzzy IP still misses another address", []AssetInterceptRule{rule("fuzzy_ip", "::1", true)},
			nil, []string{"0:0:0:0:0:0:0:2"}, nil, false, ""},
		{"fuzzy IP matches a range as written", []AssetInterceptRule{rule("fuzzy_ip", "10.0.", true)},
			nil, []string{"10.0.0.0/8"}, nil, true, "10.0.0.0/8"},
		{"CIDR hit", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"192.168.5.20"}, nil, true, "192.168.5.20"},
		{"CIDR no hit", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"10.0.0.1"}, nil, false, ""},
		{"CIDR zone-qualified target", []AssetInterceptRule{rule("cidr", "fe80::/10", true)},
			nil, []string{"fe80::1%eth0"}, nil, true, "fe80::1%eth0"},
		{"exact URL hit", []AssetInterceptRule{rule("exact_url", "https://a.gov.cn/login", true)},
			nil, nil, []string{"https://a.gov.cn/login"}, true, "https://a.gov.cn/login"},
		{"fuzzy URL hits path", []AssetInterceptRule{rule("fuzzy_url", "/admin", true)},
			nil, nil, []string{"https://x.com/admin/panel"}, true, "https://x.com/admin/panel"},
		{"disabled rule does not hit", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", false)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
		{"no rules no hit", nil, []string{"www.gov.cn"}, nil, nil, false, ""},
		{"empty pattern no hit", []AssetInterceptRule{rule("fuzzy_domain", "  ", true)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, val, ok := MatchAssetInterceptRules(c.rules, c.domains, c.ips, c.urls)
			if ok != c.want {
				t.Fatalf("hit = %v, want %v (rule=%+v)", ok, c.want, r)
			}
			if ok && val != c.wantVal {
				t.Fatalf("matched value = %q, want %q", val, c.wantVal)
			}
		})
	}
}

func TestEvaluateAssetGate(t *testing.T) {
	t.Parallel()
	block := []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}
	allow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", true)}

	// 1. Interception rule hit → reject (interception reason takes priority).
	if d := EvaluateAssetGate(block, allow, []string{"www.gov.cn"}, nil, nil); d.Allowed {
		t.Fatal("hitting an interception rule should be rejected")
	}

	// 2. No interception hit, allow rules exist but do not match → reject (not allowed).
	d := EvaluateAssetGate(block, allow, []string{"foo.other.com"}, nil, nil)
	if d.Allowed {
		t.Fatal("having a whitelist without a match should be rejected")
	}
	if d.Reason == "" {
		t.Fatal("rejection should carry a reason")
	}

	// 3. No interception hit, allow rule hit → allow.
	if d := EvaluateAssetGate(block, allow, []string{"api.example.com"}, nil, nil); !d.Allowed {
		t.Fatal("hitting the whitelist should be allowed")
	}

	// 4. No allow rules (whitelist not enabled) → no interception hit means allow.
	if d := EvaluateAssetGate(block, nil, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("with no whitelist, missing the interception rules should be allowed")
	}

	// 5. All allow rules disabled → treated as whitelist not enabled, allow.
	disabledAllow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", false)}
	if d := EvaluateAssetGate(nil, disabledAllow, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("with the whitelist fully disabled, should be allowed")
	}

	// 6. Interception beats allow: the same target hits both → reject.
	if d := EvaluateAssetGate(
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		[]string{"www.gov.cn"}, nil, nil,
	); d.Allowed {
		t.Fatal("interception should take priority over allow")
	}

	// 7. A domain_suffix allow-list admits the site and refuses look-alikes
	// that fuzzy_domain would admit.
	suffix := []AssetInterceptRule{rule("domain_suffix", "example.com", true)}
	for host, want := range map[string]bool{
		"example.com":              true,
		"api.example.com":          true,
		"api.example.com.evil.net": false,
		"api.example.community":    false,
	} {
		if d := EvaluateAssetGate(nil, suffix, []string{host}, nil, nil); d.Allowed != want {
			t.Fatalf("domain_suffix allow-list: %s allowed=%v, want %v", host, d.Allowed, want)
		}
	}
}

func TestAssetInterceptCandidates(t *testing.T) {
	t.Parallel()
	// Service asset carrying only a URL: the host should be split out into the
	// domain candidates, so it can be hit by fuzzy_domain.
	a := &Asset{Type: "service", URL: "https://portal.beijing.gov.cn:8443/app"}
	domains, _, urls := a.interceptCandidates()
	if len(urls) != 1 || urls[0] != a.URL {
		t.Fatalf("urls = %v", urls)
	}
	found := false
	for _, d := range domains {
		if d == "portal.beijing.gov.cn" {
			found = true
		}
	}
	if !found {
		t.Fatalf("URL host was not split into domain candidates: %v", domains)
	}
	r, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}, domains, nil, urls)
	if !ok {
		t.Fatalf("a government service asset with only a URL should be hit by fuzzy_domain, rule=%+v", r)
	}

	// When the URL host is an IP it should go into the IP candidates, matchable by CIDR.
	b := &Asset{Type: "service", URL: "http://10.1.2.3/x"}
	_, ips, _ := b.interceptCandidates()
	if r, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("cidr", "10.0.0.0/8", true)}, nil, ips, nil); !ok {
		t.Fatalf("an IP in a URL should be hit by CIDR, ips=%v rule=%+v", ips, r)
	}

	// A zone-qualified or expanded IPv6 URL host is an IP too, not a domain.
	for _, u := range []string{"http://[fe80::1%25eth0]:8080/x", "http://[FE80:0:0:0:0:0:0:1]/"} {
		c := &Asset{Type: "service", URL: u}
		_, ips, _ := c.interceptCandidates()
		for _, r := range []AssetInterceptRule{rule("exact_ip", "fe80::1", true), rule("fuzzy_ip", "fe80::1", true), rule("cidr", "fe80::/10", true)} {
			if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{r}, nil, ips, nil); !ok {
				t.Fatalf("URL %s: %s rule %s missed, ips=%v", u, r.Kind, r.Pattern, ips)
			}
		}
	}
}

func TestIDNBlockRulesPerLabelFallback(t *testing.T) {
	t.Parallel()
	// Block rules for an IDN domain must match hosts whose sibling label is
	// refused by whole-name IDNA (underscore, leading hyphen, "--" at 3-4,
	// invalid punycode, ideographic dot), while task allow rules stay strict
	// whole-name only.
	refusedHosts := []string{
		"a_b.ไทย.example.com",
		"-a.ไทย.example.com",
		"ab--c.ไทย.example.com",
		"xn--zz.ไทย.example.com",
		"a_b.ไทย\u3002example.com",
		"a_b.xn--o3cw4h.example.com",
	}
	for _, pat := range []string{"ไทย.example.com", "xn--o3cw4h.example.com"} {
		suffixBlock := []AssetInterceptRule{rule("domain_suffix", pat, true)}
		fuzzyBlock := []AssetInterceptRule{rule("fuzzy_domain", pat, true)}
		for _, host := range refusedHosts {
			if d := EvaluateAssetGate(suffixBlock, nil, []string{host}, nil, nil); d.Allowed {
				t.Errorf("domain_suffix block %q missed %q", pat, host)
			}
			if d := EvaluateAssetGate(fuzzyBlock, nil, []string{host}, nil, nil); d.Allowed {
				t.Errorf("fuzzy_domain block %q missed %q", pat, host)
			}
		}
		// Unrelated hosts must not match.
		if d := EvaluateAssetGate(suffixBlock, nil, []string{"a_b.ไทย.example.com.evil.net"}, nil, nil); !d.Allowed {
			t.Errorf("domain_suffix block %q falsely matched evil lookalike", pat)
		}
	}

	// exact_domain block rule in punycode matches Unicode host with refused label.
	exactBlock := []AssetInterceptRule{rule("exact_domain", "a_b.xn--o3cw4h.example.com", true)}
	if d := EvaluateAssetGate(exactBlock, nil, []string{"a_b.ไทย.example.com"}, nil, nil); d.Allowed {
		t.Fatal("exact_domain block rule missed Unicode host with underscore label")
	}

	// Task allow rules keep strict whole-name matching and must NOT widen to
	// hosts that whole-name IDNA refuses.
	allowSuffix := []AssetInterceptRule{{Kind: "domain_suffix", Pattern: "xn--o3cw4h.example.com", Enabled: true, Action: "allow"}}
	if d := EvaluateAssetGate(nil, allowSuffix, []string{"www.ไทย.example.com"}, nil, nil); !d.Allowed {
		t.Fatalf("allow rule should still allow valid IDN host: %+v", d)
	}
	for _, host := range []string{"a_b.ไทย.example.com", "-a.ไทย.example.com", "ab--c.ไทย.example.com"} {
		if d := EvaluateAssetGate(nil, allowSuffix, []string{host}, nil, nil); d.Allowed {
			t.Errorf("allow rule widened to IDNA-refused host %q", host)
		}
	}
}
