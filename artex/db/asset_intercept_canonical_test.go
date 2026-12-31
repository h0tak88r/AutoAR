package db

import "testing"

// CanonicalInterceptDomain is the comparison form of both a stored rule and a
// target. Its output for valid names must not move, and it must stay lenient:
// a malformed target still has to meet the rules (the built-in fuzzy ".gov.cn"
// rule must still hit "x..gov.cn").
func TestCanonicalInterceptDomainUnchanged(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{"example.com", "example.com"},
		{"Example.COM.", "example.com"},
		{" www.Example.com ", "www.example.com"},
		{"bücher.example", "xn--bcher-kva.example"},
		{"XN--BCHER-KVA.example", "xn--bcher-kva.example"},
		{"ｅｘａｍｐｌｅ.com", "example.com"},
		{"faß.de", "xn--fa-hia.de"},
		{"_dmarc.Example.com", "_dmarc.example.com"},
		{".gov.cn", ".gov.cn"},
		{" .GOV.CN. ", ".gov.cn"},
		// Not valid rule patterns, but still canonicalized (not emptied) as
		// targets.
		{"a..example.com", "a..example.com"},
		{"example.com..", "example.com."},
		{"com", "com"},
		{"192.0.2.1", "192.0.2.1"},
		{"_bücher.example.com", "_bücher.example.com"},
	}
	for _, c := range cases {
		if got := CanonicalInterceptDomain(c.in); got != c.want {
			t.Errorf("CanonicalInterceptDomain(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	rules := []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}
	if _, _, hit := MatchAssetInterceptRules(rules, []string{"x..gov.cn"}, nil, nil); !hit {
		t.Fatal(`fuzzy ".gov.cn" no longer hits the malformed target "x..gov.cn"`)
	}
	rules = []AssetInterceptRule{rule("exact_domain", "example.com", true)}
	if _, _, hit := MatchAssetInterceptRules(rules, []string{"EXAMPLE.com."}, nil, nil); !hit {
		t.Fatal(`exact "example.com" no longer hits "EXAMPLE.com."`)
	}
}
