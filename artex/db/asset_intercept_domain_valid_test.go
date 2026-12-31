package db

import "testing"

// Malformed exact_domain / domain_suffix patterns are refused before they are
// stored instead of being kept in a form no target ever has.
func TestValidInterceptDomainRefuses(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		pattern string
	}{
		{"empty", ""},
		{"blank", "   "},
		{"bare dot", "."},
		{"two trailing dots", "example.com.."},
		{"three trailing dots", "example.com..."},
		{"doubled dot", "a..example.com"},
		{"doubled dot before the TLD", "example..com"},
		{"leading dot", ".example.com"},
		{"space inside", "a b.example.com"},
		{"tab inside", "a\tb.example.com"},
		{"newline inside", "example.com\nevil.net"},
		{"NUL inside", "a\x00b.example.com"},
		{"DEL inside", "a\x7fb.example.com"},
		{"C1 control inside", "a\u0085b.example.com"},
		{"no-break space inside", "a b.example.com"},
		{"NUL at the end", "example.com\x00"},
		{"single label", "com"},
		{"single label with trailing dot", "COM."},
		{"single label host", "localhost"},
		{"IPv4 literal", "192.0.2.1"},
		{"IPv4 literal with trailing dot", "192.0.2.1."},
		{"IPv6 literal", "2001:db8::1"},
		{"IPv6 loopback", "::1"},
		{"IPv6 with zone", "fe80::1%eth0"},
		{"short IPv4 form", "127.1"},
		{"all-digit last label", "1.2.3.4.5"},
		{"underscore in a Unicode label", "_bücher.example.com"},
		{"punycode of an underscore label", "xn--_bcher-4ya.example.com"},
		{"invalid punycode label", "xn--zz.example.com"},
		{"URL with a scheme", "https://example.com"},
		{"port after the host", "example.com:443"},
		{"wildcard inside a label", "foo*.example.com"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, err := ValidInterceptDomain(c.pattern); err == nil {
				t.Fatalf("ValidInterceptDomain(%q) = %q, want an error", c.pattern, got)
			}
			// As a domain_suffix, one leading dot is the suffix spelling.
			if c.pattern == ".example.com" {
				return
			}
			if got, err := ValidDomainSuffixPattern(c.pattern); err == nil {
				t.Fatalf("ValidDomainSuffixPattern(%q) = %q, want an error", c.pattern, got)
			}
		})
	}
}

// A valid domain keeps exactly the canonical form it had before the check:
// ValidInterceptDomain returns what CanonicalInterceptDomain returns.
func TestValidInterceptDomainKeepsValidDomains(t *testing.T) {
	t.Parallel()
	cases := []struct {
		pattern string
		want    string
	}{
		{"example.com", "example.com"},
		{"Example.COM", "example.com"},
		{"Example.COM.", "example.com"},
		{"  example.com  ", "example.com"},
		{"www.example.com", "www.example.com"},
		{"a.b.c.example.co.uk", "a.b.c.example.co.uk"},
		{"API.Example.Org.", "api.example.org"},
		{"bücher.example", "xn--bcher-kva.example"},
		{"BÜCHER.Example.", "xn--bcher-kva.example"},
		{"xn--bcher-kva.example", "xn--bcher-kva.example"},
		{"XN--BCHER-KVA.EXAMPLE", "xn--bcher-kva.example"},
		{"shop.xn--bcher-kva.example", "shop.xn--bcher-kva.example"},
		{"ｅｘａｍｐｌｅ.com", "example.com"},
		{"faß.de", "xn--fa-hia.de"},
		{"例え.テスト", "xn--r8jz45g.xn--zckzah"},
		{"_dmarc.example.com", "_dmarc.example.com"},
		{"_DMARC.Example.com.", "_dmarc.example.com"},
		{"my_host.internal", "my_host.internal"},
		{"rr1---sn-abc.googlevideo.com", "rr1---sn-abc.googlevideo.com"},
		{"ab--c.example.com", "ab--c.example.com"},
		{"-a.example.com", "-a.example.com"},
		{"1.example.com", "1.example.com"},
		{"123.example.com", "123.example.com"},
		{"example.123a", "example.123a"},
	}
	for _, c := range cases {
		t.Run(c.pattern, func(t *testing.T) {
			got, err := ValidInterceptDomain(c.pattern)
			if err != nil {
				t.Fatalf("ValidInterceptDomain(%q) refused: %v", c.pattern, err)
			}
			if got != c.want {
				t.Fatalf("ValidInterceptDomain(%q) = %q, want %q", c.pattern, got, c.want)
			}
			if canon := CanonicalInterceptDomain(c.pattern); canon != got {
				t.Fatalf("ValidInterceptDomain(%q) = %q but CanonicalInterceptDomain = %q", c.pattern, got, canon)
			}
		})
	}
}

func TestValidDomainSuffixPattern(t *testing.T) {
	t.Parallel()
	cases := []struct {
		pattern string
		want    string
		wantErr bool
	}{
		{"example.com", "example.com", false},
		{"*.Example.COM.", "example.com", false},
		{".example.com", "example.com", false},
		{"*.bücher.example", "xn--bcher-kva.example", false},
		{"*.com", "", true},
		{".com", "", true},
		{"*.example.com..", "", true},
		{"..example.com", "", true},
		{"*..example.com", "", true},
		{"*.a b.example.com", "", true},
		{"*.192.0.2.1", "", true},
		{"*.", "", true},
	}
	for _, c := range cases {
		t.Run(c.pattern, func(t *testing.T) {
			got, err := ValidDomainSuffixPattern(c.pattern)
			if c.wantErr {
				if err == nil {
					t.Fatalf("ValidDomainSuffixPattern(%q) = %q, want an error", c.pattern, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidDomainSuffixPattern(%q) refused: %v", c.pattern, err)
			}
			if got != c.want || got != DomainSuffixPattern(c.pattern) {
				t.Fatalf("ValidDomainSuffixPattern(%q) = %q, want %q (DomainSuffixPattern %q)", c.pattern, got, c.want, DomainSuffixPattern(c.pattern))
			}
		})
	}
}

// A fuzzy pattern is a substring: leading/trailing dots and single labels stay
// valid, the built-in ".gov" rules included.
func TestValidFuzzyDomainPattern(t *testing.T) {
	t.Parallel()
	cases := []struct {
		pattern string
		want    string
		wantErr bool
	}{
		{".gov", ".gov", false},
		{".gov.cn", ".gov.cn", false},
		{" .GOV.CN. ", ".gov.cn", false},
		{"example", "example", false},
		{"EXAMPLE.COM.", "example.com", false},
		{"bücher", "xn--bcher-kva", false},
		{"", "", true},
		{".", "", true},
		{"a..b", "", true},
		{"..gov", "", true},
		{"example.com..", "", true},
		{"a。。example.com", "", true},
		{"example.com．．", "", true},
		{"a b", "", true},
		{"gov\x00", "", true},
		{"ex\tample", "", true},
	}
	for _, c := range cases {
		t.Run(c.pattern, func(t *testing.T) {
			got, err := ValidFuzzyDomainPattern(c.pattern)
			if c.wantErr {
				if err == nil {
					t.Fatalf("ValidFuzzyDomainPattern(%q) = %q, want an error", c.pattern, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidFuzzyDomainPattern(%q) refused: %v", c.pattern, err)
			}
			if got != c.want {
				t.Fatalf("ValidFuzzyDomainPattern(%q) = %q, want %q", c.pattern, got, c.want)
			}
		})
	}
}
