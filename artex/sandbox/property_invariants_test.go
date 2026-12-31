package sandbox

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
)

// Property 1: Exhaustive equivalence between O(1) isDefaultDeniedAddr and
// defaultDeniedPrefixes across all 256 /8 IPv4 blocks, edge addresses, and
// IPv4-mapped IPv6 forms (fixes #925, d92a02fa).
func TestPropertyDefaultDeniedAddrEquivalence(t *testing.T) {
	ref := func(a netip.Addr) bool {
		a = a.Unmap()
		if a.Is6() {
			return true
		}
		for _, pfx := range defaultDeniedPrefixes {
			if pfx.Contains(a) {
				return true
			}
		}
		return false
	}

	check := func(a netip.Addr) {
		t.Helper()
		if got, want := isDefaultDeniedAddr(a), ref(a); got != want {
			t.Fatalf("isDefaultDeniedAddr(%s) = %v, want %v", a, got, want)
		}
		if a.Is4() {
			mapped := netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a.As4()[0], a.As4()[1], a.As4()[2], a.As4()[3]})
			if got, want := isDefaultDeniedAddr(mapped), ref(mapped); got != want {
				t.Fatalf("isDefaultDeniedAddr(%s) = %v, want %v", mapped, got, want)
			}
		}
	}

	// All 256 first octets with key boundary values.
	for b0 := 0; b0 < 256; b0++ {
		for _, b1 := range []int{0, 15, 16, 31, 32, 63, 64, 100, 127, 128, 168, 254, 255} {
			check(netip.AddrFrom4([4]byte{byte(b0), byte(b1), 0, 0}))
			check(netip.AddrFrom4([4]byte{byte(b0), byte(b1), 255, 255}))
		}
	}
	// Exact /32 cloud metadata boundaries and neighbors.
	for _, raw := range []string{
		"100.100.100.199", "100.100.100.200", "100.100.100.201",
		"168.63.129.15", "168.63.129.16", "168.63.129.17",
		"169.254.169.254", "172.15.255.255", "172.16.0.0", "172.31.255.255", "172.32.0.0",
		"::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "2001:db8::1", "64:ff9b::7f00:1",
	} {
		check(netip.MustParseAddr(raw))
	}
}

// Property 2: Never-list dominance invariant (fixes #925 d2f902db, c09be6c4).
// Even with widest-possible scope CIDRs (0.0.0.0/0, ::/0), every IP in Never
// (including NAT64 forms of loopback/private/IMDS) MUST be denied by both
// ResolveAndCheck and CheckURL.
func TestPropertyNeverListDominatesWideScope(t *testing.T) {
	pol, err := NewEgressPolicy("1", []string{"example.com"}, []string{"0.0.0.0/0", "::/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Never = mustParsePrefixes([]string{
		"127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16",
		"64:ff9b::7f00:0/104", "64:ff9b::a00:0/104", "64:ff9b::a9fe:0/112",
		"64:ff9b:1::/48",
	})
	forbidden := []string{
		"127.0.0.1", "::ffff:127.0.0.1", "10.0.0.1", "169.254.169.254",
		"64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1",
	}
	ctx := context.Background()
	for _, rawIP := range forbidden {
		if _, err := pol.ResolveAndCheck(ctx, rawIP); err == nil {
			t.Fatalf("Never dominance violated in ResolveAndCheck(%s): got allow", rawIP)
		}
		u := "http://" + rawIP + "/"
		if strings.Contains(rawIP, ":") {
			u = "http://[" + rawIP + "]/"
		}
		if err := pol.CheckURL(ctx, u); err == nil {
			t.Fatalf("Never dominance violated in CheckURL(%s): got allow", u)
		}
		// Domain resolving to a Never IP must also fail CheckURL and ResolveAndCheck.
		pol.Resolver = func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(rawIP)}, nil
		}
		if _, err := pol.ResolveAndCheck(ctx, "app.example.com"); err == nil {
			t.Fatalf("Never dominance violated for domain -> %s in ResolveAndCheck", rawIP)
		}
		if err := pol.CheckURL(ctx, "https://app.example.com/"); err == nil {
			t.Fatalf("Never dominance violated for domain -> %s in CheckURL", rawIP)
		}
	}
}

// Property 3: EgressPolicy.domainAllowed hash-index vs linear reference equivalence
// and no suffix-confusion invariant.
func TestPropertyDomainAllowedEquivalenceAndBoundary(t *testing.T) {
	rng := rand.New(rand.NewPCG(985, 985))
	labels := []string{"a", "api", "dev", "prod", "example", "corp", "test", "io", "com", "evil-example"}
	randDomain := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = labels[rng.IntN(len(labels))]
		}
		return strings.Join(parts, ".")
	}

	scope := make([]string, 50)
	for i := range scope {
		scope[i] = randDomain(2 + rng.IntN(2))
	}
	pol, err := NewEgressPolicy("1", scope, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	linearRef := func(host string) bool {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if h == "" {
			return false
		}
		for _, s := range pol.Domains {
			if h == s || strings.HasSuffix(h, "."+s) {
				return true
			}
		}
		return false
	}

	for range 2000 {
		cand := randDomain(1 + rng.IntN(4))
		if rng.IntN(3) == 0 {
			cand = strings.ToUpper(cand) + "."
		}
		if got, want := pol.domainAllowed(cand), linearRef(cand); got != want {
			t.Fatalf("domainAllowed(%q) = %v, want %v", cand, got, want)
		}
	}
	// Explicit suffix-confusion check: "evil-example.com" must NOT match "example.com".
	p2, _ := NewEgressPolicy("1", []string{"example.com"}, nil, nil)
	if p2.domainAllowed("evil-example.com") || p2.domainAllowed("notexample.com") {
		t.Fatal("suffix confusion allowed non-subdomain")
	}
}

// Property 4: canonScopeDomain fast ASCII path == scopeDomainRE (plus optional
// "=" exact marker and optional valid ":port") + canonical scope entries never
// hold comma/space/NUL/zone + ValidateExecRequest workdir confinement +
// ValidateEnv forbidden/reserved invariants (fixes 3eedbdc3, 3666be70).
func TestPropertyValidateInvariants(t *testing.T) {
	rng := rand.New(rand.NewPCG(3666, 3666))
	ascii := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-* /,@%:="
	wantCanonDomain := func(raw string) bool {
		if len(raw) == 0 || len(raw) > 260 {
			return false
		}
		s := raw
		exact := false
		if strings.HasPrefix(s, "=") {
			exact = true
			s = s[1:]
			if s == "" || strings.Contains(s, "=") || strings.HasPrefix(s, "*.") {
				return false
			}
		}
		if idx := strings.IndexByte(s, ':'); idx >= 0 {
			if strings.IndexByte(s[idx+1:], ':') >= 0 {
				return false
			}
			if _, err := parseScopePort(s[idx+1:]); err != nil {
				return false
			}
			s = s[:idx]
		}
		if exact && strings.HasPrefix(s, "*.") {
			return false
		}
		return len(s) > 0 && len(s) <= 253 && scopeDomainRE.MatchString(s)
	}
	for range 5000 {
		n := rng.IntN(30)
		b := make([]byte, n)
		for i := range b {
			b[i] = ascii[rng.IntN(len(ascii))]
		}
		s := string(b)
		_, got := canonScopeDomain(s)
		want := wantCanonDomain(s)
		if got != want {
			t.Fatalf("canonScopeDomain(%q) = %v, want regex=%v", s, got, want)
		}
		if got && (strings.ContainsAny(s, ", \t\r\n\x00%")) {
			t.Fatalf("accepted unsafe scope domain %q", s)
		}
	}

	// Forbidden / reserved env names must always be rejected regardless of case.
	badEnvNames := []string{
		"ARTEX_TOKEN", "artex_pg_dsn", "PGPASSWORD", "pguser", "AWS_SECRET_ACCESS_KEY",
		"GCP_PROJECT", "AZURE_TENANT_ID", "MY_API_KEY", "AUTH_TOKEN", "DB_PASSWORD",
		"CLIENT_SECRET", "LD_PRELOAD", "ld_library_path", "PATH", "http_proxy",
		"HTTPS_PROXY", "BASH_ENV", "PYTHONPATH", "NODE_OPTIONS", "GIT_SSH_COMMAND",
	}
	for _, k := range badEnvNames {
		if err := ValidateEnv(map[string]string{k: "x"}); err == nil {
			t.Fatalf("ValidateEnv accepted forbidden/reserved var %q", k)
		}
	}

	// Workdir confinement: no traversal escapes /workspace.
	escapes := []string{
		"/workspace/../etc", "/workspace/../../root", "/workspace2", "/tmp",
		"/workspace/a/../../etc/passwd", "workspace/a", "../workspace",
	}
	for _, wd := range escapes {
		req := ExecRequest{Argv: []string{"true"}, Workdir: wd}
		if err := ValidateExecRequest(&req); err == nil {
			t.Fatalf("ValidateExecRequest accepted escaping workdir %q -> %q", wd, req.Workdir)
		}
	}

	// IPv6 zone refusal in canonScopeCIDR.
	for _, zoned := range []string{"fe80::1%eth0", "fe80::1%eth0,evil.com", "2001:db8::1%lo/64"} {
		if c, ok := canonScopeCIDR(zoned); ok {
			t.Fatalf("canonScopeCIDR(%q) accepted zoned IPv6 -> %q", zoned, c)
		}
	}
	_ = fmt.Sprintf
}
