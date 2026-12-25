package sandbox

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// tableResolver answers from a table; a name it does not know fails as a
// lookup error would.
func tableResolver(answers map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		ips, ok := answers[host]
		if !ok {
			return nil, errors.New("lookup " + host + ": no such host")
		}
		out := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out, nil
	}
}

func dnsPolicy(t *testing.T, cidrs []string, answers map[string][]string) *EgressPolicy {
	t.Helper()
	p, err := NewEgressPolicy("dns-egress", []string{"allowed.example"}, cidrs, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = tableResolver(answers)
	return p
}

// A name in scope whose lookup fails, or answers nothing, is refused: CheckURL
// cannot tell where the connection would go. The refusal is a resolution failure,
// not a policy one, the way ResolveAndCheck classifies the same case.
func TestCheckURLClassifiesDNSErrorAsResolutionFailure(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{"empty.allowed.example": {}})
	for _, u := range []string{"http://nxdomain.allowed.example/", "https://empty.allowed.example/x"} {
		err := p.CheckURL(context.Background(), u)
		if err == nil {
			t.Fatalf("CheckURL(%s) = nil, want an error", u)
		}
		if !errors.Is(err, ErrEgressDNS) {
			t.Fatalf("CheckURL(%s) = %v, want it to wrap %v", u, err, ErrEgressDNS)
		}
		if errors.Is(err, ErrEgressDenied) {
			t.Fatalf("CheckURL(%s) = %v, must not be classified as a policy denial", u, err)
		}
	}
}

// A name answering a public address next to the metadata address (or a private
// one) is refused whatever the order of the answers: the client or a proxy may
// connect to any of them.
func TestCheckURLDeniesDualAWithMetadata(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{
		"imds-first.allowed.example":   {"169.254.169.254", "93.184.216.34"},
		"public-first.allowed.example": {"93.184.216.34", "169.254.169.254"},
		"private.allowed.example":      {"93.184.216.34", "10.0.0.7"},
		"v6-imds.allowed.example":      {"93.184.216.34", "fd00:ec2::254"},
	})
	for _, host := range []string{"imds-first", "public-first", "private", "v6-imds"} {
		u := "http://" + host + ".allowed.example/latest/meta-data/"
		err := p.CheckURL(context.Background(), u)
		if err == nil || !strings.Contains(err.Error(), "egress denied") {
			t.Fatalf("CheckURL(%s) = %v, want a denial", u, err)
		}
	}
}

// Every answer allowed: public addresses, or an address listed in the scope
// CIDRs next to a public one, still pass.
func TestCheckURLAllowsWhenEveryAnswerAllowed(t *testing.T) {
	p := dnsPolicy(t, []string{"10.0.0.0/24"}, map[string][]string{
		"public.allowed.example": {"93.184.216.34", "93.184.216.35"},
		"scoped.allowed.example": {"10.0.0.7", "93.184.216.34"},
	})
	for _, u := range []string{"http://public.allowed.example/", "http://scoped.allowed.example/"} {
		if err := p.CheckURL(context.Background(), u); err != nil {
			t.Fatalf("CheckURL(%s) = %v, want allowed", u, err)
		}
	}
}

// A policy without its own Resolver takes the one the context carries.
func TestResolverFromContext(t *testing.T) {
	p, err := NewEgressPolicy("dns-egress", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithResolver(context.Background(), tableResolver(map[string][]string{"ok.allowed.example": {"93.184.216.34"}}))
	if ip, err := p.ResolveAndCheck(ctx, "ok.allowed.example"); err != nil || ip.String() != "93.184.216.34" {
		t.Fatalf("ResolveAndCheck = %v, %v; want the context resolver's answer", ip, err)
	}
}

// An empty answer with no lookup error is refused, and the denial says the name
// returned no addresses instead of printing a nil error. A real lookup error is
// still reported with its cause.
func TestCheckURLDNSDenialMessage(t *testing.T) {
	p, err := NewEgressPolicy("dns-egress", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithResolver(context.Background(), tableResolver(map[string][]string{"empty.allowed.example": {}}))

	// A resolver failure and an empty answer are resolution failures, not policy
	// refusals: the name is in scope and has no address to connect to. Wrapping
	// them in ErrEgressDenied told a caller the policy refused a target the policy
	// had already allowed, and hid the real reason.
	err = p.CheckURL(ctx, "http://empty.allowed.example/")
	if err == nil {
		t.Fatal("CheckURL(empty answer) = nil, want an error")
	}
	if !errors.Is(err, ErrEgressDNS) {
		t.Fatalf("CheckURL(empty answer) = %v, want it to wrap %v", err, ErrEgressDNS)
	}
	if errors.Is(err, ErrEgressDenied) {
		t.Fatalf("CheckURL(empty answer) = %v, must not be classified as a policy denial", err)
	}
	if strings.Contains(err.Error(), "<nil>") {
		t.Fatalf("CheckURL(empty answer) error = %q, must not print a nil error", err)
	}

	err = p.CheckURL(ctx, "http://nxdomain.allowed.example/")
	if err == nil {
		t.Fatal("CheckURL(lookup error) = nil, want an error")
	}
	if !errors.Is(err, ErrEgressDNS) {
		t.Fatalf("CheckURL(lookup error) = %v, want it to wrap %v", err, ErrEgressDNS)
	}
	if errors.Is(err, ErrEgressDenied) {
		t.Fatalf("CheckURL(lookup error) = %v, must not be classified as a policy denial", err)
	}
	if !strings.Contains(err.Error(), "lookup nxdomain.allowed.example: no such host") {
		t.Fatalf("CheckURL(lookup error) error = %q, want the underlying lookup error", err)
	}

	// A real refusal keeps its classification.
	err = p.CheckURL(ctx, "http://outside.example/")
	if err == nil || !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("CheckURL(out-of-scope host) = %v, want a policy denial", err)
	}
	if errors.Is(err, ErrEgressDNS) {
		t.Fatalf("CheckURL(out-of-scope host) = %v, must not be classified as a resolution failure", err)
	}
}

func TestCheckURLDualStackAndIPv6Policy(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{
		"dual-v4-first.allowed.example":   {"93.184.216.34", "2600:9000:2091:e400:1c:2adc:4dc0:93a1"},
		"dual-v6-first.allowed.example":   {"2600:9000:2091:e400:1c:2adc:4dc0:93a1", "93.184.216.34"},
		"v6-only.allowed.example":         {"2600:9000:2091:e400:1c:2adc:4dc0:93a1"},
		"v6-multi.allowed.example":        {"2600:9000:2091:e400:1c:2adc:4dc0:93a1", "2606:2800:220:1:248:1893:25c8:1946"},
		"badv4-goodv6.allowed.example":    {"10.0.0.7", "2600:9000:2091:e400:1c:2adc:4dc0:93a1"},
		"ula.allowed.example":             {"93.184.216.34", "fc00::1"},
		"linklocal.allowed.example":       {"93.184.216.34", "fe80::1"},
		"loopback6.allowed.example":       {"93.184.216.34", "::1"},
		"nat64.allowed.example":           {"93.184.216.34", "64:ff9b::a9fe:a9fe"},
		"nat64-local.allowed.example":     {"93.184.216.34", "64:ff9b:1::1"},
		"sixtofour.allowed.example":       {"93.184.216.34", "2002:a9fe:a9fe::1"},
		"teredo.allowed.example":          {"93.184.216.34", "2001::1"},
		"bench6.allowed.example":          {"93.184.216.34", "2001:2::1"},
		"doc6.allowed.example":            {"93.184.216.34", "2001:db8::1"},
		"doc6-new.allowed.example":        {"93.184.216.34", "3fff::1"},
		"zoned6.allowed.example":          {"93.184.216.34", "2600:9000::1%eth0"},
		"mapped-imds.allowed.example":     {"93.184.216.34", "::ffff:169.254.169.254"},
		"mapped-loopback.allowed.example": {"93.184.216.34", "::ffff:127.0.0.1"},
		"mapped-zoned.allowed.example":    {"93.184.216.34", "::ffff:93.184.216.34%eth0"},
		"compat-imds.allowed.example":     {"93.184.216.34", "::169.254.169.254"},
		"translated-imds.allowed.example": {"93.184.216.34", "::ffff:0:169.254.169.254"},
	})

	for _, host := range []string{"dual-v4-first", "dual-v6-first", "v6-only", "v6-multi"} {
		u := "https://" + host + ".allowed.example/"
		if err := p.CheckURL(context.Background(), u); err != nil {
			t.Fatalf("CheckURL(%s) = %v, want allowed", u, err)
		}
	}

	denied := []string{
		"ula", "linklocal", "loopback6", "nat64", "nat64-local",
		"sixtofour", "teredo", "bench6", "doc6", "doc6-new", "zoned6",
		"mapped-imds", "mapped-loopback", "mapped-zoned", "compat-imds", "translated-imds",
	}
	for _, host := range denied {
		u := "https://" + host + ".allowed.example/"
		err := p.CheckURL(context.Background(), u)
		if err == nil || !strings.Contains(err.Error(), "egress denied") {
			t.Fatalf("CheckURL(%s) = %v, want denial", u, err)
		}
	}

	// Literal public IPv6 URLs still require explicit ScopeCIDRs.
	if err := p.CheckURL(context.Background(), "https://[2600:9000:2091:e400:1c:2adc:4dc0:93a1]/"); err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("CheckURL(literal public IPv6) = %v, want denial without ScopeCIDRs", err)
	}

	// ResolveAndCheck prefers IPv4 over IPv6 even when AAAA comes first,
	// falls back to allowed IPv6 when IPv4 is absent or disallowed, and preserves
	// the first allowed IPv6 when multiple are present.
	if ip, err := p.ResolveAndCheck(context.Background(), "dual-v6-first.allowed.example"); err != nil || ip.String() != "93.184.216.34" {
		t.Fatalf("ResolveAndCheck(dual-v6-first) = %v, %v; want IPv4 93.184.216.34", ip, err)
	}
	if ip, err := p.ResolveAndCheck(context.Background(), "v6-only.allowed.example"); err != nil || ip.String() != "2600:9000:2091:e400:1c:2adc:4dc0:93a1" {
		t.Fatalf("ResolveAndCheck(v6-only) = %v, %v; want public IPv6 fallback", ip, err)
	}
	if ip, err := p.ResolveAndCheck(context.Background(), "badv4-goodv6.allowed.example"); err != nil || ip.String() != "2600:9000:2091:e400:1c:2adc:4dc0:93a1" {
		t.Fatalf("ResolveAndCheck(badv4-goodv6) = %v, %v; want allowed IPv6 fallback", ip, err)
	}
	if ip, err := p.ResolveAndCheck(context.Background(), "v6-multi.allowed.example"); err != nil || ip.String() != "2600:9000:2091:e400:1c:2adc:4dc0:93a1" {
		t.Fatalf("ResolveAndCheck(v6-multi) = %v, %v; want first public IPv6", ip, err)
	}

	// ScopeCIDRs can opt in a default-denied IPv6 prefix, but zoned addresses stay denied.
	scoped := dnsPolicy(t, []string{"fc00::/7"}, map[string][]string{
		"ula.allowed.example":       {"fc00::1"},
		"ula-zoned.allowed.example": {"fc00::1%eth0"},
	})
	if err := scoped.CheckURL(context.Background(), "https://ula.allowed.example/"); err != nil {
		t.Fatalf("CheckURL(scoped ULA) = %v, want allowed", err)
	}
	if err := scoped.CheckURL(context.Background(), "https://ula-zoned.allowed.example/"); err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("CheckURL(scoped zoned ULA) = %v, want denial", err)
	}

	// Never overrides both default-allowed public IPv6 and explicit ScopeCIDRs.
	withNever := dnsPolicy(t, []string{"2600:9000::/32"}, map[string][]string{
		"never6.allowed.example": {"2600:9000:2091:e400:1c:2adc:4dc0:93a1"},
	})
	withNever.Never = []netip.Prefix{netip.MustParsePrefix("2600:9000::/32")}
	if err := withNever.CheckURL(context.Background(), "https://never6.allowed.example/"); err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("CheckURL(Never public IPv6) = %v, want denial", err)
	}
	if _, err := withNever.ResolveAndCheck(context.Background(), "never6.allowed.example"); err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("ResolveAndCheck(Never public IPv6) = %v, want denial", err)
	}
}

// A declared literal must not override main's Kubernetes/metadata deny prefixes.
func TestHostInScopePreservesNeverPrefixes(t *testing.T) {
	p, err := NewEgressPolicy("task", []string{"owned.invalid"}, []string{"0.0.0.0/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Never = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	}
	if p.HostInScope("10.1.2.3") {
		t.Fatal("declaration allowed a Never prefix")
	}
	if !p.HostInScope("198.51.100.1") {
		t.Fatal("ordinary approved IP lost")
	}
	for _, host := range []string{"10.1.2.3", "owned.invalid"} {
		if _, err := p.ResolveAndCheck(t.Context(), host); err == nil {
			t.Fatalf("dial allowed %s", host)
		}
		if err := p.CheckURL(t.Context(), "http://"+host+"/"); err == nil {
			t.Fatalf("URL allowed %s", host)
		}
	}
}
