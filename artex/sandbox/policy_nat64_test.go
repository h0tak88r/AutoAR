package sandbox

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

// A NAT64 gateway connects 64:ff9b::a.b.c.d (RFC 6052) to a.b.c.d. No scope
// opens the NAT64 form of a default-denied or Never IPv4 address. The
// IPv4-mapped and IPv4-only rows check that those decisions do not change.
func TestEgressPolicyNAT64AndMappedForms(t *testing.T) {
	refused := []string{
		"64:ff9b::7f00:1",    // 127.0.0.1
		"64:ff9b::127.0.0.1", // same, dotted
		"64:FF9B::7F00:1",    // same, upper case
		"0064:ff9b:0000:0000:0000:0000:7f00:0001",
		"64:ff9b::",          // 0.0.0.0
		"64:ff9b::a00:1",     // 10.0.0.1
		"64:ff9b::ac10:1",    // 172.16.0.1
		"64:ff9b::c0a8:101",  // 192.168.1.1
		"64:ff9b::6440:1",    // 100.64.0.1, CGNAT
		"64:ff9b::a9fe:a9fe", // 169.254.169.254
		"64:ff9b::a83f:8110", // 168.63.129.16
		"64:ff9b::6464:64c8", // 100.100.100.200
		"64:ff9b::e000:1",    // 224.0.0.1
		"64:ff9b::ffff:ffff", // 255.255.255.255, last address of the prefix
		"64:ff9b::a9fe:a9fe%eth0",
		"64:ff9b:1::7f00:1", // RFC 8215 local-use NAT64
		"64:ff9b:1::cb00:710a",
		"2002:7f00:1::1",    // 6to4 127.0.0.1
		"2002:a9fe:1::1",    // 6to4 169.254.1.1
		"2002:a9fe:a9fe::1", // 6to4 169.254.169.254
		"2002::1",           // 6to4 0.0.0.0
		"2002:a00:1::1",     // 6to4 10.0.0.1
		"2002:ac10:1::1",    // 6to4 172.16.0.1
		"2002:c0a8:101::1",  // 6to4 192.168.1.1
		"::ffff:127.0.0.1",
		"::ffff:a9fe:a9fe",
		"::ffff:10.0.0.1",
	}
	allowed := []string{
		"64:ff9b::cb00:710a",                 // 203.0.113.10
		"2002:cb00:710a::1",                  // 6to4 203.0.113.10 (public)
		"64:ff9b::1:0:0",                     // first address after 64:ff9b::/96
		"64:ff9a:ffff:ffff:ffff:ffff:7f00:1", // last address before it
		"2001:db8::1",
	}
	cases := []struct {
		name    string
		cidrs   []string
		never   []string
		allowed []string
		refused []string
	}{
		{name: "::/0", cidrs: []string{"::/0"}, allowed: allowed, refused: refused},
		{name: "64:ff9b::/96", cidrs: []string{"64:ff9b::/96"}, allowed: []string{"64:ff9b::cb00:710a"}, refused: refused},
		// An IPv4 scope opens the range, not its NAT64 form (as on Kubernetes).
		{name: "IPv4 scope", cidrs: []string{"::/0", "10.0.0.0/8"},
			allowed: []string{"::ffff:10.0.0.1", "10.0.0.1", "64:ff9b::cb00:710a"},
			refused: []string{"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::ac10:1", "127.0.0.1"}},
		// A scope naming a NAT64 range does not open a denied address in it.
		{name: "NAT64 scope", cidrs: []string{"64:ff9b::a00:0/104", "64:ff9b::a9fe:a9fe/128", "64:ff9b::cb00:7100/120"},
			allowed: []string{"64:ff9b::cb00:710a"},
			refused: []string{"64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "10.0.0.1"}},
		// Never applies to the embedded address whatever the scope.
		{name: "never", cidrs: []string{"::/0", "169.254.0.0/16", "198.51.100.0/24"}, never: []string{"169.254.0.0/16", "198.51.100.0/24"},
			allowed: []string{"64:ff9b::cb00:710a"},
			refused: []string{"64:ff9b::a9fe:a9fe", "169.254.169.254", "64:ff9b::c633:6407", "198.51.100.7"}},
		// IPv4 decisions do not change: a literal needs an IPv4 scope.
		{name: "IPv4 only", cidrs: []string{"10.0.0.0/8", "203.0.113.0/24"},
			allowed: []string{"10.0.0.1", "203.0.113.10", "::ffff:203.0.113.10"},
			refused: []string{"127.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.1", "64:ff9b::a00:1", "64:ff9b::cb00:710a"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := NewEgressPolicy("nat64", nil, c.cidrs, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range c.never {
				p.Never = append(p.Never, netip.MustParsePrefix(n))
			}
			for _, h := range c.allowed {
				if _, err := p.ResolveAndCheck(context.Background(), h); err != nil {
					t.Errorf("ResolveAndCheck(%s) = %v, want allowed", h, err)
				}
				if err := p.CheckURL(context.Background(), "http://"+bracket(h)+"/"); err != nil {
					t.Errorf("CheckURL(%s) = %v, want allowed", h, err)
				}
			}
			for _, h := range c.refused {
				if _, err := p.ResolveAndCheck(context.Background(), bracket(h)); err == nil {
					t.Errorf("ResolveAndCheck(%s) allowed, want denied", h)
				}
				if err := p.CheckURL(context.Background(), "http://"+bracket(h)+":8080/"); err == nil {
					t.Errorf("CheckURL(%s) allowed, want denied", h)
				}
			}
		})
	}
}

// A scope domain answering NAT64 addresses (DNS64) gets the same rule.
func TestEgressPolicyNAT64Answers(t *testing.T) {
	answers := map[string][]string{
		"private.allowed.example": {"64:ff9b::a00:7"},
		"imds.allowed.example":    {"64:ff9b::a9fe:a9fe"},
		"public.allowed.example":  {"64:ff9b::cb00:710a"},
		"mixed.allowed.example":   {"64:ff9b::a9fe:a9fe", "64:ff9b::cb00:710a"},
		"v4mixed.allowed.example": {"64:ff9b::a00:7", "203.0.113.10"},
	}
	p := dnsPolicy(t, []string{"::/0"}, answers)
	ctx := context.Background()
	for _, h := range []string{"private", "imds"} {
		host := h + ".allowed.example"
		if _, err := p.ResolveAndCheck(ctx, host); err == nil {
			t.Errorf("ResolveAndCheck(%s) allowed, want denied", host)
		}
		if err := p.CheckURL(ctx, "https://"+host+"/"); err == nil {
			t.Errorf("CheckURL(%s) allowed, want denied", host)
		}
	}
	if ip, err := p.ResolveAndCheck(ctx, "public.allowed.example"); err != nil || ip.String() != "64:ff9b::cb00:710a" {
		t.Errorf("ResolveAndCheck(public) = %v, %v; want 64:ff9b::cb00:710a", ip, err)
	}
	if err := p.CheckURL(ctx, "https://public.allowed.example/"); err != nil {
		t.Errorf("CheckURL(public) = %v, want allowed", err)
	}
	// The proxy dials only the allowed answer; CheckURL pins nothing and refuses.
	if ip, err := p.ResolveAndCheck(ctx, "mixed.allowed.example"); err != nil || ip.String() != "64:ff9b::cb00:710a" {
		t.Errorf("ResolveAndCheck(mixed) = %v, %v; want 64:ff9b::cb00:710a", ip, err)
	}
	if err := p.CheckURL(ctx, "https://mixed.allowed.example/"); err == nil {
		t.Error("CheckURL(mixed) allowed, want denied")
	}
	if ip, err := p.ResolveAndCheck(ctx, "v4mixed.allowed.example"); err != nil || ip.String() != "203.0.113.10" {
		t.Errorf("ResolveAndCheck(v4mixed) = %v, %v; want 203.0.113.10", ip, err)
	}
	if err := p.CheckURL(ctx, "https://v4mixed.allowed.example/"); err == nil {
		t.Error("CheckURL(v4mixed) allowed, want denied")
	}
	// Without an IPv6 scope a NAT64 answer stays denied.
	if _, err := dnsPolicy(t, nil, answers).ResolveAndCheck(ctx, "public.allowed.example"); err == nil {
		t.Error("ResolveAndCheck(public) without an IPv6 scope allowed, want denied")
	}
}

// The CONNECT, plain HTTP and SOCKS5 handlers dial through DialPinned: a
// refused NAT64 address is never dialled, a public one is dialled as checked.
func TestEgressPolicyNAT64DialPinned(t *testing.T) {
	p := dnsPolicy(t, []string{"::/0"}, map[string][]string{"private.allowed.example": {"64:ff9b::a00:7"}})
	var dialled []string
	p.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialled = append(dialled, addr)
		c, s := net.Pipe()
		s.Close()
		return c, nil
	}
	for _, h := range []string{"64:ff9b::a9fe:a9fe", "[64:ff9b::7f00:1]", "64:ff9b::169.254.169.254", "private.allowed.example"} {
		if _, _, err := p.DialPinned(context.Background(), h, 443, "test"); err == nil {
			t.Errorf("DialPinned(%s) allowed, want denied", h)
		}
	}
	if len(dialled) != 0 {
		t.Fatalf("dialled %v, want nothing", dialled)
	}
	c, _, err := p.DialPinned(context.Background(), "64:ff9b::cb00:710a", 443, "test")
	if err != nil {
		t.Fatalf("DialPinned(public) = %v, want allowed", err)
	}
	c.Close()
	if len(dialled) != 1 || dialled[0] != "[64:ff9b::cb00:710a]:443" {
		t.Fatalf("dialled %v, want [64:ff9b::cb00:710a]:443", dialled)
	}
}

func bracket(h string) string {
	if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
		return "[" + h + "]"
	}
	return h
}

// TestIsNeverAllowedRFC8215And6to4 verifies RFC 8215 local-use NAT64
// (64:ff9b:1::/48) and 6to4 (2002::/16) addresses/prefixes are evaluated
// consistently with well-known NAT64 (64:ff9b::/96) across IsNeverAllowedIP,
// IsNeverAllowedPrefix, ipInScopeCIDR, ResolveAndCheck, and CheckURL.
func TestIsNeverAllowedRFC8215And6to4(t *testing.T) {
	neverIPs := []string{
		"64:ff9b:1::7f00:1",
		"64:ff9b:1::cb00:710a",
		"2002:7f00:1::1",
		"2002:a9fe:1::1",
		"2002::1",
		"2002:a00:1::1",
		"2002:ac10:1::1",
		"2002:c0a8:101::1",
		"2002:6440:1::1",
		"64:ff9b::7f00:1",
	}
	for _, raw := range neverIPs {
		addr := netip.MustParseAddr(raw)
		if !IsNeverAllowedIP(addr) {
			t.Errorf("IsNeverAllowedIP(%s) = false, want true", raw)
		}
	}
	if IsNeverAllowedIP(netip.MustParseAddr("2002:cb00:710a::1")) {
		t.Error("IsNeverAllowedIP(2002:cb00:710a::1) = true, want false for public embedded IPv4")
	}

	neverPrefixes := []string{
		"64:ff9b:1::/48",
		"64:ff9b:1::/64",
		"64:ff9b::/32",
		"2002::/16",
		"2002::/24",
		"2002:7f00::/32",
		"2002:7f00:1::/48",
		"2002:a9fe::/32",
		"2002:a00::/24",
		"2000::/14",
	}
	for _, raw := range neverPrefixes {
		pfx := netip.MustParsePrefix(raw)
		if !IsNeverAllowedPrefix(pfx) {
			t.Errorf("IsNeverAllowedPrefix(%s) = false, want true", raw)
		}
	}
	for _, raw := range []string{"2002:cb00:710a::/48", "2002:cb00:7100::/40", "64:ff9b::cb00:7100/120"} {
		if IsNeverAllowedPrefix(netip.MustParsePrefix(raw)) {
			t.Errorf("IsNeverAllowedPrefix(%s) = true, want false for public embedded IPv4", raw)
		}
	}

	for _, cidrs := range [][]string{
		{"::/0"},
		{"64:ff9b:1::/48", "2002::/16"},
	} {
		p, err := NewEgressPolicy("nat64-6to4", nil, cidrs, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range neverIPs {
			addr := netip.MustParseAddr(raw)
			if p.ipInScopeCIDR(addr) {
				t.Errorf("scope %v: ipInScopeCIDR(%s) = true, want false", cidrs, raw)
			}
			if _, err := p.ResolveAndCheck(context.Background(), raw); err == nil {
				t.Errorf("scope %v: ResolveAndCheck(%s) allowed, want denied", cidrs, raw)
			}
			if err := p.CheckURL(context.Background(), "http://"+bracket(raw)+"/"); err == nil {
				t.Errorf("scope %v: CheckURL(%s) allowed, want denied", cidrs, raw)
			}
		}
		// Public 6to4 stays allowed when covered by scope and not denied.
		const pub6to4 = "2002:cb00:710a::1"
		if !p.ipInScopeCIDR(netip.MustParseAddr(pub6to4)) {
			t.Errorf("scope %v: ipInScopeCIDR(%s) = false, want true", cidrs, pub6to4)
		}
		if _, err := p.ResolveAndCheck(context.Background(), pub6to4); err != nil {
			t.Errorf("scope %v: ResolveAndCheck(%s) = %v, want allowed", cidrs, pub6to4, err)
		}
		if err := p.CheckURL(context.Background(), "http://["+pub6to4+"]/"); err != nil {
			t.Errorf("scope %v: CheckURL(%s) = %v, want allowed", cidrs, pub6to4, err)
		}
	}
}
