package sandbox

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// hostAddrs makes addrs the addresses of this host.
func hostAddrs(t *testing.T, addrs ...string) {
	t.Helper()
	prev := isLocalInterface
	t.Cleanup(func() { isLocalInterface = prev })
	isLocalInterface = func(a netip.Addr) bool {
		for _, raw := range addrs {
			if a.Unmap() == netip.MustParseAddr(raw) {
				return true
			}
		}
		return false
	}
}

func TestNameThatResolvesToThisHost(t *testing.T) {
	hostAddrs(t, "203.0.113.7", "2001:4860::7")
	answers := map[string][]string{
		"other.allowed.example": {"203.0.113.8"},
		"self.allowed.example":  {"203.0.113.7"},
		"self6.allowed.example": {"2001:4860::7"},
		"both.allowed.example":  {"203.0.113.7", "203.0.113.8"},
	}
	for _, c := range []struct {
		name  string
		cidrs []string
		host  string
		want  string // address, or "" for a refusal
	}{
		{"another machine of the same network", nil, "other.allowed.example", "203.0.113.8"},
		{"a scope range covers it", []string{"203.0.113.0/24"}, "self.allowed.example", "203.0.113.7"},
		{"the scope names it", []string{"203.0.113.7/32"}, "203.0.113.7", "203.0.113.7"},
		{"public address of this host", nil, "self.allowed.example", ""},
		{"public IPv6 address of this host", nil, "self6.allowed.example", ""},
		{"scope covers another range", []string{"198.51.100.0/24"}, "self.allowed.example", ""},
		{"the other answer is used", nil, "both.allowed.example", "203.0.113.8"},
	} {
		p := dnsPolicy(t, c.cidrs, answers)
		got, err := p.ResolveAndCheck(context.Background(), c.host)
		if (err == nil) != (c.want != "") || (err == nil && got.String() != c.want) {
			t.Errorf("%s: ResolveAndCheck = %s, %v, want %q", c.name, got, err, c.want)
		}
		if c.want == "" && (err == nil || !strings.Contains(err.Error(), "address of the host ARTEX runs on")) {
			t.Errorf("%s: the refusal does not say why: %v", c.name, err)
		}
		if c.name == "the other answer is used" {
			continue // CheckURL wants every answer allowed
		}
		if err := p.CheckURL(context.Background(), "https://"+c.host+"/"); (err == nil) != (c.want != "") {
			t.Errorf("%s: CheckURL = %v", c.name, err)
		}
	}
}

// A scope that covers the NAT64 prefix does not open the host's own IPv4
// address through it.
func TestNAT64FormOfThisHost(t *testing.T) {
	hostAddrs(t, "203.0.113.7")
	p := dnsPolicy(t, []string{"64:ff9b::/96"}, nil)
	if _, err := p.ResolveAndCheck(context.Background(), "64:ff9b::cb00:7108"); err != nil {
		t.Errorf("another machine refused: %v", err)
	}
	if _, err := p.ResolveAndCheck(context.Background(), "64:ff9b::cb00:7107"); err == nil {
		t.Error("the host's address was reached through NAT64")
	}
}

// A panel policy has no never list; cloud metadata stays closed all the same.
func TestMetadataOverridesScope(t *testing.T) {
	p := dnsPolicy(t, []string{"0.0.0.0/0", "::/0"}, nil)
	for _, host := range []string{"192.0.0.193", "fd00:ec3::1"} {
		if _, err := p.ResolveAndCheck(context.Background(), host); err != nil {
			t.Errorf("%s next to an endpoint refused: %v", host, err)
		}
	}
	for _, host := range []string{"169.254.169.254", "192.0.0.192", "::ffff:192.0.0.192", "64:ff9b::c000:c0",
		"fd00:ec2::254", "fd00:c1::a9fe:a9fe", "fd00:42::42", "fd00:a9fe:a9fe::1", "fd00:100::100:200"} {
		if _, err := p.ResolveAndCheck(context.Background(), host); err == nil {
			t.Errorf("%s reached", host)
		}
	}
}

// The proxy's own test and the list the cluster's network policy uses agree.
func TestDefaultDeniedMatchesClusterList(t *testing.T) {
	for _, raw := range DefaultProxyDeniedCIDRs {
		if first := netip.MustParsePrefix(raw).Addr(); !isDefaultDeniedAddr(first) {
			t.Errorf("%s is in the cluster list, not in the proxy's", raw)
		}
	}
	for _, raw := range []string{"192.0.0.191", "192.0.0.193", "1.1.1.1"} {
		if isDefaultDeniedAddr(netip.MustParseAddr(raw)) {
			t.Errorf("%s is denied", raw)
		}
	}
}
