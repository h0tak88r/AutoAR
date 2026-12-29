package intercept

import (
	"context"
	"net/netip"
	"testing"
)

func TestSandboxIdentitiesMatchEveryValidatedAddress(t *testing.T) {
	t.Parallel()
	ip1 := netip.MustParseAddr("203.0.113.7")
	ip2 := netip.MustParseAddr("203.0.113.8")
	base := WithSandboxIdentities(context.Background(), " Example.COM. ", []netip.Addr{ip1, ip2, netip.MustParseAddr("::ffff:203.0.113.7")})
	for _, addr := range []string{"203.0.113.7:443", "203.0.113.8:443", "[::ffff:203.0.113.8]:443"} {
		host, ips, ok := sandboxIdentitiesFor(base, addr)
		if !ok || host != "example.com" || len(ips) != 2 || ips[0] != ip1 || ips[1] != ip2 {
			t.Fatalf("sandboxIdentitiesFor(%q) = (%q, %v, %v)", addr, host, ips, ok)
		}
	}
	if _, _, ok := sandboxIdentitiesFor(base, "203.0.113.9:443"); ok {
		t.Fatal("an address not validated for the host matched the identity")
	}
}
