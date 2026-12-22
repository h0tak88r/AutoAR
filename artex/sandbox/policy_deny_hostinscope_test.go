package sandbox

import "testing"

// HostInScope answers a declaration check without DNS (network_access uses
// it to tell the model a target is already allowed). A literal address a
// block rule covers is not in scope, whatever scope CIDR contains it.
func TestHostInScopeRefusesDeniedLiteralAddresses(t *testing.T) {
	p, err := NewEgressPolicy("deny-literal", []string{"example.com"}, []string{"203.0.113.0/24", "2001:db8:1::/48"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetDeny([]DenyRule{
		{Kind: "exact_ip", Pattern: "203.0.113.9"},
		{Kind: "cidr", Pattern: "203.0.113.128/25"},
		{Kind: "exact_ip", Pattern: "2001:db8:1::9"},
		{Kind: "cidr", Pattern: "2001:db8:1:ff00::/56"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{
		"203.0.113.9",          // exact_ip
		"203.0.113.128",        // first address of the blocked CIDR
		"203.0.113.200",        // inside the blocked CIDR
		"::ffff:203.0.113.9",   // IPv4-mapped form of a blocked address
		"::ffff:203.0.113.200", // IPv4-mapped form inside the blocked CIDR
		"2001:db8:1::9",        // exact_ip, IPv6
		"2001:db8:1:ff01::1",   // inside the blocked IPv6 CIDR
	} {
		if p.HostInScope(host) {
			t.Errorf("HostInScope(%q) = true for an address a block rule covers", host)
		}
	}
	for _, host := range []string{"203.0.113.10", "203.0.113.127", "2001:db8:1::10", "www.example.com"} {
		if !p.HostInScope(host) {
			t.Errorf("HostInScope(%q) = false, want true: no block rule covers it", host)
		}
	}
	// Without block rules the answer is the scope's alone.
	plain, err := NewEgressPolicy("deny-literal", nil, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !plain.HostInScope("203.0.113.9") || plain.HostInScope("198.51.100.1") {
		t.Fatal("HostInScope changed for a policy without block rules")
	}
}
