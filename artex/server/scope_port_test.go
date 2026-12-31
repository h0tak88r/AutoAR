package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestEgressDenialsAndGrantedPortScope(t *testing.T) {
	t.Parallel()

	grants := []db.ScopeEgress{
		{Kind: "cidr", Value: "10.0.0.2/32", Port: 19321},
		{Kind: "exact_host", Value: "api.example.com", Port: 8443},
	}

	// Exact port matches; other port or portless check does NOT match a port-restricted grant.
	if !egressGrantedPort("10.0.0.2", 19321, grants) {
		t.Fatal("10.0.0.2:19321 should be marked granted")
	}
	if egressGrantedPort("10.0.0.2", 18431, grants) {
		t.Fatal("10.0.0.2:18431 must NOT be marked granted by port-19321 grant")
	}
	if !egressGrantedPort("api.example.com", 8443, grants) {
		t.Fatal("api.example.com:8443 should be marked granted")
	}
	if egressGrantedPort("api.example.com", 443, grants) {
		t.Fatal("api.example.com:443 must NOT be marked granted by port-8443 grant")
	}

	// egressDenials must key by (host, port) so an allow on api.example.com:8443
	// does NOT erase a pending deny_port on api.example.com:443, and must preserve
	// Port on both deny_port and resolve_failed entries.
	entries := []sandbox.EgressLogEntry{
		{TS: "2026-12-29T10:00:00Z", Host: "10.0.0.2", Port: 18431, Decision: sandbox.EgressDecisionDenyPort},
		{TS: "2026-12-29T10:00:01Z", Host: "api.example.com", Port: 443, Decision: sandbox.EgressDecisionDenyPort},
		{TS: "2026-12-29T10:00:02Z", Host: "api.example.com", Port: 8443, Decision: "allow"},
		{TS: "2026-12-29T10:00:03Z", Host: "missing.example.com", Port: 8443, Decision: sandbox.EgressDecisionResolveFailed},
	}
	denials := egressDenials(entries, grants)
	if len(denials) != 3 {
		t.Fatalf("egressDenials = %+v, want 3 entries (18431 deny_port, 443 deny_port, 8443 resolve_failed)", denials)
	}
	wantByKey := map[string]struct {
		port       int
		approved   bool
		unresolved bool
	}{
		"10.0.0.2":            {port: 18431, approved: false, unresolved: false},
		"api.example.com":     {port: 443, approved: false, unresolved: false},
		"missing.example.com": {port: 8443, approved: false, unresolved: true},
	}
	for _, d := range denials {
		w, ok := wantByKey[d.Host]
		if !ok {
			t.Fatalf("unexpected denial entry: %+v", d)
		}
		if d.Port != w.port || d.Approved != w.approved || d.Unresolved != w.unresolved {
			t.Errorf("denial %+v mismatch, want port=%d approved=%v unresolved=%v", d, w.port, w.approved, w.unresolved)
		}
	}
}

func TestWirePortSplittersAndScopeApprovalTarget(t *testing.T) {
	t.Parallel()

	if h, p := splitWireDomainPort("=api.example.com:8443"); h != "=api.example.com" || p != 8443 {
		t.Errorf("splitWireDomainPort exact = (%q, %d)", h, p)
	}
	if h, p := splitWireDomainPort("example.com"); h != "example.com" || p != 0 {
		t.Errorf("splitWireDomainPort bare = (%q, %d)", h, p)
	}
	if c, p := splitWireCIDRPort("10.0.0.2/32:19321"); c != "10.0.0.2/32" || p != 19321 {
		t.Errorf("splitWireCIDRPort v4 = (%q, %d)", c, p)
	}
	if c, p := splitWireCIDRPort("[2001:db8::1]/128:8443"); c != "2001:db8::1/128" || p != 8443 {
		t.Errorf("splitWireCIDRPort v6 = (%q, %d)", c, p)
	}
	if c, p := splitWireCIDRPort("2001:db8::1/128"); c != "2001:db8::1/128" || p != 0 {
		t.Errorf("splitWireCIDRPort v6 bare = (%q, %d)", c, p)
	}

	if !hostCoveredByScopeDomains("api.example.com", []string{"example.com:8443"}) {
		t.Error("hostCoveredByScopeDomains should match domain suffix ignoring :port")
	}
	if !hostCoveredByScopeDomains("api.example.com", []string{"=api.example.com:8443"}) {
		t.Error("hostCoveredByScopeDomains should match exact host ignoring :port")
	}

	if got := scopeApprovalTarget(db.TaskScope{Kind: "ip", Net: "10.0.0.2/32", Port: 19321}); got != "10.0.0.2/32:19321" {
		t.Errorf("scopeApprovalTarget ip:port = %q", got)
	}
	if got := scopeApprovalTarget(db.TaskScope{Kind: "subdomain", Domain: "api.example.com", Port: 8443}); got != "api.example.com:8443" {
		t.Errorf("scopeApprovalTarget domain:port = %q", got)
	}
}
