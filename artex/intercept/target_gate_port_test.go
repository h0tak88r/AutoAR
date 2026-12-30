package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestTargetGatePortRestrictedIPGrant(t *testing.T) {
	t.Parallel()

	g := newGate(t)
	g.store.grants = []db.ScopeEgress{
		{Kind: "cidr", Value: "10.0.0.2/32", Port: 19321},
	}

	// Allowed: exact granted IP + port 19321.
	g.passes("exact granted IP:port", g.fetch("http://10.0.0.2:19321/api"))

	// Denied (must prompt): different port 18431 on the same IP.
	req := g.requests("other port on same IP", g.fetch("http://10.0.0.2:18431/api"))
	if req.Host != "10.0.0.2" || req.Port != 18431 {
		t.Fatalf("got request %+v, want 10.0.0.2:18431", req)
	}

	// Denied (must prompt): default http (80) and https (443) ports on 10.0.0.2.
	for _, tc := range []struct {
		url      string
		wantPort int
	}{
		{"http://10.0.0.2/", 80},
		{"https://10.0.0.2/", 443},
	} {
		r := g.requests(tc.url, g.fetch(tc.url))
		if r.Host != "10.0.0.2" || r.Port != tc.wantPort {
			t.Fatalf("%s: got request %+v, want port %d", tc.url, r, tc.wantPort)
		}
	}

	// Denied (must prompt): portless tool call (port 0, e.g. nmap) must NOT be covered by a single-port grant.
	r := g.requests("portless bash nmap", g.check("Bash", `{"command":"nmap 10.0.0.2"}`))
	if r.Host != "10.0.0.2" {
		t.Fatalf("portless bash: got request %+v, want host 10.0.0.2", r)
	}
}

func TestTargetGatePortRestrictedDomainAndCIDRGrants(t *testing.T) {
	t.Parallel()

	g := newGate(t)
	g.store.grants = []db.ScopeEgress{
		{Kind: "domain", Value: "api.example.com", Port: 8443},
		{Kind: "cidr", Value: "10.0.0.0/24", Port: 8080},
	}
	g.res.answers["api.example.com"] = []string{"93.184.216.34"}

	// Domain grant on port 8443 -> approved; default 443 & 80 -> must prompt.
	g.passes("domain grant port 8443", g.fetch("https://api.example.com:8443/v1"))
	if r := g.requests("domain grant port 443", g.fetch("https://api.example.com/v1")); r.Port != 443 {
		t.Fatalf("api.example.com:443 got %+v, want port 443", r)
	}
	if r := g.requests("domain grant port 80", g.fetch("http://api.example.com/v1")); r.Port != 80 {
		t.Fatalf("api.example.com:80 got %+v, want port 80", r)
	}

	// CIDR on granted port 8080 -> approved; 9090 -> must prompt.
	g.passes("cidr port 8080", g.fetch("http://10.0.0.9:8080/health"))
	if r := g.requests("cidr port 9090", g.fetch("http://10.0.0.9:9090/health")); r.Port != 9090 {
		t.Fatalf("10.0.0.9:9090 got %+v, want port 9090", r)
	}

	// Union of two port grants on same IP: both pass, third port prompts.
	gUnion := newGate(t)
	gUnion.store.grants = []db.ScopeEgress{
		{Kind: "cidr", Value: "10.0.0.2/32", Port: 19321},
		{Kind: "cidr", Value: "10.0.0.2/32", Port: 19322},
	}
	gUnion.passes("union port 19321", gUnion.fetch("http://10.0.0.2:19321/"))
	gUnion.passes("union port 19322", gUnion.fetch("http://10.0.0.2:19322/"))
	gUnion.requests("union port 18431", gUnion.fetch("http://10.0.0.2:18431/"))

	// Portless grant preserves 100% existing behavior (covers all ports including port 0).
	gAll := newGate(t)
	gAll.store.grants = []db.ScopeEgress{{Kind: "cidr", Value: "10.0.0.2/32", Port: 0}}
	gAll.passes("portless grant 19321", gAll.fetch("http://10.0.0.2:19321/"))
	gAll.passes("portless grant 18431", gAll.fetch("http://10.0.0.2:18431/"))
	gAll.passes("portless grant bash nmap", gAll.check("Bash", `{"command":"nmap 10.0.0.2"}`))

	// Grant digest changes when port changes so cache never conflates different ports.
	d0 := canonicalGrantDigest([]db.ScopeEgress{{Kind: "cidr", Value: "10.0.0.2/32", Port: 0}})
	d1 := canonicalGrantDigest([]db.ScopeEgress{{Kind: "cidr", Value: "10.0.0.2/32", Port: 19321}})
	d2 := canonicalGrantDigest([]db.ScopeEgress{{Kind: "cidr", Value: "10.0.0.2/32", Port: 19322}})
	if d0 == d1 || d1 == d2 || d0 == d2 {
		t.Fatalf("canonicalGrantDigest did not distinguish ports: d0=%s d1=%s d2=%s", d0, d1, d2)
	}
}
