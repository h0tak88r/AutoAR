package sandbox

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// A block rule that leaves names alone does so for whole labels only, and for the name alone:
// its address still meets the address rules.
func TestDenyRuleLeavesNamesAlone(t *testing.T) {
	p, err := NewEgressPolicy("7", []string{"gov", "example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spares := " agency.gov xn--mnchen-3ya.gov =www.town.gov "
	if err := p.SetDeny([]DenyRule{{Kind: "fuzzy_domain", Pattern: ".gov", Spares: spares},
		{Kind: "exact_domain", Pattern: "admin.agency.gov"}, {Kind: "cidr", Pattern: "198.51.100.0/24", Spares: spares}}); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"agency.gov": true, "api.agency.gov": true, "a.b.agency.gov": true, "API.Agency.GOV.": true,
		"www.town.gov": true, "town.gov": false, "a.www.town.gov": false,
		"münchen.gov": true, "xn--mnchen-3ya.gov": true,
		"admin.agency.gov": false, // another rule
		"other.gov":        false, "myagency.gov": false, "agency.gov.evil.example": false, "agency.gov.other.gov": false,
		"evil.example/.agency.gov": false, "evil.example@agency.gov": false, "a b.agency.gov": false, "=agency.gov": false,
		"x..agency.gov": false, ".agency.gov": false, "x..other.gov": false, "agency.gov:443": false,
	} {
		if err := p.CheckName(context.Background(), host, 443); (err == nil) != want {
			t.Errorf("%q: %v, want allowed=%v", host, err, want)
		}
	}
	for addr, want := range map[string]bool{"203.0.113.7": true, "198.51.100.7": false, "10.0.0.1": false, "127.0.0.1": false, "169.254.169.254": false} {
		p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(addr)}, nil
		}
		if _, err := p.ResolveAndCheckPort(context.Background(), "api.agency.gov", 443); (err == nil) != want {
			t.Errorf("api.agency.gov at %s: %v, want allowed=%v", addr, err, want)
		}
	}
	for _, names := range []string{"", " ", "  ", " = "} {
		for _, host := range []string{"", ".", "agency.gov", "gov"} {
			if Spared(names, host) {
				t.Errorf("%q covers %q", names, host)
			}
		}
	}
	one, two := []DenyRule{{Kind: "fuzzy_domain", Pattern: ".gov"}}, []DenyRule{{Kind: "fuzzy_domain", Pattern: ".gov", Spares: " agency.gov "}}
	if scopeFingerprint(nil, nil, one) == scopeFingerprint(nil, nil, two) {
		t.Error("a runner keeps its old policy when the names change")
	}
}

// A scope with more names than fit into the proxy's environment does not stop the commands of
// its hunt: the rules then leave no host alone.
func TestDenyRulesLeaveNothingAloneWhenTheyGetTooLong(t *testing.T) {
	for n, want := range map[int]bool{100: true, 1500: false} {
		names := " agency.gov"
		for i := range n {
			names += fmt.Sprintf(" brand%04d.example%02d.com", i, i%7)
		}
		req := ExecRequest{Argv: []string{"true"}, ScopeDomains: []string{"agency.gov"}}
		for _, pattern := range []string{".gov", ".gov.cn", ".edu", ".edu.cn"} {
			req.DenyRules = append(req.DenyRules, DenyRule{Kind: "fuzzy_domain", Pattern: pattern, Spares: names + " "})
		}
		sent := req.DenyRules
		if err := ValidateExecRequest(&req); err != nil {
			t.Fatalf("%d names: %v", n, err)
		}
		p, err := NewEgressPolicy("7", req.ScopeDomains, nil, nil)
		if err == nil {
			err = p.SetDeny(req.DenyRules)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := p.CheckName(t.Context(), "agency.gov", 443); (err == nil) != want || len(req.DenyRules) != 4 || !strings.Contains(sent[0].Spares, " agency.gov ") {
			t.Errorf("%d names, %d rules: %v, want allowed=%v", n, len(req.DenyRules), err, want)
		}
	}
}
