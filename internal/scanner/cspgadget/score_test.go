package cspgadget

import (
	"strings"
	"testing"
)

func verified(label string) GadgetMatch {
	return GadgetMatch{Label: label, AllowedBy: "https://*.example.org",
		Check: GadgetCheck{GadgetID: label, URL: "https://x.example.org/jsonp?callback=m", Reflected: true, Verified: true}}
}

func TestRankTiers(t *testing.T) {
	ev := []string{"evidence"}
	cases := []struct {
		name     string
		sig      Signals
		wantTier string
		wantKeep bool
	}{
		{"report chain: mermaid + jquery-ujs + verified JSONP",
			Signals{Mermaid: ev, JQueryUJS: ev, Gadgets: []GadgetMatch{verified("g")}, CSPRestricts: true}, TierTop, true},
		{"mermaid + jquery-ujs + no CSP",
			Signals{Mermaid: ev, JQueryUJS: ev, CSPFlags: []string{"csp:none"}}, TierTop, true},
		{"mermaid + jquery-ujs + strict-dynamic",
			Signals{Mermaid: ev, JQueryUJS: ev, CSPRestricts: true, StrictDynamic: true, CSPFlags: []string{"csp:strict-dynamic"}}, TierTop, true},
		{"mermaid + jquery-ujs, CSP blocks every path",
			Signals{Mermaid: ev, JQueryUJS: ev, CSPRestricts: true}, TierHigh, true},
		{"jquery-ujs + verified JSONP, no Mermaid seen",
			Signals{JQueryUJS: ev, Gadgets: []GadgetMatch{verified("g")}, CSPRestricts: true}, TierHigh, true},
		{"mermaid alone under a strict CSP",
			Signals{Mermaid: ev, CSPRestricts: true}, TierMedium, true},
		{"allowed gadget host that does not reflect",
			Signals{Gadgets: []GadgetMatch{{Label: "g", Check: GadgetCheck{}}}, CSPRestricts: true}, TierLow, true},
		{"third-party wildcard only",
			Signals{CSPRestricts: true, CSPFlags: []string{"csp:wildcard-third-party:https://*.example.net"}}, TierLow, true},
		{"no CSP and nothing else is not a lead",
			Signals{CSPFlags: []string{"csp:none"}}, "", false},
		{"unsafe-inline alone is not a lead",
			Signals{CSPRestricts: true, CSPFlags: []string{"csp:unsafe-inline"}}, "", false},
	}
	for _, c := range cases {
		sc, keep := Rank(c.sig)
		if keep != c.wantKeep || (keep && sc.Tier != c.wantTier) {
			t.Errorf("%s: tier=%q keep=%v, want tier=%q keep=%v (signals %v)", c.name, sc.Tier, keep, c.wantTier, c.wantKeep, sc.Signals)
		}
	}
}

func TestRankScriptPathAndScoreOrder(t *testing.T) {
	ev := []string{"e"}
	top, _ := Rank(Signals{Mermaid: ev, JQueryUJS: ev, Gadgets: []GadgetMatch{verified("g")}, CSPRestricts: true})
	if !strings.HasPrefix(top.ScriptPath, "verified JSONP https://x.example.org/") {
		t.Fatalf("script path = %q", top.ScriptPath)
	}
	weaker, _ := Rank(Signals{Mermaid: ev, JQueryUJS: ev, CSPFlags: []string{"csp:none"}})
	if top.Score <= weaker.Score {
		t.Fatalf("a verified gadget should outrank a missing CSP: %d <= %d", top.Score, weaker.Score)
	}
	rs := []HostResult{
		{Host: "b.example.com", Tier: TierHigh, Score: 50},
		{Host: "a.example.com", Tier: TierTop, Score: 60},
		{Host: "c.example.com", Tier: TierHigh, Score: 70},
		{Host: "d.example.com", Tier: TierLow, Score: 99},
	}
	SortResults(rs)
	var order []string
	for _, r := range rs {
		order = append(order, r.Host)
	}
	if got := strings.Join(order, ","); got != "a.example.com,c.example.com,b.example.com,d.example.com" {
		t.Fatalf("order = %s", got)
	}
}

func TestHuntHint(t *testing.T) {
	r := HostResult{Host: "app.example.com", Tier: TierTop, Mermaid: []string{"x"}, ScriptPath: "verified JSONP https://x.example.org/j"}
	h := HuntHint(r)
	for _, want := range []string{"Candidate only", "test_accounts action=list target=app.example.com", "scope_check app.example.com", "own victim account", "verified JSONP https://x.example.org/j"} {
		if !strings.Contains(h, want) {
			t.Errorf("hint misses %q:\n%s", want, h)
		}
	}
	if HuntHint(HostResult{Host: "x.example.com", Tier: TierMedium}) != "" {
		t.Fatal("medium and low tiers get no hunt hint")
	}
}
