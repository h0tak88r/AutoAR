package intercept

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// An address of the engine's own passes without a request and without a lookup, unless a
// block rule names it or the rules cannot be read.
func TestFixedURLIsOnlyStoppedByARule(t *testing.T) {
	g := newGate(t)
	const u = "https://raw.example.com/records/1.json"
	if res := CheckFixedURL(g.ctx(), "cve_lookup", u); res != (TargetResult{}) || g.res.total() != 0 {
		t.Errorf("%+v after %d lookups, want it to pass without one", res, g.res.total())
	}
	for _, rule := range []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "raw.example.com"}, {Enabled: true, Kind: "fuzzy_url", Pattern: "/records/"}} {
		g.store.rules = []db.AssetInterceptRule{rule}
		if res := CheckFixedURL(g.ctx(), "cve_lookup", u); res.Code != TargetRuleBlocked {
			t.Errorf("%s: %+v, want %s", rule.Kind, res, TargetRuleBlocked)
		}
	}
	g.store.rules = nil
	g.store.fail["BlockRules"] = errors.New("no connection")
	if res := CheckFixedURL(g.ctx(), "cve_lookup", u); res.Code != TargetGateUnavailable {
		t.Errorf("unreadable rules: %+v, want %s", res, TargetGateUnavailable)
	}
}
