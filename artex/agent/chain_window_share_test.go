package agent

import (
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// chainWindowFacts builds one verified held capability that every required
// capability has a path from, plus n open required capabilities.
func chainWindowFacts(t *testing.T, n int) []*db.Node {
	t.Helper()
	facts := []*db.Node{
		makeTestNode(t, 1, db.KindFact, "confirmed", map[string]any{
			"subtype": db.FactSubtypeCapability, "status": "held", "verified": true,
			"holder": "member", "verb": "read_file", "object": "/etc/app.conf",
			"evidence": "LFI on https://app.example.test/download", "confidence": "observed",
		}),
	}
	for i := 0; i < n; i++ {
		facts = append(facts, makeTestNode(t, int64(100+i), db.KindFact, "confirmed", map[string]any{
			"subtype": db.FactSubtypeCapability, "status": "required", "verified": false,
			"holder": "admin", "verb": "know_credential", "object": fmt.Sprintf("admin_panel_%d", i),
			"evidence": "goal requires admin access", "confidence": "inferred",
		}))
	}
	return facts
}

func countChainRule(chains []UnlockedChain, rule string) int {
	n := 0
	for _, c := range chains {
		if c.RuleID == rule {
			n++
		}
	}
	return n
}

func chainRules(chains []UnlockedChain) []string {
	out := make([]string, 0, len(chains))
	for _, c := range chains {
		out = append(out, c.RuleID)
	}
	return out
}

// TestUnlockedChainsKeepAFindingChainUnderManyCapabilityPaths is the regression
// the window was raised for: capability_path entries sort above every other rule,
// so a graph with many open required capabilities filled the whole window with
// them and dropped the finding-derived chains entirely.
func TestUnlockedChainsKeepAFindingChainUnderManyCapabilityPaths(t *testing.T) {
	t.Parallel()
	findings := []*db.Node{
		makeTestNode(t, 900, db.KindFinding, "confirmed", map[string]any{
			"summary": "Arbitrary file read (LFI) on https://app.example.test/download?file=", "vulnclass": "lfi",
		}),
	}
	chains := perceiveUnlockedChains(chainWindowFacts(t, 12), findings, nil, nil, chainHistory{})
	if got := countChainRule(chains, "lfi_to_secret_or_rce"); got != 1 {
		t.Fatalf("finding chain entries = %d, want 1 (window: %v)", got, chainRules(chains))
	}
	if len(chains) > maxUnlockedChains {
		t.Fatalf("window holds %d entries, want at most %d", len(chains), maxUnlockedChains)
	}
	paths := countChainRule(chains, "capability_path")
	if paths > maxUnlockedChains-1 {
		t.Errorf("capability_path took %d of the window and left no room for the finding chain", paths)
	}
	// The window still fills: the share gives way to the entries that were being
	// pushed out, it does not shrink the window.
	if len(chains) != maxUnlockedChains {
		t.Errorf("window holds %d entries, want %d", len(chains), maxUnlockedChains)
	}
}

// TestUnlockedChainsStillFillWithCapabilityPathsAlone pins that the share does
// not shrink the window when there is nothing else to show.
func TestUnlockedChainsStillFillWithCapabilityPathsAlone(t *testing.T) {
	t.Parallel()
	chains := perceiveUnlockedChains(chainWindowFacts(t, 12), nil, nil, nil, chainHistory{})
	if got := countChainRule(chains, "capability_path"); got != maxUnlockedChains {
		t.Errorf("capability_path entries = %d, want the whole window of %d", got, maxUnlockedChains)
	}
}
