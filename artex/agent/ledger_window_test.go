package agent

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// addOrdinaryFacts writes enough facts to push what came before out of a window
// of n facts.
func addOrdinaryFacts(t *testing.T, s *db.ExplorationStore, n int) {
	t.Helper()
	for i := range n {
		addGuardNode(t, s, db.KindFact, map[string]any{"summary": fmt.Sprintf("ordinary observation %d", i)}, "confirmed")
	}
}

// What a task decided holds however many facts follow: the overview shows it, the
// checks of add_intent refuse on it, and nothing is recorded twice.
func TestLedgerOutlivesTheFactWindow(t *testing.T) {
	SetCapabilityStrictMode(true)
	defer ResetCapabilityStrictMode()
	s := guardTaskStore(t)
	planner := NewToolSet(s, "planner")
	planner.SetGateConstantStrict(true)
	const host = "app.example.test"
	capability := func(status, verb string) int64 {
		return addGuardNode(t, s, db.KindFact, map[string]any{"subtype": db.FactSubtypeCapability, "status": status, "holder": "attacker",
			"verb": verb, "object": "https://" + host + "/" + verb, "verified": status == "held", "close_reason": "unreachable"}, "confirmed")
	}
	closed := capability("closed", "write_file")
	required := capability("required", "act_as_admin")
	held := capability("held", "read_database")
	hypothesis := addGuardNode(t, s, db.KindFact, map[string]any{"subtype": db.FactSubtypeHypothesis, "status": "closed",
		"hypothesis": "Guess the backup password", "close_reason": "negative_sweep"}, "confirmed")
	open := addGuardNode(t, s, db.KindFact, map[string]any{"subtype": db.FactSubtypeHypothesis, "status": "open",
		"hypothesis": "The /old/login gate depends on a header"}, "confirmed")
	gate, err := RecordGateConstantFact(s, 0, GateConstantRecord{Host: host, Path: "/vault", Status: 403, BodyHash: "aa", SampleCount: 9})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recordDiscoveryCoverageFact(s, 0, host, DiscoveryArtifact{
		WordlistRun: DiscoveryWordlistRun{Wordlist: "api.txt", EntriesTested: 500}, NestedPaths: []string{"/a/b"},
		ParametersTested: []string{"id"}, MethodMatrix: []string{"GET /a: 200"}, StaticDocsJSReviewed: []string{"app.js"}}); err != nil {
		t.Fatal(err)
	}
	addOrdinaryFacts(t, s, 1001) // more than the 500 of the ledgers and the 1000 of unlocked_chains

	ov := planner.graphOverviewDataFor(t.Context(), true)
	for key, id := range map[string]int64{"capabilities_closed": closed, "capabilities_required": required, "capabilities_held": held,
		"closed_hypotheses": hypothesis, "open_hypotheses": open, "gate_constants": gate} {
		list, _ := ov[key].([]map[string]any)
		if len(list) != 1 || list[0]["id"] != id || ov[key+"_total"] != nil {
			t.Errorf("%s = %v, want node %d", key, list, id)
		}
	}
	chains, _ := ov["unlocked_chains"].([]UnlockedChain)
	if want := fmt.Sprintf("capability_path#%d:read_database-to-act_as_admin", required); !slices.Contains(chainIDs(chains), want) {
		t.Errorf("unlocked_chains = %v, want %s", chainIDs(chains), want)
	}

	raw := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	gains := []json.RawMessage{raw("x")}
	for name, tc := range map[string]struct {
		item intentItem
		want string
	}{
		"closed hypothesis": {intentItem{Summary: "Guess the backup password", Gains: gains}, "is closed"},
		"closed capability": {intentItem{Summary: "Drop a file", Gains: gains, Consumes: []json.RawMessage{raw(closed)}}, "closed capability"},
		"gate constant":     {intentItem{Summary: "Forge a session for https://" + host + "/vault", Gains: gains}, "gate_constant fact"},
	} {
		if _, err := planner.addOneIntent(tc.item); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: add_intent answered %v, want a refusal with %q", name, err, tc.want)
		}
	}

	// Recorded once: the same gate, the same grant, the same held capability.
	if id, err := RecordGateConstantFact(s, 0, GateConstantRecord{Host: host, Path: "/vault", Status: 403, BodyHash: "aa", SampleCount: 9}); err != nil || id != gate {
		t.Errorf("the gate constant is recorded again as %d (%v), want %d", id, err, gate)
	}
	proof := addGuardNode(t, s, db.KindFinding, map[string]any{"vulnclass": "sqli", "summary": "in search"}, "confirmed")
	res := planner.grantCapabilities([]capabilityGrant{{Verb: "read_database", Object: "https://" + host + "/read_database"}}, proof, 0, true, "", nil)
	if len(res) != 1 || res[0]["id"] != held || res[0]["already_held"] != true {
		t.Errorf("grant = %v, want the capability %d already held", res, held)
	}
	out := callGuardTool(t, planner.recordCapability(), fmt.Sprintf(`{"status":"held","holder":"attacker","verb":"read_database","object":"https://%s/read_database","evidence":"e","confidence":"observed","proving_ids":[%d]}`, host, proof))
	if !strings.Contains(out.Flatten(), "already_held") {
		t.Errorf("record_capability = %s, want it already held", out.Flatten())
	}
	// A new gate constant still closes the old hypothesis about it.
	if _, err := RecordGateConstantFact(s, 0, GateConstantRecord{Host: host, Path: "/old/login", Status: 403, BodyHash: "bb", SampleCount: 9}); err != nil {
		t.Fatal(err)
	}
	if opened, _ := planner.hypothesisOverview(); len(opened) != 0 {
		t.Errorf("the hypothesis about the gate stays open: %v", opened)
	}
	if !hasCompleteDiscoveryCoverageForClaim(s, "routes exhausted on "+host) {
		t.Error("the discovery record of the host is forgotten")
	}
}

// The ledger is the one of the task, and a capability that is still in the window
// of facts is not counted twice.
func TestLedgerIsReadOncePerTask(t *testing.T) {
	s, other := guardTaskStore(t), guardTaskStore(t)
	capability := func(status, verb string) {
		addGuardNode(t, s, db.KindFact, map[string]any{"subtype": db.FactSubtypeCapability, "status": status, "holder": "attacker",
			"verb": verb, "object": "https://app.example.test/" + verb, "verified": status == "held"}, "confirmed")
	}
	capability("held", "read_database")
	addOrdinaryFacts(t, s, 1001)
	capability("required", "act_as_admin")
	if got, err := other.FactsBySubtype(db.FactSubtypeCapability); err != nil || len(got) != 0 {
		t.Fatalf("another task reads %d capabilities (%v), want none", len(got), err)
	}
	chains, _ := NewToolSet(s, "planner").graphOverviewDataFor(t.Context(), true)["unlocked_chains"].([]UnlockedChain)
	if ids := chainIDs(chains); len(ids) != 1 || !strings.Contains(ids[0], ":read_database-to-act_as_admin") {
		t.Fatalf("unlocked_chains = %v, want the path once", ids)
	}
}

// A prompt shows the newest entries and says how many there are. The checks and
// unlocked_chains use them all.
func TestLedgerViewIsBounded(t *testing.T) {
	s := guardTaskStore(t)
	planner := NewToolSet(s, "planner")
	const extra = 7
	add := func(payload map[string]any) (ids []int64) {
		for i := range ledgerViewMax + extra {
			p := map[string]any{"status": "held", "holder": "attacker", "verified": true, "object": fmt.Sprintf("https://app.example.test/%d", i)}
			for k, v := range payload {
				p[k] = v
			}
			ids = append(ids, addGuardNode(t, s, db.KindFact, p, "confirmed"))
		}
		return ids
	}
	first := addGuardNode(t, s, db.KindFact, map[string]any{"subtype": db.FactSubtypeCapability, "status": "held", "holder": "attacker",
		"verb": "read_database", "object": "https://app.example.test/db", "verified": true}, "confirmed")
	held := add(map[string]any{"subtype": db.FactSubtypeCapability, "verb": "list_images"})
	required := addGuardNode(t, s, db.KindFact, map[string]any{"subtype": db.FactSubtypeCapability, "status": "required", "holder": "attacker",
		"verb": "act_as_admin", "object": "https://app.example.test/admin"}, "confirmed")
	hypotheses := add(map[string]any{"subtype": db.FactSubtypeHypothesis, "status": "closed", "hypothesis": "h", "close_reason": "negative"})

	ov := planner.graphOverviewDataFor(t.Context(), true)
	for key, want := range map[string]struct {
		newest int64
		total  int
	}{"capabilities_held": {held[len(held)-1], len(held) + 1}, "closed_hypotheses": {hypotheses[len(hypotheses)-1], len(hypotheses)}} {
		list, _ := ov[key].([]map[string]any)
		if len(list) != ledgerViewMax || list[0]["id"] != want.newest || ov[key+"_total"] != want.total {
			t.Errorf("%s shows %d entries, total %v, want %d of %d from node %d", key, len(list), ov[key+"_total"], ledgerViewMax, want.total, want.newest)
		}
		if compact := compactPlannerControlOverview(ov); compact[key+"_total"] != want.total {
			t.Errorf("the compact view leaves out %s_total", key)
		}
	}
	if ov["capabilities_required_total"] != nil {
		t.Error("a total is given for a list shown in full")
	}
	chains, _ := ov["unlocked_chains"].([]UnlockedChain)
	want := fmt.Sprintf("capability_path#%d:read_database-to-act_as_admin", required)
	i := slices.IndexFunc(chains, func(c UnlockedChain) bool { return c.ID == want })
	if i < 0 || chains[i].EvidenceNodeIDs[0] != first {
		t.Errorf("unlocked_chains = %v, want a path from capability %d, which the view leaves out", chainIDs(chains), first)
	}
	env := newDataEnvelope()
	if _, outside := splitFrames(t, renderOverviewSections(ov, env), env.nonce); !strings.Contains(outside, `"capabilities_held_total"`) || strings.Contains(outside, "list_images") {
		t.Errorf("the total goes outside the frame and the entries stay in it: %s", outside)
	}

	brief := planner.taskBriefData(t.Context())
	if len(brief.CapabilitiesHeld) != ledgerViewMax || brief.LedgerTotals["capabilities_held"] != len(held)+1 || len(brief.LedgerTotals) != 1 {
		t.Errorf("task brief shows %d held capabilities, totals %v", len(brief.CapabilitiesHeld), brief.LedgerTotals)
	}
	if text := renderWorkerTaskBrief(brief, env); !strings.Contains(text, fmt.Sprintf(`"ledger_totals":{"capabilities_held":%d}`, len(held)+1)) {
		t.Error("the worker does not see that the list is cut")
	}
}
