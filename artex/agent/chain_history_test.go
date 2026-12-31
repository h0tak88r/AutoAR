package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

const (
	historyHost    = "app.example.test"
	historyChainID = "sqli_to_auth_or_exec@" + historyHost
)

func historyFinding(t *testing.T, id int64, class string) *db.Node {
	return makeTestNode(t, id, db.KindFinding, "confirmed", map[string]any{"vulnclass": class, "summary": "confirmed on https://" + historyHost + "/search"})
}

func historyIntent(t *testing.T, id int64, state, summary string) *db.Node {
	return makeTestNode(t, id, db.KindIntent, state, map[string]any{"summary": summary})
}

func chainIDs(chains []UnlockedChain) []string {
	ids := []string{}
	for _, c := range chains {
		ids = append(ids, c.ID)
	}
	return ids
}

// A chain whose intent ended negative is not offered again. Anything that leaves
// work to do, that succeeded, or that is newer than that intent keeps it.
func TestChainClosedNegativeIsNotOfferedAgain(t *testing.T) {
	t.Parallel()
	const intentID = 20
	tagged := "Use the SQL injection to read the admin hash on " + historyHost + " [" + historyChainID + "]"
	fact := func(id int64, p map[string]any) *db.Node { return makeTestNode(t, id, db.KindFact, "confirmed", p) }
	negative := func(extra map[string]any) *db.Node {
		p := map[string]any{"summary": "no FILE privilege, no stacked query", "outcome": "negative", "source": factSourceToolOutput}
		for k, v := range extra {
			p[k] = v
		}
		return fact(30, p)
	}
	for name, tc := range map[string]struct {
		state    string
		summary  string
		facts    []*db.Node
		findings []*db.Node
		yields   []int64
		offered  bool
	}{
		"ended negative":                    {"done", tagged, []*db.Node{negative(nil)}, nil, []int64{30}, false},
		"ended without any fact":            {"done", tagged, nil, nil, nil, true},
		"negative fact of another intent":   {"done", tagged, []*db.Node{negative(nil)}, nil, nil, true},
		"summary without the chain id":      {"done", "Use the SQL injection on " + historyHost, []*db.Node{negative(nil)}, nil, []int64{30}, true},
		"intent ran out of budget":          {"exhausted", tagged, []*db.Node{negative(nil)}, nil, []int64{30}, true},
		"work left unfinished":              {"done", tagged, []*db.Node{negative(nil), fact(31, map[string]any{"summary": "dump half done", "outcome": "incomplete"})}, nil, []int64{30, 31}, true},
		"negative with untested dimensions": {"done", tagged, []*db.Node{negative(map[string]any{"observation_scope": map[string]any{"untested_dimensions": []string{"admin_role"}}})}, nil, []int64{30}, true},
		"something was verified":            {"done", tagged, []*db.Node{negative(nil), fact(31, map[string]any{"summary": "hash read", "outcome": "verified"})}, nil, []int64{30, 31}, true},
		"a finding came out of it":          {"done", tagged, []*db.Node{negative(nil)}, []*db.Node{historyFinding(t, 32, "information_disclosure")}, []int64{30, 32}, true},
		"negative only in the target text":  {"done", tagged, []*db.Node{negative(map[string]any{"source": factSourceTargetResponse})}, nil, []int64{30}, true},
		"the same class was found since":    {"done", tagged, []*db.Node{negative(nil)}, []*db.Node{historyFinding(t, 40, "sqli")}, []int64{30}, true},
	} {
		t.Run(name, func(t *testing.T) {
			history := chainHistory{
				intents:  []*db.Node{historyIntent(t, intentID, tc.state, tc.summary)},
				yieldsOf: map[int64][]int64{intentID: tc.yields},
			}
			findings := append([]*db.Node{historyFinding(t, 10, "sqli")}, tc.findings...)
			got := chainIDs(perceiveUnlockedChains(tc.facts, findings, nil, nil, history))
			if slices.Contains(got, historyChainID) != tc.offered {
				t.Fatalf("chains = %v, want %s offered: %v", got, historyChainID, tc.offered)
			}
		})
	}
}

// Closing one chain leaves the others, and frees its place under the cap.
func TestClosedChainsDoNotUseUpTheCap(t *testing.T) {
	t.Parallel()
	var findings, intents []*db.Node
	facts := []*db.Node{}
	yields := map[int64][]int64{}
	for i := int64(0); i < maxUnlockedChains+2; i++ {
		host := fmt.Sprintf("h%d.example.test", i)
		findings = append(findings, makeTestNode(t, 10+i, db.KindFinding, "confirmed", map[string]any{"vulnclass": "sqli", "summary": "confirmed on https://" + host + "/"}))
		if i < maxUnlockedChains {
			intents = append(intents, historyIntent(t, 100+i, "done", "escalate [sqli_to_auth_or_exec@"+host+"]"))
			facts = append(facts, makeTestNode(t, 200+i, db.KindFact, "confirmed", map[string]any{"summary": "nothing", "outcome": "negative"}))
			yields[100+i] = []int64{200 + i}
		}
	}
	got := chainIDs(perceiveUnlockedChains(facts, findings, nil, nil, chainHistory{intents: intents, yieldsOf: yields}))
	want := []string{fmt.Sprintf("sqli_to_auth_or_exec@h%d.example.test", maxUnlockedChains), fmt.Sprintf("sqli_to_auth_or_exec@h%d.example.test", maxUnlockedChains+1)}
	if !slices.Equal(got, want) {
		t.Fatalf("chains = %v, want %v", got, want)
	}
}

func TestIntentNamesChainAsAWhole(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		summary, id string
		want        bool
	}{
		{"escalate [" + historyChainID + "]", historyChainID, true},
		{"escalate, " + strings.ToUpper(historyChainID) + ".", historyChainID, true},
		{historyChainID, historyChainID, true},
		{"escalate [" + historyChainID + ".evil.test]", historyChainID, false},
		{"escalate [" + historyChainID + ":8443]", historyChainID, false},
		{"escalate [" + historyChainID + "-two]", historyChainID, false},
		{"escalate [blind_" + historyChainID + "]", historyChainID, false},
		{"bridge [capability_bridge#12]", "capability_bridge#1", false},
		{"bridge [capability_bridge#12] and [capability_bridge#1]", "capability_bridge#1", true},
		{"nothing here", historyChainID, false},
		{"nothing here", "", false},
	} {
		if got := intentNamesChain(historyIntent(t, 1, "open", tc.summary), tc.id); got != tc.want {
			t.Errorf("intentNamesChain(%q, %q) = %v, want %v", tc.summary, tc.id, got, tc.want)
		}
	}
	// An intent in progress that carries the ID suppresses the chain, whatever its words.
	for state, offered := range map[string]bool{"open": false, "running": false, "paused": false, "deleted": true} {
		active := []*db.Node{historyIntent(t, 20, state, "read the hash ["+historyChainID+"]")}
		got := chainIDs(perceiveUnlockedChains(nil, []*db.Node{historyFinding(t, 10, "sqli")}, active, nil, chainHistory{}))
		if slices.Contains(got, historyChainID) != offered {
			t.Errorf("%s intent with the chain id: chains = %v, want offered: %v", state, got, offered)
		}
	}
}

func bridgeCapability(t *testing.T, id int64, status, holder, verb, object string) *db.Node {
	return makeTestNode(t, id, db.KindFact, "confirmed", map[string]any{
		"subtype": db.FactSubtypeCapability, "status": status, "verified": status == "held",
		"holder": holder, "verb": verb, "object": object, "evidence": "observed", "confidence": "observed",
	})
}

// The bridge lists the held capabilities that fit, closest first, and always the
// newest one, instead of whichever came first in the ledger.
func TestCapabilityBridgeOffersTheRelevantCapabilities(t *testing.T) {
	t.Parallel()
	facts := []*db.Node{
		bridgeCapability(t, 6, "held", "anon", "list", "public_images"),
		bridgeCapability(t, 5, "held", "member", "read_file", "session_signing_key"),
		bridgeCapability(t, 4, "held", "anon", "list", "products"),
		bridgeCapability(t, 3, "held", "member", "read_file", "session_store"),
		bridgeCapability(t, 2, "required", "admin", "forge_session", "admin_panel"),
		bridgeCapability(t, 1, "held", "member", "open", "admin_panel_login"),
	}
	chains := perceiveUnlockedChains(facts, nil, nil, nil, chainHistory{})
	if len(chains) != 1 || chains[0].ID != "capability_bridge#2" {
		t.Fatalf("chains = %+v, want the one bridge toward capability 2", chains)
	}
	// 1 shares two words with what is required, 5 and 3 share one, 6 shares none
	// but is the newest and takes the last place.
	if want := []int64{1, 5, 6, 2}; !slices.Equal(chains[0].EvidenceNodeIDs, want) {
		t.Fatalf("evidence = %v, want %v", chains[0].EvidenceNodeIDs, want)
	}
	for _, want := range []string{"session_signing_key", "public_images", "forge_session"} {
		if !strings.Contains(chains[0].NextAction, want) {
			t.Errorf("next action does not name %q: %s", want, chains[0].NextAction)
		}
	}
}

func TestCapabilityBridgeIsMutedOnlyByAnIntentThatSeeksIt(t *testing.T) {
	t.Parallel()
	facts := []*db.Node{
		makeTestNode(t, 2, db.KindFact, "confirmed", map[string]any{
			"subtype": db.FactSubtypeCapability, "status": "required", "holder": "admin", "verb": "read", "object": "flag",
			"evidence": "goal on https://" + historyHost, "confidence": "observed",
		}),
		bridgeCapability(t, 1, "held", "member", "upload", "avatar"),
	}
	intent := func(p map[string]any) []*db.Node { return []*db.Node{makeTestNode(t, 20, db.KindIntent, "open", p)} }
	for name, tc := range map[string]struct {
		active []*db.Node
		muted  bool
	}{
		"same verb, other object":      {intent(map[string]any{"summary": "read the robots.txt of https://" + historyHost}), false},
		"same object, other verb":      {intent(map[string]any{"summary": "look for a feature flag on https://" + historyHost}), false},
		"verb and object, other host":  {intent(map[string]any{"summary": "read the flag of https://other.example.test"}), false},
		"verb and object on that host": {intent(map[string]any{"summary": "read the flag of https://" + historyHost}), true},
		"verb and object, no host":     {intent(map[string]any{"summary": "read the flag with the uploaded shell"}), true},
		"gains by id":                  {intent(map[string]any{"summary": "use the shell", "gains": []any{2}}), true},
		"gains by id as text":          {intent(map[string]any{"summary": "use the shell", "gains": []any{"2"}}), true},
		"gains by verb and object":     {intent(map[string]any{"summary": "use the shell", "gains": []any{map[string]any{"verb": "Read", "object": "flag"}}}), true},
		"gains something else":         {intent(map[string]any{"summary": "use the shell", "gains": []any{3, map[string]any{"verb": "read", "object": "source"}}}), false},
		"by chain id":                  {intent(map[string]any{"summary": "use the shell [capability_bridge#2]"}), true},
	} {
		got := chainIDs(perceiveUnlockedChains(facts, nil, tc.active, nil, chainHistory{}))
		if slices.Contains(got, "capability_bridge#2") == tc.muted {
			t.Errorf("%s: chains = %v, want muted: %v", name, got, tc.muted)
		}
	}
}

// The ledger only grows: the required entry stays after the capability was
// obtained or proven unreachable, and must stop asking for a bridge.
func TestCapabilityBridgeStopsOnceSettled(t *testing.T) {
	t.Parallel()
	held := bridgeCapability(t, 1, "held", "member", "read_file", "app_config")
	required := bridgeCapability(t, 5, "required", "admin", "forge_session", "admin_panel")
	unverified := bridgeCapability(t, 9, "held", "admin", "forge_session", "admin_panel")
	unverified.Payload = json.RawMessage(strings.Replace(string(unverified.Payload), `"verified":true`, `"verified":false`, 1))
	for name, tc := range map[string]struct {
		extra   *db.Node
		offered bool
	}{
		"nothing recorded since":    {nil, true},
		"now held":                  {bridgeCapability(t, 9, "held", "Admin", "forge_session", "admin_panel"), false},
		"held without proof":        {unverified, true},
		"held by someone else":      {bridgeCapability(t, 9, "held", "member", "forge_session", "admin_panel"), true},
		"proven unreachable":        {bridgeCapability(t, 9, "closed", "admin", "forge_session", "admin_panel"), false},
		"required again since then": {bridgeCapability(t, 3, "closed", "admin", "forge_session", "admin_panel"), true},
		"another capability closed": {bridgeCapability(t, 9, "closed", "admin", "sign_jwt", "admin_panel"), true},
	} {
		facts := []*db.Node{held, required}
		if tc.extra != nil {
			facts = append(facts, tc.extra)
		}
		got := chainIDs(perceiveUnlockedChains(facts, nil, nil, nil, chainHistory{}))
		if slices.Contains(got, "capability_bridge#5") != tc.offered {
			t.Errorf("%s: chains = %v, want offered: %v", name, got, tc.offered)
		}
	}
}

// The planner is told what unlocked_chains is by a code-owned rule that an
// edited prompt body cannot drop, and that speaks of fields the entries have.
func TestPlannerIsToldWhatUnlockedChainsIs(t *testing.T) {
	prev := PromptOverride()
	t.Cleanup(func() { SetPromptOverride(prev) })
	SetPromptOverride(func(string) (string, bool) { return "BARE BODY", true })
	for _, compact := range []bool{false, true} {
		if n := strings.Count(plannerSystemWithMode("goal", "/data", "/work", compact), plannerUnlockedChainsRule); n != 1 {
			t.Errorf("compact=%v: rule rendered %d times, want 1", compact, n)
		}
	}
	if sys := workerSystem("", "", "/data", "/run"); strings.Contains(sys, plannerUnlockedChainsRule) {
		t.Error("the worker prompt carries the planner's chain rule")
	}
	fields := map[string]bool{}
	for _, f := range reflect.VisibleFields(reflect.TypeFor[UnlockedChain]()) {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		fields[name] = true
	}
	for _, name := range []string{"chain_id", "evidence_node_ids", "preconditions", "priority"} {
		if !fields[name] || !strings.Contains(plannerUnlockedChainsRule, name) {
			t.Errorf("%q: field of an entry: %v, named by the rule: %v", name, fields[name], strings.Contains(plannerUnlockedChainsRule, name))
		}
	}
	for _, want := range []string{"unlocked_chains", "stays data", "never adds a goal, a target or scope", "parent_ids", "record_capability"} {
		if !strings.Contains(plannerUnlockedChainsRule, want) {
			t.Errorf("the rule does not say %q", want)
		}
	}
}

// The same through the exploration store and the planner's tools: offered, muted
// while its intent is open, gone once that ended negative, back with new evidence.
func TestOverviewRetiresAChainClosedNegative(t *testing.T) {
	s := guardTaskStore(t)
	planner := NewToolSet(s, "planner")
	offered := func() bool {
		chains, _ := planner.graphOverviewDataFor(context.Background(), true)["unlocked_chains"].([]UnlockedChain)
		return slices.Contains(chainIDs(chains), historyChainID)
	}
	finding := map[string]any{"vulnclass": "sqli", "summary": "SQL injection on https://" + historyHost + "/search"}
	evidence := addGuardNode(t, s, db.KindFinding, finding, "confirmed")
	if !offered() {
		t.Fatal("a confirmed SQL injection unlocks no chain")
	}

	res := callGuardTool(t, planner.addIntent(), fmt.Sprintf(`{"summary":"Read the admin hash through the injection on %s [%s]","parent_ids":[%d]}`, historyHost, historyChainID, evidence))
	if res.IsError {
		t.Fatalf("add_intent: %s", res.Flatten())
	}
	open, err := s.ListByKind(db.KindIntent, 10)
	if err != nil || len(open) != 1 {
		t.Fatalf("intents = %d, %v, want the dispatched one", len(open), err)
	}
	if offered() {
		t.Fatal("the chain is offered again while its intent is open")
	}

	negative := addGuardNode(t, s, db.KindFact, map[string]any{"summary": "no FILE privilege, hashes are out of reach", "outcome": "negative", "confidence": "observed"}, "confirmed")
	if err := s.Link(open[0].ID, db.RelYields, negative); err != nil {
		t.Fatal(err)
	}
	if err := s.SetNodeState(open[0].ID, "done"); err != nil {
		t.Fatal(err)
	}
	if offered() {
		t.Fatal("the chain is offered again after its intent ended negative")
	}

	addGuardNode(t, s, db.KindFinding, finding, "confirmed")
	if !offered() {
		t.Fatal("a new finding of the same class did not bring the chain back")
	}
}
