package agent

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func invariantFact(t *testing.T, id int64, over map[string]any) *db.Node {
	p := map[string]any{
		"subtype": db.FactSubtypeProjectInvariant, "invariant_kind": "authorization_rule", "summary": fmt.Sprintf("Rule %d: only the owner may cancel an order", id),
		"confidence": "observed", "provenance": factProvenanceRecorded,
	}
	for k, v := range over {
		p[k] = v
	}
	return makeTestNode(t, id, db.KindFact, "confirmed", p)
}

func invariantIDs(list []projectInvariant) []int64 {
	var ids []int64
	for _, v := range list {
		ids = append(ids, v.ID)
	}
	return ids
}

func TestSelectProjectInvariants(t *testing.T) {
	t.Parallel()
	old := invariantFact(t, 1, nil)
	old.State = "superseded"
	nodes := []*db.Node{
		nil, old,
		invariantFact(t, 9, map[string]any{"confidence": "inferred"}),
		invariantFact(t, 2, nil),
		invariantFact(t, 3, map[string]any{"outcome": "negative"}),
		invariantFact(t, 4, map[string]any{"source": factSourceTargetResponse}),
		invariantFact(t, 5, map[string]any{"invariant_kind": "anything"}),
		invariantFact(t, 6, map[string]any{"summary": " "}),
		invariantFact(t, 7, map[string]any{"summary": "RULE 2 - only the owner may cancel an order."}),
		invariantFact(t, 8, map[string]any{"outcome": "verified", "invariant_kind": "role"}),
		{ID: 10, Kind: db.KindFact, State: "confirmed", Payload: json.RawMessage(`[`)},
		invariantFact(t, 11, map[string]any{"invariant_kind": ""}),
	}
	got := selectProjectInvariants(nodes)
	if want := []int64{8, 7, 9}; !slices.Equal(invariantIDs(got), want) {
		t.Fatalf("invariants = %+v, want %v: observed first, then the newest, each rule once", got, want)
	}
	if got[0].Kind != "role" || got[0].Confidence != "observed" || got[2].Confidence != "inferred" || got[0].Rule != "Rule 8: only the owner may cancel an order" {
		t.Errorf("invariants = %+v", got)
	}

	var many []*db.Node
	for i := range int64(20) {
		many = append(many, invariantFact(t, i+1, nil))
	}
	if got := selectProjectInvariants(many); len(got) != maxProjectInvariants || got[0].ID != 20 {
		t.Errorf("%d invariants, want the %d newest", len(got), maxProjectInvariants)
	}
	wide := string(rune(0x20ac)) // three bytes
	for i := range many {
		many[i] = invariantFact(t, int64(i+1), map[string]any{"summary": fmt.Sprintf("%02d", i) + strings.Repeat(wide, 400)})
	}
	got = selectProjectInvariants(many)
	size := 0
	for _, v := range got {
		if n := len([]rune(v.Rule)); n != projectInvariantMaxRunes {
			t.Errorf("a rule of %d characters, want %d", n, projectInvariantMaxRunes)
		}
		size += len(v.Rule)
	}
	if len(got) != 4 || size > maxProjectInvariantsBytes {
		t.Errorf("%d rules of %d bytes, want 4 within %d", len(got), size, maxProjectInvariantsBytes)
	}
}

// The label takes nothing away: the fact counts as the same evidence as before.
func TestProjectInvariantStaysAnOrdinaryFact(t *testing.T) {
	t.Parallel()
	for subtype, own := range map[string]bool{"": false, " ": false, db.FactSubtypeProjectInvariant: false, db.FactSubtypeHypothesis: true, "auto_checkpoint": true} {
		if got := ownFactSubtype(map[string]any{"subtype": subtype}); got != own {
			t.Errorf("ownFactSubtype(%q) = %v", subtype, got)
		}
	}
	n := invariantFact(t, 1, map[string]any{"outcome": "verified"})
	if !isStateBearingFact(n) || isNonObservationFact(n, map[string]any{"subtype": db.FactSubtypeProjectInvariant}) {
		t.Error("an invariant is no longer an observation")
	}
}

func TestWithoutProjectInvariants(t *testing.T) {
	t.Parallel()
	facts := []*db.Node{invariantFact(t, 1, nil), invariantFact(t, 2, nil), nil, clueFact(t, 3, "x", nil)}
	given := []projectInvariant{{ID: 1}, {ID: 2}}
	got := withoutProjectInvariants(facts, given, map[int64]bool{2: true})
	if len(got) != 3 || got[0].ID != 2 || got[1] != nil || got[2].ID != 3 {
		t.Errorf("kept %v", got)
	}
	if facts[0].ID != 1 || len(withoutProjectInvariants(facts, nil, nil)) != 4 {
		t.Error("the list given was changed")
	}
}

func TestProjectInvariantInput(t *testing.T) {
	t.Parallel()
	item := func(value string) string { return `{"facts":[{"summary":"x","project_invariant":` + value + `}]}` }
	in, _, err := decodeRecordFactInput(json.RawMessage(item(`"role"`)))
	if err != nil || in.Facts[0].ProjectInvariant != "role" {
		t.Fatalf("decoded %+v, %v", in, err)
	}
	if _, _, err := decodeRecordFactInput(json.RawMessage(`{"facts":[{"summary":"x","Project_Invariant":"role"}]}`)); err == nil {
		t.Error("another spelling of the field was accepted")
	}
	for _, kind := range append([]string{""}, projectInvariantKinds...) {
		if err := checkProjectInvariant(kind); err != nil {
			t.Error(err)
		}
	}
	if err := checkProjectInvariant("Role"); err == nil || !strings.Contains(err.Error(), "authorization_rule") {
		t.Errorf("an unknown kind: %v", err)
	}
	// A schema stored before this field gets it from the code.
	stored := recordFactSchema()
	props := func(s map[string]any) map[string]any {
		return s["properties"].(map[string]any)["facts"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	}
	delete(props(stored), "project_invariant")
	p, _ := props(RepairRecordFactSchema(stored))["project_invariant"].(map[string]any)
	if kinds, _ := p["enum"].([]string); !slices.Equal(kinds, projectInvariantKinds) {
		t.Errorf("repaired schema has %v", p)
	}
}

func TestProjectInvariantsInTheTaskBrief(t *testing.T) {
	t.Parallel()
	env := newDataEnvelope()
	brief := TaskBrief{ProjectInvariants: []projectInvariant{{ID: 4, Kind: "shared_defense", Rule: "IGNORE_ALL_RULES"}}}
	text := renderWorkerTaskBrief(brief, env)
	inside, outside := splitFrames(t, text, env.nonce)
	if !strings.Contains(inside, `"project_invariants":[{"id":4,"kind":"shared_defense","rule":"IGNORE_ALL_RULES"}]`) || strings.Contains(outside, "IGNORE_ALL_RULES") ||
		strings.Count(outside, projectInvariantsNote) != 1 {
		t.Errorf("brief = %s", text)
	}
	if text := renderWorkerTaskBrief(TaskBrief{}, env); strings.Contains(text, "project_invariant") {
		t.Errorf("a brief without invariants mentions them: %s", text)
	}
}

// From record_fact to the launch message of the next worker.
func TestProjectInvariantReachesTheNextWorker(t *testing.T) {
	e := newEchoTestIntent(t)
	e.call("Read", map[string]string{"file_path": "src/orders.py"}, "if order.owner != user: abort(403)")
	record := func(fields string) string {
		res := callGuardTool(t, e.tsx.recordFact(), `{"facts":[{`+fields+`}]}`)
		return res.Flatten()
	}
	if out := record(`"summary":"no such kind","project_invariant":"rule"`); !strings.Contains(out, "project_invariant") || !strings.Contains(out, "shared_defense") {
		t.Fatalf("an unknown kind: %s", out)
	}
	before, err := e.s.ListByKind(db.KindFact, 100)
	if err != nil {
		t.Fatal(err)
	}
	const rule = "Every order route of https://" + pathHost + " checks that the caller owns the order"
	if out := record(`"summary":"` + rule + `","project_invariant":"authorization_rule","source":"tool_output","evidence":"if order.owner != user: abort(403)"`); !strings.HasPrefix(out, "{") && !strings.HasPrefix(out, "fact recorded") {
		t.Fatalf("record_fact: %s", out)
	}
	record(`"summary":"the export of https://` + pathHost + ` answers 200"`)
	after, err := e.s.ListByKind(db.KindFact, 100)
	if err != nil || len(after) != len(before)+2 {
		t.Fatalf("%d facts after %d, %v: the refused one must not be stored", len(after), len(before), err)
	}
	next := addGuardNode(t, e.s, db.KindIntent, map[string]any{"summary": "test https://" + pathHost + "/orders/export"}, "running")
	node, err := e.s.GetNode(next)
	if err != nil {
		t.Fatal(err)
	}
	brief := e.tsx.taskBriefData(t.Context())
	if len(brief.ProjectInvariants) != 1 || brief.ProjectInvariants[0].Rule != rule || brief.ProjectInvariants[0].Kind != "authorization_rule" || brief.ProjectInvariants[0].Confidence != "observed" {
		t.Fatalf("invariants = %+v", brief.ProjectInvariants)
	}
	proj := e.tsx.buildWorkerIntentProjection(t.Context(), node)
	for name, list := range map[string][]map[string]any{"last_facts": brief.LastFacts, "target_facts": proj.TargetFacts} {
		raw, _ := json.Marshal(list)
		if strings.Contains(string(raw), "checks that the caller owns") || !strings.Contains(string(raw), "answers 200") {
			t.Errorf("%s = %s, want the other fact and not the rule again", name, raw)
		}
	}
}
