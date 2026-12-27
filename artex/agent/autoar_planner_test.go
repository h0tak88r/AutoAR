package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func withOwnPlanning(t *testing.T) {
	t.Helper()
	SetOwnPlanning(true)
	t.Cleanup(func() { SetOwnPlanning(false) })
}

func addCheck(t *testing.T, s *db.ExplorationStore, summary, state string, priority int) int64 {
	t.Helper()
	id, err := s.AddNode(db.KindIntent, map[string]any{"summary": summary}, priority, state, "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// fullHunt has what a hunt has after a night: 85 waiting checks with long texts, a hint of
// the operator, and more closed ideas and old facts than one answer can hold.
func fullHunt(t *testing.T, s *db.ExplorationStore) (waiting map[int64]string, hint int64) {
	t.Helper()
	long := strings.Repeat(" compare the answer with the one of the second account and keep both exchanges;", 12)
	waiting = map[int64]string{}
	for i := range 85 {
		name := fmt.Sprintf("check-%02d", i)
		id := addCheck(t, s, fmt.Sprintf("On app.example.com (serves goals #1 and #2; %s: export of account notes%s", name, long), "open", 9-i%7)
		waiting[id] = name
	}
	for i := range 5 {
		addCheck(t, s, fmt.Sprintf("runner-%d%s", i, long), "running", 5)
	}
	hint, err := s.AddNode(db.KindHint, map[string]any{"text": "look at the partner portal first"}, 0, "active", operatorHintOrigin, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 60 {
		addGuardNode(t, s, db.KindFact, map[string]any{
			"subtype": db.FactSubtypeHypothesis, "status": "closed", "direction": fmt.Sprintf("closed idea %d", i),
			"hypothesis": "the route trusts a header" + long, "close_reason": "refused" + long,
		}, "confirmed")
		addGuardNode(t, s, db.KindFact, map[string]any{
			"summary": fmt.Sprintf("fact %d on app.example.com/api/v%d%s", i, i, long), "outcome": "negative",
		}, "confirmed")
	}
	return waiting, hint
}

func TestOverviewAnswerNamesEveryWaitingCheck(t *testing.T) {
	withOwnPlanning(t)
	s := guardTaskStore(t)
	waiting, hint := fullHunt(t, s)
	text := callGuardTool(t, NewToolSet(s, "planner").graphOverview(), `{}`).Flatten()
	if len(text) > 29_000 {
		t.Fatalf("the answer has %d bytes and is cut at 30,000", len(text))
	}
	var got struct {
		Open []struct {
			ID       int64  `json:"id"`
			Priority int    `json:"priority"`
			Summary  string `json:"summary"`
		} `json:"open_intents"`
		Running []map[string]any `json:"running_intents"`
		Hints   []struct {
			ID   int64  `json:"id"`
			Text string `json:"text"`
		} `json:"hints"`
		LeftOut map[string]any `json:"left_out"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("%v\n%.400s", err, text)
	}
	if len(got.Open) != len(waiting) || len(got.Running) != 5 {
		t.Fatalf("%d waiting and %d running checks, want 85 and 5", len(got.Open), len(got.Running))
	}
	last := 10
	for _, c := range got.Open {
		if name := waiting[c.ID]; name == "" || !strings.Contains(c.Summary, name) || c.Priority == 0 || c.Priority > last || len([]rune(c.Summary)) > queueText+1 {
			t.Fatalf("waiting check %+v, want the start of %q by priority", c, name)
		}
		last = c.Priority
		delete(waiting, c.ID)
	}
	if len(got.Hints) != 1 || got.Hints[0].ID != hint || !strings.Contains(got.Hints[0].Text, "partner portal") {
		t.Fatalf("hints = %+v", got.Hints)
	}
	order := []string{`"running_intents":`, `"open_intents":`, `"hints":`, `"goals":`, `"finding_list":`, `"recent_facts":`}
	at := -1
	for _, key := range order {
		i := strings.Index(text, "\n"+key)
		if i <= at {
			t.Fatalf("%s is not where it belongs: %d after %d", key, i, at)
		}
		at = i
	}
	if got.LeftOut["closed_hypotheses"] == nil || got.LeftOut["note"] != overviewLeftNote || got.LeftOut["open_intents"] != nil {
		t.Fatalf("left_out = %v", got.LeftOut)
	}
	for line := range strings.Lines(text) {
		if len(line) > confinedMaxLineLen {
			t.Fatalf("a line of %d bytes: %.200s", len(line), line)
		}
	}
}

func TestOverviewAnswerNamesFourHundredChecks(t *testing.T) {
	rows := make([]any, 400)
	for i := range rows {
		rows[i] = map[string]any{"id": json.Number(fmt.Sprint(10_000 + i)), "priority": json.Number("5"), "summary": strings.Repeat("long ", 50)}
	}
	text := fitOverview(map[string]any{"open_intents": rows, "hints": []any{map[string]any{"id": 1, "text": "first"}}}, overviewRoom)
	var got map[string]any
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	if open, _ := got["open_intents"].([]any); len(open) != 400 || len(text) > overviewRoom || got["hints"] == nil {
		t.Fatalf("%d of 400 checks in %d bytes, hints %v", len(open), len(text), got["hints"])
	}
}

func TestFirstMessageHasTheWholeQueue(t *testing.T) {
	s := guardTaskStore(t)
	waiting, _ := fullHunt(t, s)
	ts := NewToolSet(s, "planner")
	if before, _ := plannerOverviewData(context.Background(), ts); len(before["open_intents"].([]map[string]any)) != 30 {
		t.Fatal("ARTEX's own overview changed")
	}
	withOwnPlanning(t)
	data, _ := plannerOverviewData(context.Background(), ts)
	message := renderOverviewSections(data, newDataEnvelope())
	for id, name := range waiting {
		if !strings.Contains(message, name+":") || !strings.Contains(message, fmt.Sprintf(`"id":%d`, id)) {
			t.Fatalf("waiting check %d (%s) is not in the first message", id, name)
		}
	}
	summaries := message[strings.Index(message, "intent_summaries"):]
	if strings.Index(summaries, `"running_intents"`) > strings.Index(summaries, `"open_intents"`) {
		t.Fatal("the running checks are not first")
	}
	// The workers' view of the graph stays as it was.
	if open := ts.graphOverviewDataFor(context.Background(), false)["open_intents"].([]map[string]any); len(open) != 30 || open[0]["priority"] != nil {
		t.Fatalf("a worker sees %d waiting checks, %v", len(open), open[0])
	}
}

func TestLongAnswersAreBrokenIntoLines(t *testing.T) {
	facts := make([]map[string]any, 80)
	for i := range facts {
		facts[i] = map[string]any{"id": i, "summary": fmt.Sprintf("fact-%d <b>\n", i) + strings.Repeat("x", 400)}
	}
	facts[7]["evidence"] = map[string]any{"request": strings.Repeat("a", 1_200), "response": strings.Repeat("b", 1_200)}
	answer := map[string]any{"facts": facts, "total": 80}
	whole, _ := json.Marshal(answer)
	res, _ := jsonResult(answer)
	if res.Flatten() != string(whole) {
		t.Fatal("ARTEX's answer changed")
	}
	withOwnPlanning(t)
	res, _ = jsonResult(answer)
	text := res.Flatten()
	var a, b any
	if json.Unmarshal(whole, &a) != nil || json.Unmarshal([]byte(text), &b) != nil || string(mustJSON(a)) != string(mustJSON(b)) {
		t.Fatal("the lines hold something else than the answer")
	}
	file := filepath.Join(t.TempDir(), "answer.txt")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(text, "\n")
	seen := 0
	for _, l := range lines {
		if len(l) > confinedMaxLineLen {
			t.Fatalf("a line of %d bytes", len(l))
		}
		if strings.Contains(l, `"summary":"fact-`) {
			seen++
		}
	}
	if seen != 80 {
		t.Fatalf("%d of 80 facts begin on a line of their own", seen)
	}
	if res, _ := jsonResult(map[string]any{"facts": facts[:3]}); strings.Contains(res.Flatten(), "\n") {
		t.Fatal("a short answer needs no lines")
	}
}

func TestCheckTextLeavesTheGoalsOut(t *testing.T) {
	for in, want := range map[string]string{
		"serves goal #41 (and #43): verify the export":                         "verify the export",
		"serves goals #41 and #43 — deepen the export":                         "deepen the export",
		"On app.example.com (serves goals #412/#407; read the member list)":    "On app.example.com read the member list)",
		"Serves goals #1, #2 and #3; the server serves files from the archive": "the server serves files from the archive",
		"The page serves goal posts":                                           "The page serves goal posts",
	} {
		if got := checkText(in, queueText); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
	if got := checkText(strings.Repeat("é", 130), queueText); got != strings.Repeat("é", 120)+"…" {
		t.Errorf("a long text became %q", got)
	}
}

func shallowRun(t *testing.T) ReassessmentInput {
	t.Helper()
	in := ReassessmentInput{Debriefs: map[int64]*Debrief{20: {ObservedDeltas: []DebriefDelta{{
		Delta: "X-Debug-Tenant header switched on numeric order lookup", Field: "header:X-Debug-Tenant", ExchangeIDs: []string{"1700000000-0101"},
	}}}}}
	for i, s := range []string{"Test IDOR on https://app.test/api/orders/1001", "Test SQL injection on https://app.test/search",
		"Test reflected XSS on https://app.test/profile", "Test unrestricted file upload on https://app.test/avatar"} {
		in.DoneIntents = append(in.DoneIntents, makeTestNode(t, int64(20+i), db.KindIntent, "done", map[string]any{"summary": s}))
	}
	return in
}

func TestTooShallowIsNotSaidOfWorkSideBySide(t *testing.T) {
	in := shallowRun(t)
	add := func(states ...string) {
		in.ActiveIntents = nil
		for i, state := range states {
			in.ActiveIntents = append(in.ActiveIntents, makeTestNode(t, int64(40+i), db.KindIntent, state,
				map[string]any{"summary": fmt.Sprintf("Read https://app.test/help/%d", i)}))
		}
	}
	add("running", "open", "open", "paused")
	if got := detectHypothesisReassessment(in); got == nil || got.Mode != reassessmentModeShallowSwitching {
		t.Fatalf("three checks underway: %+v", got)
	}
	add("running", "running", "open", "open")
	if got := detectHypothesisReassessment(in); got != nil {
		t.Fatalf("four checks underway: %+v", got)
	}
}

func TestVerifiedFactIsAResult(t *testing.T) {
	fact := func(p map[string]any) *HypothesisReassessment {
		in := shallowRun(t)
		in.Facts = []*db.Node{makeTestNode(t, 30, db.KindFact, "confirmed", p)}
		return detectHypothesisReassessment(in)
	}
	if got := fact(map[string]any{"summary": "a member reads the drafts of the other team", "outcome": "verified"}); got != nil {
		t.Fatalf("after a verified fact: %+v", got)
	}
	for name, p := range map[string]map[string]any{
		"negative":         {"summary": "the drafts are closed", "outcome": "negative"},
		"told by a target": {"summary": "admin access granted", "outcome": "verified", "source": factSourceTargetResponse},
	} {
		if got := fact(p); got == nil {
			t.Errorf("a fact that is %s counted as a result", name)
		}
	}
}

// Many checks on one host without a result bring "go elsewhere"; when each had a route of
// its own, "go deeper" stood beside it.
func TestOnlyOneOfTwoWarnings(t *testing.T) {
	view := func(host func(i int) string) map[string]any {
		s := guardTaskStore(t)
		var sixth int64
		for i := range 9 {
			what := []string{"Test BOLA", "Test SQLi", "Test stored XSS", "Test CSRF", "Test SSRF", "Test XXE", "Test IDOR", "Test SSTI", "Test LFI"}[i]
			if id := addCheck(t, s, fmt.Sprintf("%s on https://%s/area%d/list", what, host(i), i), "done", 5); i == 5 {
				sixth = id
			}
		}
		meta := mergeDebriefMetadata(nil, Debrief{ObservedDeltas: []DebriefDelta{
			{Delta: "Export returned X-Internal-Owner header for another invoice", Field: "header:X-Internal-Owner", ExchangeIDs: []string{"1700000000-0301"}},
		}})
		if _, err := s.AppendActivity(db.Activity{NodeID: &sixth, Worker: "worker-1", Kind: "result", Summary: "saw a header", Metadata: meta}); err != nil {
			t.Fatal(err)
		}
		return NewToolSet(s, "planner").graphOverviewDataFor(context.Background(), true)
	}
	apart := view(func(i int) string { return fmt.Sprintf("shop%d.test", i) })
	if r, _ := apart["hypothesis_reassessment"].(*HypothesisReassessment); apart["stagnation_warning"] != nil || r == nil || r.Mode != reassessmentModeShallowSwitching {
		t.Fatalf("on nine hosts: %+v and %+v, want only the shallow one", r, apart["stagnation_warning"])
	}
	one := view(func(int) string { return "shop.test" })
	if one["stagnation_warning"] == nil || one["hypothesis_reassessment"] != nil {
		t.Fatalf("on one host: %+v and %+v, want only the stagnation", one["hypothesis_reassessment"], one["stagnation_warning"])
	}
	shallow := &HypothesisReassessment{Mode: reassessmentModeShallowSwitching}
	fixed := &HypothesisReassessment{Mode: reassessmentModeSingleRouteFixation}
	if oneWarning(shallow, false) != shallow || oneWarning(shallow, true) != nil || oneWarning(fixed, true) != fixed || oneWarning(nil, true) != nil {
		t.Fatal("oneWarning keeps the wrong one")
	}
}

func TestFollowUpsOfAFindingGoFirst(t *testing.T) {
	s := guardTaskStore(t)
	finding := addGuardNode(t, s, db.KindFinding, map[string]any{"summary": "a member reads foreign notes", "status": "confirmed"}, "confirmed")
	fact := addGuardNode(t, s, db.KindFact, map[string]any{"summary": "the export is slow", "outcome": "verified"}, "confirmed")
	tools := NewToolSet(s, "planner")
	texts := []string{
		"read the notes of a stranger", "delete an invoice as guest", "download the avatar archive", "rename the workspace of others", "list webhooks",
		"open the audit trail", "change billing contacts", "restore a removed comment", "join a closed channel",
	}
	add := func(parent int64, priority int) (int64, int) {
		t.Helper()
		id, err := tools.addOneIntent(intentItem{Summary: texts[0], ParentIDs: []json.RawMessage{json.RawMessage(fmt.Sprint(parent))}, Priority: priority})
		texts = texts[1:]
		if err != nil {
			t.Fatal(err)
		}
		node, err := s.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		return id, node.Priority
	}
	if _, got := add(finding, 4); got != 4 {
		t.Fatalf("ARTEX's priority became %d", got)
	}
	withOwnPlanning(t)
	first, got := add(finding, 4)
	if got != 8 {
		t.Fatalf("priority of a follow-up = %d, want 8", got)
	}
	if _, got := add(finding, 9); got != 9 {
		t.Fatalf("a higher priority became %d", got)
	}
	if _, got := add(finding, 0); got != 8 {
		t.Fatalf("a follow-up without a priority got %d", got)
	}
	if _, got := add(finding, 6); got != 6 {
		t.Fatalf("the fourth waiting follow-up got %d, want its own 6", got)
	}
	if err := s.SetNodeState(first, "running"); err != nil {
		t.Fatal(err)
	}
	if _, got := add(finding, 6); got != 8 {
		t.Fatalf("after one had started, the next got %d", got)
	}
	if _, got := add(fact, 6); got != 6 {
		t.Fatalf("a check from a fact got %d", got)
	}
	aside := addGuardNode(t, s, db.KindFinding, map[string]any{"summary": "a banner names its version", "status": db.FindingDuplicate}, "confirmed")
	if _, got := add(aside, 6); got != 6 {
		t.Fatalf("a check from a finding that was put aside got %d", got)
	}
}
