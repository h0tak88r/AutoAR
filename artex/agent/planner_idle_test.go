package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

const idleGoal = "Produce the missing comparison from supplied fixture facts"

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func requestText(req llm.CompletionRequest) string {
	raw, _ := json.Marshal(req.Messages)
	return string(raw)
}

// The recorded hunt: one of two workers free, four fresh hints, and a round that
// only says it has created directions. The planner is told once what really exists.
func TestPlannerAskedOnceWhyAWorkerStaysFree(t *testing.T) {
	var asked string
	answer := func() llm.Message { return progressText("Both ideas depend on the running direction.") }
	provider := &progressProbeProvider{}
	provider.response = func(call int, req llm.CompletionRequest) (llm.Message, string, error) {
		if call == 2 {
			asked = requestText(req)
			return answer(), "end_turn", nil
		}
		return progressText("New intents: both are read-only."), "end_turn", nil
	}
	p, s, id := progressFixture(t, provider)
	run, err := s.AddIntent(map[string]any{"summary": "Compare the first pair"}, 5, nil, "planner")
	noErr(t, err)
	if ok, err := s.ClaimIntent(run, "work#1"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	ctx := WithWorkerCount(t.Context(), 2)
	plan := func() {
		t.Helper()
		if _, _, err := p.Plan(ctx, id, nil, s, idleGoal, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	plan()
	if provider.calls != 2 {
		t.Fatalf("a round that only announces directions was not asked: %d calls", provider.calls)
	}
	provider.calls = 0
	plan()
	if provider.calls != 1 {
		t.Fatalf("asked again although nothing is new: %d calls", provider.calls)
	}
	_, err = s.AddNode(db.KindHint, map[string]any{"text": "Compare the archived pair as well"}, 5, "active", "dreamer", nil)
	noErr(t, err)
	provider.calls = 0
	plan()
	for _, want := range []string{"This round has created no direction: add_intent was not called", "1 of 2 workers have nothing to do; 1 directions run, 0 wait", "Compare the archived pair as well"} {
		if !strings.Contains(asked, want) {
			t.Fatalf("question lacks %q", want)
		}
	}
	if provider.calls != 2 {
		t.Fatalf("%d calls, want the round and one question", provider.calls)
	}
	// The same leads are not asked about again.
	provider.calls = 0
	plan()
	if provider.calls != 1 {
		t.Fatalf("asked again about the same: %d calls", provider.calls)
	}
	// A new hint is new information, and now the planner acts on it.
	_, err = s.AddNode(db.KindHint, map[string]any{"text": "Compare the third pair"}, 5, "active", "dreamer", nil)
	noErr(t, err)
	provider.calls = 0
	provider.response = func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if call == 2 {
			return progressTool("add_intent", map[string]any{"summary": "Compare the third fixture pair"}), "tool_use", nil
		}
		return progressText("Done."), "end_turn", nil
	}
	plan()
	if snap, err := s.PlanningSnapshot(t.Context()); err != nil || snap.Ready != 1 || provider.calls != 3 {
		t.Fatalf("snapshot %+v, %d calls, %v", snap, provider.calls, err)
	}
	// Both workers are supplied: a round without a direction ends in one call.
	provider.calls = 0
	provider.response = func(int, llm.CompletionRequest) (llm.Message, string, error) { return answer(), "end_turn", nil }
	plan()
	if provider.calls != 1 {
		t.Fatalf("asked with no worker free: %d calls", provider.calls)
	}
}

func TestPlannerToldWhatAddIntentRefused(t *testing.T) {
	var asked string
	provider := &progressProbeProvider{response: func(call int, req llm.CompletionRequest) (llm.Message, string, error) {
		switch call {
		case 1:
			return progressTool("add_intent", map[string]any{"summary": "Compare the first pair"}), "tool_use", nil
		case 3:
			asked = requestText(req)
		}
		return progressText("I created one direction."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider)
	run, err := s.AddIntent(map[string]any{"summary": "Compare the first pair"}, 5, nil, "planner")
	noErr(t, err)
	if ok, err := s.ClaimIntent(run, "work#1"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	_, err = s.AddNode(db.KindHint, map[string]any{"text": "Compare the archived pair as well"}, 5, "active", "dreamer", nil)
	noErr(t, err)
	if _, _, err := p.Plan(WithWorkerCount(t.Context(), 2), id, nil, s, idleGoal, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(asked, "add_intent was refused") || !strings.Contains(asked, "duplicates in-flight intent") || provider.calls != 3 {
		t.Fatalf("%d calls, asked %q", provider.calls, asked[max(0, len(asked)-900):])
	}
}

// With an empty queue the question replaces the second full round.
func TestPlannerSilentRoundIsAskedInsteadOfRepeated(t *testing.T) {
	provider := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return progressText("I have planned the next steps."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider)
	_, _, err := p.Plan(WithWorkerCount(t.Context(), 2), id, nil, s, idleGoal, nil, nil, nil)
	if !isEmptyPlanningRound(err) || provider.calls != 2 {
		t.Fatalf("%d calls, %v", provider.calls, err)
	}
	if state, err := s.PlanningProgress(t.Context()); err != nil || state.State != "stalled" {
		t.Fatalf("%+v %v", state, err)
	}
}

func TestPlannerReportsNothingLeft(t *testing.T) {
	SetHuntingRules(true)
	t.Cleanup(func() { SetHuntingRules(false) })
	var refused string
	provider := &progressProbeProvider{response: func(call int, req llm.CompletionRequest) (llm.Message, string, error) {
		if call == 2 {
			refused = requestText(req)
		}
		if call <= 2 {
			return progressTool("report_nothing_left", map[string]any{"reason": "All pairs are compared."}), "tool_use", nil
		}
		return progressText("Finished."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider)
	_, err := s.AddNode(db.KindHint, map[string]any{"text": "Compare the archived pair as well"}, 5, "active", "dreamer", nil)
	noErr(t, err)
	if _, _, err := p.Plan(WithWorkerCount(t.Context(), 2), id, nil, s, idleGoal, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	state, err := s.PlanningProgress(t.Context())
	if err != nil || state.State != "needs_attention" || state.Reason != PlanningNothingLeft+"All pairs are compared." || provider.calls != 3 {
		t.Fatalf("%+v, %d calls, %v", state, provider.calls, err)
	}
	if !strings.Contains(refused, "Compare the archived pair as well") {
		t.Fatal("the open hint was not shown before the end was accepted")
	}
}

func TestPlannerHearsAboutFreeWorkersAndWithdrawsWaitingWork(t *testing.T) {
	var first string
	var waiting int64
	provider := &progressProbeProvider{}
	provider.response = func(call int, req llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			first = requestText(req)
			return progressTool("kill_work", map[string]any{"intent_id": waiting}), "tool_use", nil
		}
		return progressTool("add_intent", map[string]any{"summary": "Compare pair number " + strings.Repeat("x", call)}), map[bool]string{true: "tool_use", false: "end_turn"}[call < 4], nil
	}
	p, s, id := progressFixture(t, provider)
	p.SetKillWork(func(int64) error { t.Error("a waiting direction has no work to stop"); return nil })
	waiting, err := s.AddIntent(map[string]any{"summary": "Compare the second pair"}, 5, nil, "planner")
	noErr(t, err)
	done, err := s.AddIntent(map[string]any{"summary": "Compare the first pair"}, 5, nil, "planner")
	noErr(t, err)
	if err := s.SetIntentState(done, "done"); err != nil {
		t.Fatal(err)
	}
	_, _, _ = p.Plan(WithWorkerCount(t.Context(), 2), id, nil, s, idleGoal, nil, nil, nil)
	if !strings.Contains(first, "2 in all; 0 directions running, 1 waiting. Room for up to 3 new directions") || !strings.Contains(first, "Planned before the newest results came in: #") {
		t.Fatalf("workers block missing: %q", first[max(0, strings.Index(first, "[Workers]")):][:300])
	}
	if n, err := s.GetNode(waiting); err != nil || n.State != "stopped" {
		t.Fatalf("not withdrawn: %+v %v", n, err)
	}
}
