package agent

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// A person paused a step and the planner has nothing else to do but wait for it. While it
// checks again by itself nobody is asked; after its last check the wait is a question, or
// the hunt would stay "running" for good and say nothing.
func TestHuntThatWaitsForAPausedStepDoesNotGoSilent(t *testing.T) {
	const reason = "The step about the orders is paused."
	var paused int64
	provider := &progressProbeProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if call%2 == 1 {
			return progressTool("report_planning_wait", map[string]any{"prerequisite_ids": []int64{paused}, "reason": reason}), "tool_use", nil
		}
		return progressText("Waiting for the paused step."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider)
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	ctx := t.Context()
	var err error
	if paused, err = s.AddNode("intent", map[string]any{"summary": "Read the orders of the second account"}, 5, "paused", "planner", nil); err != nil {
		t.Fatal(err)
	}
	for round := 1; round <= db.MaxPlanningFailures+2; round++ {
		if _, _, err := p.Plan(ctx, id, nil, s, "comparison", nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		progress, err := s.PlanningProgress(ctx)
		if err != nil {
			t.Fatal(err)
		}
		open, err := d.OperatorQuestions(ctx, "", id)
		if err != nil {
			t.Fatal(err)
		}
		again, err := s.PlanningAllowed(ctx, time.Now().AddDate(1, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		if again == (len(open) != 0) || len(open) == 1 && open[0].Question != reason {
			t.Fatalf("round %d: state=%s, checked again=%v, questions=%+v; want one of the two", round, progress.State, again, open)
		}
	}
}
