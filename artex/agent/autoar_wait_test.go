package agent

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// The planner checks a few times whether what it waits for is there and then stops
// asking the model. What the hunt asks a person stays open all the same, as the same
// question, until something new is known.
func TestHuntKeepsAskingAfterItsLastCheck(t *testing.T) {
	const question = "The console needs the second-factor code."
	var blocker int64
	provider := &progressProbeProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if call%2 == 1 {
			return progressTool("report_planning_wait", map[string]any{"prerequisite_ids": []int64{blocker}, "reason": question}), "tool_use", nil
		}
		return progressText("Waiting for the code."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider)
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	ctx := t.Context()
	var err error
	if blocker, err = s.AddNode("fact", map[string]any{"summary": "The console asks for a code", "outcome": "blocked",
		"evidence": "sign-in page of the console", "revisit_condition": "a person gives the code"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	var first string
	for round := 1; round <= db.MaxPlanningFailures+2; round++ {
		if _, _, err := p.Plan(ctx, id, nil, s, "comparison", nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		open, err := d.OperatorQuestions(ctx, "", id)
		if err != nil || len(open) != 1 || open[0].Question != question {
			t.Fatalf("round %d: open questions %+v %v", round, open, err)
		}
		if first == "" {
			first = open[0].ID
		} else if open[0].ID != first {
			t.Fatalf("round %d: the same question is told again", round)
		}
	}
	if allowed, err := s.PlanningAllowed(ctx, time.Now().AddDate(1, 0, 0)); err != nil || allowed {
		t.Fatalf("a hunt that waits for a person still pays for planning rounds: %v %v", allowed, err)
	}
	if _, err := s.AddNode("hint", map[string]any{"text": "The code is in the notes of the account."}, 0, "active", "human", nil); err != nil {
		t.Fatal(err)
	}
	if allowed, err := s.PlanningAllowed(ctx, time.Now()); err != nil || !allowed {
		t.Fatalf("the answer does not wake the planner: %v %v", allowed, err)
	}
}
