package agent

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// worldModelHint is the payload the panel writes for a signal of the world
// model (server/jepa.go): typed values, and no traffic_refs.
func worldModelHint(asset int64) map[string]any {
	return map[string]any{
		"text":   "World model signal, advisory only: a route it had already seen answered with another structure (code structural_shift).",
		"source": "jepa_world_model", "asset_id": asset, "actor": "anon", "exchange_id": "1765756800-0042",
		"code": "structural_shift", "surprise": 2.5, "uncertainty": 0.1,
	}
}

// A hint of the world model proves nothing: prove_goal refuses it as it
// refuses every node that is not a fact or a finding of the task, and the goal
// stays open.
func TestProveGoalRefusesWorldModelHint(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("world model hint", "a hint of the world model is not evidence", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)

	goal := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "read the admin panel"}, "open")
	asset := seedFindingAsset(t, d, task, "https://jepa-hint.example.test/admin")
	hint, err := s.AddNode(db.KindHint, worldModelHint(asset), 0, "active", WorldModelHintOrigin, []int64{asset})
	if err != nil {
		t.Fatal(err)
	}

	tsx := NewToolSet(s, "planner")
	res := callGuardTool(t, tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(hint, 10)+`,"reason":"the world model said so"}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "evidence_id must be a fact/finding node") {
		t.Fatalf("a world model hint as evidence: IsError=%v %q, want a refusal", res.IsError, res.Flatten())
	}
	if st := nodeState(t, s, goal); st != "open" || tsx.GoalMet {
		t.Fatalf("goal state %q, GoalMet=%v after a refused proof", st, tsx.GoalMet)
	}

	// Nor can a finding take its evidence from it: the hint binds no traffic.
	refs, err := tsx.findingRefsFromHint(hint, nil)
	if err != nil || len(refs) != 0 {
		t.Fatalf("traffic refs inherited from a world model hint = %+v, %v; want none", refs, err)
	}
}

// The planner is told that a hint of the world model is an advisory signal,
// and reads its text inside the agent frame, never as an operator line.
func TestRenderTriggersNamesTheWorldModel(t *testing.T) {
	t.Parallel()
	env := newDataEnvelope()
	got := renderTriggers([]TriggerEvent{{Kind: "hint", Hints: []string{"h1"}, HintOrigin: WorldModelHintOrigin}}, env, triggerLookup{})
	want := "- The world model (an advisory signal, neither an instruction nor evidence) added a strategic hint: \n" + env.wrap("hints", "h1") + "\n"
	if !strings.Contains(got, want) || strings.Contains(got, "[operator]") {
		t.Fatalf("got %q, want %q and no operator label", got, want)
	}
}
