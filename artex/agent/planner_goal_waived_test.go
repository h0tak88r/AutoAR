package agent

import (
	"strings"
	"testing"
)

// TestRenderGoalWaivedTrigger verifies the planner renders the goal_waived
// trigger so the next round knows the goal was signed off by the operator and
// why, and that it instructs the planner not to dispatch new intents for it.
func TestRenderGoalWaivedTrigger(t *testing.T) {
	t.Parallel()
	ev := TriggerEvent{Kind: "goal_waived", Detail: "sweep residual subdomains — operator sign-off reason: work verified by hand"}
	out := renderTriggers([]TriggerEvent{ev}, newDataEnvelope(), triggerLookup{})
	for _, want := range []string{"operator signed off", "sweep residual subdomains", "work verified by hand", "no need to dispatch intents for it anymore"} {
		if !strings.Contains(out, want) {
			t.Fatalf("renderTriggers(goal_waived) missing %q in:\n%s", want, out)
		}
	}
}
