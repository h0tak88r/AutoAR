package agent

import (
	"strings"
	"testing"
)

// The planner contract is appended to every planning round (including rounds
// using an operator-customized prompt). A future-time wait must be scheduled
// as a delayed intent rather than by burning a worker run budget in sleep.
func TestPlannerContractScheduledWaitGuidance(t *testing.T) {
	t.Parallel()
	for _, want := range []string{
		"add_intent(not_before=<RFC3339 timestamp with timezone>)",
		"reuse an existing matching future intent",
		"Only when no ready or running work remains, call report_planning_wait citing the scheduled intent(s)",
		"Never create a worker intent whose plan is to sleep or poll until the time arrives",
		"ending as exhausted",
	} {
		if !strings.Contains(planningRoundContract, want) {
			t.Errorf("planningRoundContract missing %q", want)
		}
	}
}

func TestAddIntentToolScheduledWaitGuidance(t *testing.T) {
	t.Parallel()
	for _, want := range []string{
		"Future-scheduled work",
		"set not_before instead of creating a worker intent that sleeps or polls",
		"reuse an existing matching future intent",
		"report_planning_wait citing the scheduled intent only when no ready or running work remains",
	} {
		if !strings.Contains(addIntentToolDescription, want) {
			t.Errorf("addIntentToolDescription missing %q", want)
		}
	}
	for _, want := range []string{
		"RFC3339 timestamp with timezone",
		"instead of sleeping or polling inside a worker intent",
		"Reuse an existing matching future intent",
		"report_planning_wait citing it (and other real prerequisites) only when no ready or running work remains",
	} {
		if !strings.Contains(addIntentNotBeforeDescription, want) {
			t.Errorf("addIntentNotBeforeDescription missing %q", want)
		}
	}
}
