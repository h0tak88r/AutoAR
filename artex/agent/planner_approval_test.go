package agent

import (
	"strings"
	"testing"
)

// The approval trigger tells the planner that an approval an agent asked for
// was decided, with the target framed as data (#1690).
func TestRenderApprovalTrigger(t *testing.T) {
	t.Parallel()
	env := newDataEnvelope()
	ev := TriggerEvent{Kind: "approval", Detail: "target request #42 for app.example.com:443 was allowed by the operator"}
	out := renderTriggers([]TriggerEvent{ev}, env, triggerLookup{})
	for _, want := range []string{"operator decided an approval", "can run again", "must not be retried", env.wrap("approval", ev.Detail)} {
		if !strings.Contains(out, want) {
			t.Fatalf("renderTriggers(approval) missing %q in:\n%s", want, out)
		}
	}
}
