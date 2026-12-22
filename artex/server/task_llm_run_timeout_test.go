package server

import (
	"testing"
	"time"
)

// The planner's run budget comes from its agents row, exactly as the worker's
// does: without it a planning round has no MaxDuration and a stalled provider
// can hang the round indefinitely (#1565).
func TestTaskAgentsWirePlannerRunTimeout(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTask(t)

	prev := f.s.agentRunSeconds("planner")
	t.Cleanup(func() { _ = f.m.pg.SetAgentRunSeconds("planner", prev) })
	if err := f.m.pg.SetAgentRunSeconds("planner", 42); err != nil {
		t.Fatal(err)
	}

	bundle := f.s.agentsForTask(task)
	if bundle == nil || bundle.pl == nil {
		t.Fatal("planner not built")
	}
	if got, want := bundle.pl.RunTimeout(), 42*time.Second; got != want {
		t.Fatalf("planner run timeout = %v, want %v", got, want)
	}
}
