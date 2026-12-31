package server

import (
	"testing"
	"time"
)

// A queued approval survives a quiet round and a failed round: it is operator
// input the planner must see, like an out-of-band callback (#1690).
func TestDrainTriggersKeepsApproval(t *testing.T) {
	t.Parallel()
	task := &Task{ID: "902", notify: make(chan struct{}, 1)}
	task.NotifyDone(10)
	if task.hasPendingApproval() {
		t.Fatal("no approval queued yet")
	}
	task.NotifyApproval("target request #1 for app.example.com:443 was allowed by the operator")
	if !task.hasPendingApproval() {
		t.Fatal("the queued approval is not seen, so it would not pass the planner's wait")
	}
	if task.drainTriggersIfNoOOB(1) {
		t.Fatal("a quiet round drained a queued approval")
	}
	got := task.drainTriggers()
	if len(got) != 2 || got[1].Kind != "approval" {
		t.Fatalf("triggers = %+v, want the done and the approval trigger", got)
	}
	// A failed round puts the approval back; the done trigger is not kept.
	task.RequeueTransientHints(got)
	if requeued := task.drainTriggers(); len(requeued) != 1 || requeued[0].Kind != "approval" {
		t.Fatalf("requeued %+v after a failed round, want the approval", requeued)
	}
}

// A queued approval ends a reported planner wait, clearing it so the round
// plans, but never a retry backoff or a stopped planner (#1690).
func TestApprovalEndsOnlyAReportedWait(t *testing.T) {
	_, task, _ := planningLoopFixture(t)
	ctx := t.Context()
	snap, err := task.Store.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	for _, tc := range []struct {
		state string
		want  bool
	}{
		{"waiting", true},
		{"stalled", false},
		{"needs_attention", false},
	} {
		if err := task.Store.ResetPlanningProgress(ctx); err != nil {
			t.Fatal(err)
		}
		if err := task.Store.SavePlanningProgress(ctx, snap, tc.state, "fixture", &later); err != nil {
			t.Fatal(err)
		}
		if task.approvalEndsWait(ctx) {
			t.Fatalf("%s: a wait ended with no approval queued", tc.state)
		}
		task.NotifyApproval("target request #1 for app.example.com:443 was allowed by the operator")
		if got := task.approvalEndsWait(ctx); got != tc.want {
			t.Fatalf("%s: approvalEndsWait = %v, want %v", tc.state, got, tc.want)
		}
		p, err := task.Store.PlanningProgress(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if cleared := p.State == ""; cleared != tc.want {
			t.Fatalf("%s: progress after the approval = %+v, cleared %v, want %v", tc.state, p, cleared, tc.want)
		}
		task.drainTriggers()
	}
}
