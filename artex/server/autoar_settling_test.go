package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// At its limit a hunt runs one last planning round, which takes a while. What the round that
// the limit cut off left behind says nothing about a hunt that ends as it should.
func TestPlanningStateIsLeftOutWhileAHuntEnds(t *testing.T) {
	g := newGateServer(t)
	hunt := g.newTask(t, db.TaskCreateOptions{})
	snap, err := hunt.Store.PlanningSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := hunt.Store.SavePlanningProgress(t.Context(), snap, "needs_attention", "the round was cut off", nil); err != nil {
		t.Fatal(err)
	}
	shown := func() bool {
		t.Helper()
		code, body := g.do(t, "GET", "/api/tasks/"+hunt.ID, "")
		if code != 200 {
			t.Fatalf("%d %v", code, body)
		}
		return body["planning"] != nil
	}
	if !shown() {
		t.Error("a hunt that needs attention does not say so")
	}
	owner, ok := g.s.engine.markSettling(hunt.ID)
	if !ok {
		t.Fatal("the hunt is ending already")
	}
	if shown() {
		t.Error("a hunt that is ending needs no attention")
	}
	g.s.engine.clearSettling(hunt.ID, owner) // for example its time limit was taken away
	if !shown() {
		t.Error("a hunt that goes on does not say that it needs attention")
	}
}
