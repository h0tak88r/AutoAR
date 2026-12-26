package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The first check AutoAR asks for is there before the planner plans, and stands for the
// seed intent, which would do the whole hunt without it.
func TestFirstCheckOfAHunt(t *testing.T) {
	g := newGateServer(t)
	intents := func(body string) (out []*db.Node) {
		t.Helper()
		_, made := g.do(t, "POST", "/api/tasks", body)
		id, _ := made["id"].(string)
		g.cleanupTask(t, id)
		task, ok := g.m.Task(id)
		if !ok {
			t.Fatalf("no task: %v", made)
		}
		nodes, err := task.Store.ListByKind(db.KindIntent, 10)
		if err != nil {
			t.Fatal(err)
		}
		return nodes
	}
	const goal = `{"description":"first","goal":"` + gateTestGoal + `","seed_first_intent":true`
	got := intents(goal + `,"first_check":"Get two accounts\nRegister them.\nThen stop."}`)
	if len(got) != 1 || got[0].State != "open" || got[0].Origin != "autoar" || got[0].Priority != 10 {
		t.Fatalf("the checks: %+v", got)
	}
	var p struct{ Summary, Detail string }
	if err := json.Unmarshal(got[0].Payload, &p); err != nil || p.Summary != "Get two accounts" || p.Detail != "Register them.\nThen stop." {
		t.Errorf("the first check: %+v %v", p, err)
	}
	if got = intents(goal + `}`); len(got) != 1 || got[0].Origin != "seed" {
		t.Errorf("without a first check: %+v", got)
	}
	// Without goals nobody plans: the seed intent is the hunt.
	if got = intents(goal + `,"skip_goal_decomposition":true,"first_check":"Get two accounts"}`); len(got) != 2 {
		t.Errorf("without goals: %+v", got)
	}
}
