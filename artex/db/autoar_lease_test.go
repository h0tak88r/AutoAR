package db

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"
)

// The way of a check through PutBackForLease and LeaseWaitOver, and who may not take it.
func TestPutBackForLease(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("lease", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	s, ctx := d.Exploration(task.ExplorationID), t.Context()
	const need = "the mutation lease of app.example.com is free"
	node := func(id int64) (state string, p struct {
		Hosts []string `json:"lease_hosts"`
		Tries int      `json:"lease_tries"`
		Why   string   `json:"dismissed_because"`
	}) {
		t.Helper()
		n, err := s.GetNode(id)
		if err != nil || n == nil {
			t.Fatalf("node %d: %v %v", id, n, err)
		}
		_ = json.Unmarshal(n.Payload, &p)
		return n.State, p
	}
	fact := func(intent int64, outcome, needs string) int64 {
		t.Helper()
		id, err := s.AddNode(KindFact, map[string]any{"summary": "seen", "outcome": outcome, "revisit_condition": needs}, 5, "confirmed", "work#1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Link(intent, RelYields, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	id, err := s.AddIntent(map[string]any{"summary": "Create an item", "asset_ids": []int64{7}}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	claim := func() string {
		t.Helper()
		token, err := s.ClaimIntentToken(id, "work#1")
		if err != nil || token == "" {
			t.Fatalf("claim: %q %v", token, err)
		}
		return token
	}
	token := claim()
	only, other, mixed := fact(id, "blocked", need), fact(id, "complete", need), fact(id, "blocked", need+", and a second test account")
	if try, err := s.PutBackForLease(ctx, id, "another token", []string{"app.example.com"}, nil); try != 0 || err != nil {
		t.Fatalf("a claim of another worker was put back: %d %v", try, err)
	}
	if state, _ := node(only); state != "confirmed" {
		t.Fatalf("its fact is %s", state)
	}
	for want := 1; want <= LeaseTries; want++ {
		if want > 1 {
			token = claim()
		}
		if try, err := s.PutBackForLease(ctx, id, token, []string{"app.example.com"}, nil); try != want || err != nil {
			t.Fatalf("put back %d: %d %v", want, try, err)
		}
		if state, p := node(id); state != "open" || p.Tries != want || !slices.Equal(p.Hosts, []string{"app.example.com"}) {
			t.Fatalf("put back %d: %s %+v", want, state, p)
		}
	}
	if state, p := node(only); state != "dismissed" || p.Why != leaseAgain {
		t.Errorf("the fact about the lease is %s, %q", state, p.Why)
	}
	for _, f := range []int64{other, mixed} {
		if state, p := node(f); state != "confirmed" || p.Why != "" {
			t.Errorf("fact %d is %s, %q", f, state, p.Why)
		}
	}
	// The fourth time it ends, and waits for nothing any more.
	token = claim()
	last, unseen := fact(id, "blocked", need), fact(id, "blocked", "the mutation lease of api.example.com is free")
	fact(id, "blocked", need+", and a second test account")
	if facts, err := s.LeaseNeeds(ctx, id); err != nil || len(facts) != 2 || facts[0].Fact != last || facts[0].Need != need || facts[1].Fact != unseen || time.Since(facts[0].Since).Abs() > time.Minute {
		t.Fatalf("it waits for %+v: %v", facts, err)
	}
	if try, err := s.PutBackForLease(ctx, id, token, []string{"app.example.com"}, nil); try != 0 || err != nil {
		t.Fatalf("a fourth time: %d %v", try, err)
	}
	if err := s.LeaseWaitOver(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	if _, p := node(id); p.Hosts == nil {
		t.Error("a check that runs lost what it waits for")
	}
	if err := s.SettleIntentClaim(id, token, "done"); err != nil {
		t.Fatal(err)
	}
	if err := s.LeaseWaitOver(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	if _, p := node(id); p.Hosts != nil || p.Tries != LeaseTries {
		t.Errorf("it still waits: %+v", p)
	}
	if state, _ := node(last); state != "confirmed" {
		t.Errorf("the last fact is %s", state)
	}
	hosts := func(*Node, string) []string { return []string{"app.example.com"} }
	if ids, err := s.PutBackFinishedForLease(ctx, hosts); len(ids) != 0 || err != nil {
		t.Errorf("a finished one goes on after its last time: %v %v", ids, err)
	}
	if err := s.LeaseWaitOver(ctx, id, []int64{last}); err != nil {
		t.Fatal(err)
	}
	if state, p := node(last); state != "dismissed" || p.Why != leaseGot {
		t.Errorf("it got the host, and its fact is %s, %q", state, p.Why)
	}
	if state, _ := node(unseen); state != "confirmed" {
		t.Errorf("it never got the other host, and that fact is %s", state)
	}

	// One that goes on: what it had is told apart from what it still waits for.
	id, err = s.AddIntent(map[string]any{"summary": "Create two"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token = claim()
	had, still := fact(id, "blocked", need), fact(id, "blocked", "the mutation lease of api.example.com is free")
	if try, err := s.PutBackForLease(ctx, id, token, []string{"api.example.com"}, []int64{had}); try != 1 || err != nil {
		t.Fatalf("put back: %d %v", try, err)
	}
	for f, why := range map[int64]string{had: leaseGot, still: leaseAgain} {
		if state, p := node(f); state != "dismissed" || p.Why != why {
			t.Errorf("fact %d is %s, %q", f, state, p.Why)
		}
	}

	// A finished check that never knew its host goes back all the same, once for two facts.
	id, err = s.AddIntent(map[string]any{"summary": "Create another"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	fact(id, "blocked", need)
	fact(id, "blocked", need)
	if err := s.SetIntentState(id, "exhausted"); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.PutBackFinishedForLease(ctx, func(*Node, string) []string { return nil }); !slices.Equal(ids, []int64{id}) || err != nil {
		t.Fatalf("put back %v %v", ids, err)
	}
	if state, p := node(id); state != "open" || p.Tries != 1 || p.Hosts == nil {
		t.Errorf("it is %s: %+v", state, p)
	}

	// One whose fact the planner made a new check of does not: that one does the rest. The
	// number of another fact that begins with the same digits is none of its business.
	var left []int64
	for _, follow := range []string{"Go on with #%d and send the change", "Go on with #%d0 and send the change"} {
		id, err := s.AddIntent(map[string]any{"summary": "Create a third"}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		f := fact(id, "blocked", need)
		if err := s.SetIntentState(id, "done"); err != nil {
			t.Fatal(err)
		}
		next, err := s.AddIntent(map[string]any{"summary": fmt.Sprintf(follow, f)}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetIntentState(next, "done"); err != nil {
			t.Fatal(err)
		}
		taken := len(left) == 0
		if facts, err := s.LeaseNeeds(ctx, id); err != nil || len(facts) != 1 || facts[0].Taken != taken {
			t.Errorf("after %q: %+v %v", follow, facts, err)
		}
		left = append(left, id)
	}
	if ids, err := s.PutBackFinishedForLease(ctx, hosts); !slices.Equal(ids, left[1:]) || err != nil {
		t.Errorf("put back %v of %v: %v", ids, left, err)
	}
}
