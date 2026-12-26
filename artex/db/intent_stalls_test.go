package db

import (
	"context"
	"encoding/json"
	"testing"
)

func TestStalledIntents(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	fact := func(outcome string) map[string]any { return map[string]any{"summary": "f", "outcome": outcome} }
	capability := func(status string, verified bool) map[string]any {
		return map[string]any{"subtype": FactSubtypeCapability, "status": status, "verified": verified}
	}
	checkpoint := func(stop string) map[string]any {
		return map[string]any{"subtype": FactSubtypeAutoCheckpoint, "outcome": "incomplete", "checkpoint": "Stopped: " + stop + ".\nWork directory: x"}
	}
	type yield struct {
		kind, state string
		payload     map[string]any
	}
	cutOff := yield{KindFact, "confirmed", checkpoint(StopTaskEnding + " and this run was cancelled")}
	type row struct {
		state  string // of the intent; "quota" = blocked because no model had quota left
		yields []yield
	}
	dead := row{state: "exhausted"}
	verified := row{state: "done", yields: []yield{{KindFact, "confirmed", fact("verified")}}}
	finding := func(state, status string) row {
		return row{state: "exhausted", yields: []yield{{KindFinding, state, map[string]any{"summary": "x", "status": status}}}}
	}
	// The rows of a case finish one after the other, the last one last.
	for _, tc := range []struct {
		name    string
		rows    []row
		current []yield // what the intent about to run left in an earlier run
		want    int
	}{
		{name: "no intent"},
		{name: "every finished state counts", rows: []row{{state: "done"}, dead, {state: "blocked"}}, want: 3},
		{name: "unfinished intents do not count", rows: []row{dead, {state: "open"}, {state: "running"}, {state: "paused"}}, want: 1},
		{name: "verified fact ends the streak", rows: []row{dead, dead, verified}, want: 0},
		{name: "only what came after the verified fact counts", rows: []row{dead, dead, verified, dead}, want: 1},
		{name: "live finding ends the streak", rows: []row{dead, finding("confirmed", "pending")}, want: 0},
		{name: "false positive", rows: []row{dead, finding("confirmed", "false_positive")}, want: 2},
		{name: "duplicate", rows: []row{dead, finding("confirmed", "duplicate")}, want: 2},
		{name: "ignored", rows: []row{dead, finding("confirmed", "ignored")}, want: 2},
		{name: "dismissed finding", rows: []row{dead, finding("dismissed", "")}, want: 2},
		{name: "dismissed verified fact", rows: []row{dead, {state: "done", yields: []yield{{KindFact, "dismissed", fact("verified")}}}}, want: 2},
		{name: "facts that prove nothing", rows: []row{
			{state: "done", yields: []yield{{KindFact, "confirmed", fact("negative")}}},
			{state: "done", yields: []yield{{KindFact, "confirmed", fact("")}}},
			{state: "exhausted", yields: []yield{{KindFact, "confirmed", checkpoint("the turn limit of the run was reached")}}},
			{state: "done", yields: []yield{{KindFact, "confirmed", capability("held", false)}}},
			{state: "done", yields: []yield{{KindFact, "confirmed", capability("required", true)}}},
		}, want: 5},
		{name: "verified capability ends the streak", rows: []row{dead,
			{state: "exhausted", yields: []yield{{KindFact, "confirmed", capability("held", true)}}}}, want: 0},
		{name: "stopped is skipped, not a reset", rows: []row{dead, {state: "stopped"}, dead}, want: 2},
		{name: "a stopped intent with a verified fact is skipped too", rows: []row{dead, {state: "stopped", yields: verified.yields}, dead}, want: 2},
		{name: "quota is skipped, not a reset", rows: []row{dead, {state: "quota"}, dead}, want: 2},
		{name: "cut off at the end of the task, not a reset", rows: []row{dead, {state: "exhausted", yields: []yield{cutOff}}, dead}, want: 2},
		{name: "cut off with a verified fact ends the streak", rows: []row{dead,
			{state: "exhausted", yields: []yield{cutOff, verified.yields[0]}}}, want: 0},
		{name: "cut off, then a dead end of its own", rows: []row{dead, {state: "exhausted", yields: []yield{cutOff,
			{KindFact, "confirmed", map[string]any{"outcome": "incomplete", "checkpoint": "every payload is escaped"}}}}}, want: 2},
		{name: "a checkpoint of the worker with the same words", rows: []row{dead, {state: "exhausted", yields: []yield{
			{KindFact, "confirmed", map[string]any{"outcome": "incomplete", "checkpoint": "Stopped: " + StopTaskEnding}}}}}, want: 2},
		{name: "cut off, then finished without a result", rows: []row{dead, {state: "done", yields: []yield{cutOff}}}, want: 2},
		{name: "reopened after the end of the task", rows: []row{dead}, current: []yield{cutOff}, want: 1},
		{name: "reopened after a dead end", rows: []row{dead},
			current: []yield{{KindFact, "confirmed", checkpoint("the turn limit of the run was reached")}}, want: 2},
		{name: "reopened twice counts once", rows: []row{dead}, current: []yield{
			{KindFact, "dismissed", checkpoint("the turn limit of the run was reached")},
			{KindFact, "confirmed", checkpoint("the run ended on an error")}}, want: 2},
		{name: "reopened with an earlier result", rows: []row{dead, dead}, current: []yield{
			{KindFact, "confirmed", checkpoint("the turn limit of the run was reached")}, {KindFact, "confirmed", fact("verified")}}, want: 0},
		{name: "reopened after a planner stop", rows: []row{dead}, current: []yield{
			{KindFact, "confirmed", checkpoint(StopByPlanner + "; continue it only if its direction is still worth it")}}, want: 1},
		{name: "reopened after a quota stop", rows: []row{dead},
			current: []yield{{KindFact, "confirmed", checkpoint(StopNoModel)}}, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expID, err := d.CreateExploration("stalled intents", "stalled intents")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, expID) })
			s := d.Exploration(expID)
			add := func(state string, yields []yield) int64 {
				t.Helper()
				id, err := s.AddIntent(map[string]any{"summary": "i"}, 1, nil, "planner")
				if err != nil {
					t.Fatal(err)
				}
				for _, y := range yields {
					n, err := s.AddNode(y.kind, y.payload, 0, y.state, "worker", nil)
					if err != nil {
						t.Fatal(err)
					}
					if err := s.Link(id, RelYields, n); err != nil {
						t.Fatal(err)
					}
				}
				if state == "quota" {
					token, err := s.ClaimIntentToken(id, "w")
					if err != nil {
						t.Fatal(err)
					}
					err = s.SettleIntentClaimBlocked(id, token, IntentBlockedLLMQuota)
					if err != nil {
						t.Fatal(err)
					}
				} else if err := s.SetIntentState(id, state); err != nil {
					t.Fatal(err)
				}
				return id
			}
			for _, r := range tc.rows {
				add(r.state, r.yields)
			}
			current := add("running", tc.current)
			if got, err := s.StalledIntents(context.Background(), current); err != nil || got != tc.want {
				t.Fatalf("stalled = %d, %v; want %d", got, err, tc.want)
			}
			ended, err := s.EndedIntents(context.Background(), current)
			if err != nil {
				t.Fatal(err)
			}
			got := 0
			for got < len(ended) && !ended[got].Gained {
				got++
			}
			if got != tc.want {
				t.Fatalf("ended = %+v, want %d before the first gain", ended, tc.want)
			}
		})
	}
}

// The order is the time an intent finished, not its id: a slow old intent that brings a
// result last ends the streak, and one that finished first does not.
func TestStalledIntentsOrder(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration("stalled order", "stalled order")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, expID) })
	s := d.Exploration(expID)
	var ids [3]int64
	for i := range ids {
		if ids[i], err = s.AddIntent(map[string]any{"summary": "i"}, 1, nil, "planner"); err != nil {
			t.Fatal(err)
		}
	}
	proof, err := s.AddNode(KindFact, map[string]any{"summary": "f", "outcome": "verified"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Link(ids[0], RelYields, proof); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		order [3]int
		want  int
	}{{[3]int{0, 1, 2}, 2}, {[3]int{1, 0, 2}, 1}, {[3]int{1, 2, 0}, 0}} {
		for _, i := range tc.order {
			if err := s.SetIntentState(ids[i], "exhausted"); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := s.StalledIntents(context.Background(), 0); err != nil || got != tc.want {
			t.Errorf("finished in the order %v: stalled = %d, %v; want %d", tc.order, got, err, tc.want)
		}
	}
}

// The last 100 are returned, newest first, each with its own payload and gain.
func TestEndedIntents(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration("ended intents", "ended intents")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, expID) })
	s := d.Exploration(expID)
	const all = 103
	var ids [all]int64
	for i := range ids {
		if ids[i], err = s.AddIntent(map[string]any{"summary": "i", "n": i}, 1, nil, "planner"); err != nil {
			t.Fatal(err)
		}
	}
	proof, err := s.AddNode(KindFact, map[string]any{"summary": "f", "outcome": "verified"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Link(ids[1], RelYields, proof); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids[1:] {
		if err := s.SetIntentState(id, "exhausted"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetIntentState(ids[0], "done"); err != nil { // the oldest one ends last
		t.Fatal(err)
	}
	check := func(want []int) {
		t.Helper()
		got, err := s.EndedIntents(context.Background(), 0)
		if err != nil || len(got) != len(want) {
			t.Fatalf("%d intents, %v; want %d", len(got), err, len(want))
		}
		for i, in := range got {
			var p struct{ N int }
			if err := json.Unmarshal(in.Payload, &p); err != nil || p.N != want[i] || in.Gained != (p.N == 1) {
				t.Fatalf("intent %d = %s gained=%v, %v; want n=%d", i, in.Payload, in.Gained, err, want[i])
			}
		}
	}
	want := []int{0}
	for n := all - 1; n > 3; n-- {
		want = append(want, n)
	}
	check(want)
	if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND id>=$2`, expID, ids[3]); err != nil {
		t.Fatal(err)
	}
	check([]int{0, 2, 1})
}
