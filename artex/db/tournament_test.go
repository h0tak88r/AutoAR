package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type tournamentLab struct {
	d    *DB
	task *Task
	s    *ExplorationStore
	seq  int
}

func newTournamentLab(t *testing.T) *tournamentLab {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("tournament", "tournament", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return &tournamentLab{d: d, task: task, s: d.Exploration(task.ExplorationID)}
}

func (l *tournamentLab) intent(t *testing.T, state, origin string, payload map[string]any) int64 {
	t.Helper()
	id, err := l.s.AddIntent(payload, 1, nil, origin)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.s.SetIntentState(id, state); err != nil {
		t.Fatal(err)
	}
	return id
}

func (l *tournamentLab) node(t *testing.T, kind, state string, payload map[string]any, from int64, rel string) int64 {
	t.Helper()
	id, err := l.s.AddNode(kind, payload, 0, state, "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if from > 0 {
		if err := l.s.Link(from, rel, id); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func (l *tournamentLab) get(t *testing.T, id int64) *Node {
	t.Helper()
	n, err := l.s.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("node %d = %v, %v", id, n, err)
	}
	return n
}

// open holds a tournament of n branches on a new objective.
func (l *tournamentLab) open(t *testing.T, n int) (objective int64, branches []int64) {
	t.Helper()
	objective = l.intent(t, "exhausted", "planner", map[string]any{"summary": "o"})
	branches, err := l.s.OpenTournament(t.Context(), l.get(t, objective), "o", nil, n)
	if err != nil || len(branches) != n {
		t.Fatalf("branches = %v, %v", branches, err)
	}
	return objective, branches
}

// finding records a finding of intent, with one exchange bound in role unless it is "".
func (l *tournamentLab) finding(t *testing.T, intent int64, role, counterevidence string) *RecordedFinding {
	t.Helper()
	rec, err := l.s.RecordFinding(t.Context(), RecordFindingInput{TaskID: l.task.ID, IntentID: intent, VulnClass: "x", Name: "n",
		Severity: "high", Summary: "s", Worker: "w", Counterevidence: counterevidence})
	if err != nil {
		t.Fatal(err)
	}
	if role != "" {
		l.bind(t, rec.FindingID, role)
	}
	return rec
}

func (l *tournamentLab) bind(t *testing.T, finding int64, role string) {
	t.Helper()
	l.seq++
	snapshot := fmt.Sprintf("tournament-%d-%d", finding, l.seq)
	if _, err := l.d.Exec(`INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
VALUES ($1,'t',0,'http://a.test/','GET',200,'','','','',0,0)`, snapshot); err != nil {
		t.Fatal(err)
	}
	if _, err := l.d.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,position) VALUES ($1,$2,$3,1)`, finding, snapshot, role); err != nil {
		t.Fatal(err)
	}
}

func (l *tournamentLab) states(t *testing.T, ids ...int64) (states []string) {
	t.Helper()
	for _, id := range ids {
		states = append(states, l.get(t, id).State)
	}
	return states
}

// end returns when intent id ended, "" while it has no end.
func (l *tournamentLab) end(t *testing.T, id int64) (at string) {
	t.Helper()
	if err := l.d.QueryRow(`SELECT COALESCE(completed_at::text,'') FROM exploration_nodes WHERE id=$1`, id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

func (l *tournamentLab) keys(t *testing.T, id int64) map[string]any {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal(l.get(t, id).Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOpenTournament(t *testing.T) {
	l, stranger := newTournamentLab(t), newTournamentLab(t)
	ctx := t.Context()
	asset := func(host string) int64 {
		var id int64
		if err := l.d.QueryRow(`INSERT INTO assets(type,url,service_type) VALUES ('service',$1,'http') RETURNING id`, "http://"+host+"/").Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupExec(t, l.d, `DELETE FROM assets WHERE id=$1`, id) })
		return id
	}
	host := fmt.Sprintf("t%d.test", l.task.ID)
	a := asset(host)
	fact := l.node(t, KindFact, "confirmed", map[string]any{"summary": "f"}, 0, "")
	second := l.node(t, KindFact, "confirmed", map[string]any{"summary": "g"}, 0, "")
	id, err := l.s.AddIntent(map[string]any{"summary": "o", "asset_ids": []int64{a}}, 7, []int64{a}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for _, parent := range []int64{fact, second} {
		if err := l.s.Link(parent, RelDerivedFrom, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.s.Link(l.node(t, KindFact, "confirmed", map[string]any{"summary": "h"}, 0, ""), RelSpawns, id); err != nil {
		t.Fatal(err)
	}
	if err := l.s.SetIntentState(id, "exhausted"); err != nil {
		t.Fatal(err)
	}
	objective, err := l.s.TournamentObjective(ctx, id)
	if err != nil || !reflect.DeepEqual(objective.Anchors, []int64{a}) {
		t.Fatalf("objective = %+v, %v", objective, err)
	}
	b := asset("b." + host)
	open, err := l.s.AddIntent(map[string]any{"summary": "open"}, 1, []int64{b, a}, "planner") // holds no tournament
	if err != nil {
		t.Fatal(err)
	}
	if n, err := l.s.TournamentObjective(ctx, open); err != nil || !reflect.DeepEqual(n.Anchors, []int64{a, b}) {
		t.Fatalf("assets = %+v, %v; want %d and %d", n, err, a, b)
	}
	// Tasks have nothing to do with each other.
	if n, err := stranger.s.TournamentObjective(ctx, id); err != nil || n != nil {
		t.Fatalf("read by another task: %+v, %v", n, err)
	}
	if ids, err := stranger.s.OpenTournament(ctx, objective, "o", nil, 2); err != nil || ids != nil {
		t.Fatalf("opened by another task: %v, %v", ids, err)
	}
	stranger.open(t, 2)

	// The objective changed since it was read.
	if ok, err := l.s.ReopenIntent(id); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ids, err := l.s.OpenTournament(ctx, objective, "o", []int64{a}, 3); err != nil || ids != nil {
		t.Fatalf("on a reopened objective: %v, %v", ids, err)
	}
	if err := l.s.SetIntentState(id, "exhausted"); err != nil {
		t.Fatal(err)
	}
	if ids, err := l.s.OpenTournament(ctx, objective, "o", []int64{a, 1 << 40}, 3); err == nil || ids != nil {
		t.Fatalf("with a missing asset: %v, %v", ids, err)
	}

	// Several planning rounds at the same time create one group.
	var mu sync.Mutex
	var wg sync.WaitGroup
	var ids []int64
	start := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			<-start
			got, err := l.s.OpenTournament(ctx, objective, "o", []int64{a}, 3)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			ids = append(ids, got...)
		})
	}
	close(start)
	wg.Wait()
	if len(ids) != 3 {
		t.Fatalf("branches = %v, want one group of 3", ids)
	}
	for i, branch := range ids {
		n, err := l.s.TournamentObjective(ctx, branch)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"summary": "o", "asset_ids": []any{float64(a)}, "branch_group_id": float64(id), "branch": string("ABC"[i])}
		if p := l.keys(t, branch); !reflect.DeepEqual(p, want) || n.State != "open" || n.Priority != 7 || n.Origin != OriginTournament || !reflect.DeepEqual(n.Anchors, []int64{a}) {
			t.Fatalf("branch %d = %+v %v", i, n, p)
		}
		var parents []int64
		edges, err := l.s.EdgesTouching([]int64{branch})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range edges {
			if e.Rel != RelDerivedFrom || e.To != branch {
				t.Fatalf("edge = %+v", e)
			}
			parents = append(parents, e.From)
		}
		if slices.Sort(parents); !reflect.DeepEqual(parents, []int64{fact, second}) {
			t.Fatalf("parents = %v, want %d and %d", parents, fact, second)
		}
	}

	// Another objective waits for the group; a paused branch and one that waits for a model
	// hold it like an open one.
	other := l.get(t, l.intent(t, "exhausted", "planner", map[string]any{"summary": "p"}))
	for i, state := range []string{"exhausted", "blocked", "open", "running", "paused"} {
		if err := l.s.SetIntentState(ids[min(i, 2)], state); err != nil {
			t.Fatal(err)
		}
		if got, err := l.s.OpenTournament(ctx, other, "p", nil, 2); err != nil || got != nil {
			t.Fatalf("beside a branch that is %s: %v, %v", state, got, err)
		}
	}
	if err := l.s.SetIntentBlockedReason(ids[2], IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}
	if got, err := l.s.OpenTournament(ctx, other, "p", nil, 2); err != nil || got != nil {
		t.Fatalf("beside a group that waits for a model: %v, %v", got, err)
	}
	if err := l.s.SetIntentState(ids[2], "done"); err != nil {
		t.Fatal(err)
	}
	if again, err := l.s.OpenTournament(ctx, objective, "o", nil, 2); err != nil || again != nil {
		t.Fatalf("second tournament on one objective: %v, %v", again, err)
	}
	got, err := l.s.OpenTournament(ctx, other, "p", nil, 2)
	if err != nil || len(got) != 2 {
		t.Fatalf("after the group ended: %v, %v", got, err)
	}
	_, listed := l.keys(t, got[0])["asset_ids"]
	if n := l.get(t, got[0]); n.Priority != 5 || listed {
		t.Fatalf("branch of an objective with priority 1 and no asset = %+v", n)
	}

	// A decided group does not hold the next one, although its winner still runs.
	if err := l.s.SetIntentState(got[1], "running"); err != nil {
		t.Fatal(err)
	}
	l.finding(t, got[1], "proof", "")
	if decided, _, err := l.s.SettleTournaments(ctx, nil); err != nil || len(decided) != 1 {
		t.Fatalf("decided = %v, %v", decided, err)
	}
	// A capability is the parent of its branches itself; priority 9 is cut to 8.
	capability, err := l.s.AddNode(KindFact, map[string]any{"subtype": FactSubtypeCapability}, 9, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.s.Link(fact, RelDerivedFrom, capability); err != nil {
		t.Fatal(err)
	}
	got, err = l.s.OpenTournament(ctx, l.get(t, capability), "c", nil, 2)
	if err != nil || len(got) != 2 {
		t.Fatalf("on a capability: %v, %v", got, err)
	}
	if edges, err := l.s.EdgesTouching(got[:1]); err != nil || !reflect.DeepEqual(edges, []Edge{{capability, RelDerivedFrom, got[0]}}) || l.get(t, got[0]).Priority != 8 {
		t.Fatalf("edges = %v, %v", edges, err)
	}
}

// A direction gets one tournament, also when an operator deletes its branches or the
// planner queues the same direction again.
func TestOneTournamentPerDirection(t *testing.T) {
	l, stranger := newTournamentLab(t), newTournamentLab(t)
	stalled := func(what string, want int64) {
		t.Helper()
		got, err := l.s.StalledObjective(t.Context())
		if err != nil || (got != nil) != (want != 0) || got != nil && got.ID != want {
			t.Fatalf("%s: %+v, %v; want %d", what, got, err, want)
		}
	}
	stranger.open(t, 2)
	stalled("held by another task", l.intent(t, "exhausted", "planner", map[string]any{"summary": "o"}))
	objective, ids := l.open(t, 2)
	for _, id := range ids {
		if _, err := l.s.CancelIntent(id); err != nil {
			t.Fatal(err)
		}
	}
	stalled("its branches are deleted", 0)
	if got, err := l.s.OpenTournament(t.Context(), l.get(t, objective), "o", nil, 2); err != nil || got != nil {
		t.Fatalf("second tournament: %v, %v", got, err)
	}
	l.intent(t, "exhausted", "planner", map[string]any{"summary": "o"})
	stalled("queued again", 0)
	stalled("another direction", l.intent(t, "exhausted", "planner", map[string]any{"summary": "p"}))
	// The capability that a tournament used.
	capability := l.get(t, l.node(t, KindFact, "confirmed", map[string]any{"subtype": FactSubtypeCapability, "summary": "q"}, 0, ""))
	ids, err := l.s.OpenTournament(t.Context(), capability, "c", nil, 2)
	if err != nil || len(ids) != 2 {
		t.Fatal(ids, err)
	}
	for _, id := range ids {
		if _, err := l.s.CancelIntent(id); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := l.s.UntriedCapabilities(t.Context(), capability.ID); err != nil || got != nil {
		t.Fatalf("untried = %v, %v", got, err)
	}
	stalled("a direction in the words of a used capability", l.intent(t, "exhausted", "planner", map[string]any{"summary": "q"}))
}

func TestStalledObjective(t *testing.T) {
	type row struct {
		state, origin string
		gain          bool
		checkpoint    string
		reason        string // why it is blocked
		ended         int    // minute of its end, 0 = as it came
	}
	dead := row{state: "exhausted", origin: "planner"}
	for _, tc := range []struct {
		name string
		rows []row
		want int // index of the objective, -1 = none
	}{
		{"no intent", nil, -1},
		{"newest", []row{dead, dead}, 1},
		{"done without a result", []row{{state: "done", origin: "planner"}}, 0},
		{"blocked", []row{{state: "blocked", origin: "planner"}}, 0},
		{"newest has a result", []row{dead, {state: "done", origin: "planner", gain: true}}, -1},
		{"stopped says nothing", []row{dead, {state: "stopped", origin: "planner"}}, 0},
		{"cut off at the end of the task says nothing", []row{dead, {state: "exhausted", origin: "planner", checkpoint: StopTaskEnding}}, 0},
		{"newest was cut off and has a result", []row{dead, {state: "exhausted", origin: "planner", gain: true, checkpoint: StopTaskEnding}}, -1},
		{"waits for a model", []row{dead, {state: "blocked", origin: "planner", reason: IntentBlockedLLMQuota}}, 0},
		{"created first and ended last", []row{{state: "exhausted", origin: "planner", ended: 2}, {state: "exhausted", origin: "planner", ended: 1}}, 0},
		{"ended together", []row{{state: "exhausted", origin: "planner", ended: 1}, {state: "exhausted", origin: "planner", ended: 1}}, 1},
		{"open and running", []row{{state: "open", origin: "planner"}, {state: "running", origin: "planner"}}, -1},
		{"only of the planner", []row{dead, {state: "exhausted", origin: "seed"}, {state: "exhausted", origin: OriginTournament}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTournamentLab(t)
			var ids []int64
			for _, r := range tc.rows {
				id := l.intent(t, r.state, r.origin, map[string]any{"summary": "i"})
				if r.gain {
					l.node(t, KindFact, "confirmed", map[string]any{"outcome": "verified"}, id, RelYields)
				}
				if r.checkpoint != "" {
					l.node(t, KindFact, "confirmed", map[string]any{"subtype": FactSubtypeAutoCheckpoint, "checkpoint": "Stopped: " + r.checkpoint}, id, RelYields)
				}
				if r.reason != "" {
					if err := l.s.SetIntentBlockedReason(id, r.reason); err != nil {
						t.Fatal(err)
					}
				}
				if r.ended > 0 {
					if _, err := l.d.Exec(`UPDATE exploration_nodes SET completed_at=to_timestamp($2::int*60) WHERE id=$1`, id, r.ended); err != nil {
						t.Fatal(err)
					}
				}
				ids = append(ids, id)
			}
			got, err := l.s.StalledObjective(t.Context())
			if err != nil || (got != nil) != (tc.want >= 0) || got != nil && got.ID != ids[tc.want] {
				t.Fatalf("objective = %+v, %v; want row %d", got, err, tc.want)
			}
			if got == nil {
				return
			}
			if ids, err := l.s.OpenTournament(t.Context(), got, "o", nil, 2); err != nil || len(ids) != 2 {
				t.Fatal(ids, err)
			}
			if got, err = l.s.StalledObjective(t.Context()); err != nil || got != nil {
				t.Fatalf("after its tournament: %+v, %v", got, err)
			}
		})
	}
}

func TestUntriedCapabilities(t *testing.T) {
	l := newTournamentLab(t)
	add := func() (capability, proof int64) {
		proof = l.node(t, KindFact, "confirmed", map[string]any{"summary": "p"}, 0, "")
		return l.node(t, KindFact, "confirmed", map[string]any{"subtype": FactSubtypeCapability, "proving_ids": []int64{proof}}, 0, ""), proof
	}
	var want []int64
	for _, tc := range []struct {
		name    string
		untried bool
		use     func(capability, proof int64)
	}{
		{"untouched", true, func(int64, int64) {}},
		{"an intent on something else", true, func(int64, int64) { l.intent(t, "open", "planner", map[string]any{"consumes": []int64{1}}) }},
		{"derived from it", false, func(c, _ int64) {
			if err := l.s.Link(c, RelDerivedFrom, l.intent(t, "exhausted", "planner", nil)); err != nil {
				t.Fatal(err)
			}
		}},
		{"derived from its proof", false, func(_, p int64) {
			if err := l.s.Link(p, RelDerivedFrom, l.intent(t, "open", "planner", nil)); err != nil {
				t.Fatal(err)
			}
		}},
		{"its proof has another consequence", true, func(_, p int64) {
			l.node(t, KindFact, "confirmed", map[string]any{"summary": "q"}, p, RelDerivedFrom)
		}},
		{"consumed by id", false, func(c, _ int64) { l.intent(t, "open", "planner", map[string]any{"consumes": []any{c, "x"}}) }},
		{"consumed by id as text", false, func(c, _ int64) { l.intent(t, "open", "planner", map[string]any{"consumes": []any{fmt.Sprint(c)}}) }},
		{"had a tournament", false, func(c, _ int64) {
			if _, err := l.d.Exec(`UPDATE exploration_nodes SET payload=payload||'{"tournament":true}' WHERE id=$1`, c); err != nil {
				t.Fatal(err)
			}
		}},
		{"its intent still runs", false, func(c, _ int64) {
			if err := l.s.Link(l.intent(t, "running", "planner", nil), RelYields, c); err != nil {
				t.Fatal(err)
			}
		}},
		{"its intent has ended", true, func(c, _ int64) {
			if err := l.s.Link(l.intent(t, "done", "planner", nil), RelYields, c); err != nil {
				t.Fatal(err)
			}
		}},
		{"dismissed", false, func(c, _ int64) {
			if err := l.s.SetNodeState(c, "dismissed"); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		c, p := add()
		tc.use(c, p)
		if tc.untried {
			want = append(want, c)
		}
		got, err := l.s.UntriedCapabilities(t.Context(), c)
		if err != nil || slices.Contains(got, c) != tc.untried {
			t.Errorf("%s: %v, %v; want %d in it: %v", tc.name, got, err, c, tc.untried)
		}
	}
	newTournamentLab(t).node(t, KindFact, "confirmed", map[string]any{"subtype": FactSubtypeCapability}, 0, "") // of another task
	// An intent that existed before the capability did not use it.
	proof := l.node(t, KindFact, "confirmed", map[string]any{"summary": "p"}, 0, "")
	if err := l.s.Link(proof, RelDerivedFrom, l.intent(t, "open", "planner", nil)); err != nil {
		t.Fatal(err)
	}
	last := l.node(t, KindFact, "confirmed", map[string]any{"subtype": FactSubtypeCapability, "proving_ids": []int64{proof}}, 0, "")
	slices.Reverse(want)
	if got, err := l.s.UntriedCapabilities(t.Context(), last); err != nil || !reflect.DeepEqual(got, append([]int64{last}, want...)) {
		t.Fatalf("untried = %v, %v; want %d and %v, newest first", got, err, last, want)
	}
	if got, err := l.s.UntriedCapabilities(t.Context(), last-1); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("untried up to %d = %v, %v; want %v", last-1, got, err, want)
	}
}

// What decides a tournament, and what does not.
func TestSettleTournamentsEvidence(t *testing.T) {
	goal := func(l *tournamentLab, t *testing.T, state string, proof int64) {
		id := l.node(t, KindGoal, state, map[string]any{"text": "g"}, 0, "")
		if err := l.s.Link(proof, RelProves, id); err != nil {
			t.Fatal(err)
		}
	}
	status := func(l *tournamentLab, t *testing.T, node int64, status string) {
		if _, err := l.d.Exec(`UPDATE exploration_nodes SET payload=payload||jsonb_build_object('status',$2::text) WHERE id=$1`, node, status); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		won  bool
		show func(l *tournamentLab, t *testing.T, branch int64)
	}{
		{"nothing", false, func(*tournamentLab, *testing.T, int64) {}},
		{"proof", true, func(l *tournamentLab, t *testing.T, b int64) { l.finding(t, b, "proof", "tried a and b") }},
		{"verification", true, func(l *tournamentLab, t *testing.T, b int64) { l.finding(t, b, "verification", "") }},
		{"only a supporting exchange", false, func(l *tournamentLab, t *testing.T, b int64) { l.finding(t, b, "supporting", "") }},
		{"no exchange", false, func(l *tournamentLab, t *testing.T, b int64) { l.finding(t, b, "", "") }},
		{"one check doubts it", false, func(l *tournamentLab, t *testing.T, b int64) { l.finding(t, b, "proof", "a\nImpact: no") }},
		{"the other check doubts it", false, func(l *tournamentLab, t *testing.T, b int64) { l.finding(t, b, "proof", "Decoy: yes") }},
		{"a finding of no intent", false, func(l *tournamentLab, t *testing.T, b int64) { l.finding(t, 0, "proof", "") }},
		{"false positive", false, func(l *tournamentLab, t *testing.T, b int64) {
			status(l, t, l.finding(t, b, "proof", "").NodeID, "false_positive")
		}},
		{"dismissed finding", false, func(l *tournamentLab, t *testing.T, b int64) {
			if err := l.s.SetNodeState(l.finding(t, b, "proof", "").NodeID, "dismissed"); err != nil {
				t.Fatal(err)
			}
		}},
		{"verified fact", false, func(l *tournamentLab, t *testing.T, b int64) {
			l.node(t, KindFact, "confirmed", map[string]any{"outcome": "verified"}, b, RelYields)
		}},
		{"fact that proves a met goal", true, func(l *tournamentLab, t *testing.T, b int64) {
			goal(l, t, "met", l.node(t, KindFact, "confirmed", map[string]any{"summary": "f"}, b, RelYields))
		}},
		{"doubted finding that proves a met goal", true, func(l *tournamentLab, t *testing.T, b int64) {
			goal(l, t, "met", l.finding(t, b, "", "Impact: no").NodeID)
		}},
		{"dismissed fact that proves a met goal", false, func(l *tournamentLab, t *testing.T, b int64) {
			goal(l, t, "met", l.node(t, KindFact, "dismissed", map[string]any{"summary": "f"}, b, RelYields))
		}},
		{"goal still open", false, func(l *tournamentLab, t *testing.T, b int64) {
			goal(l, t, "open", l.node(t, KindFact, "confirmed", map[string]any{"summary": "f"}, b, RelYields))
		}},
		{"goal met by another intent", false, func(l *tournamentLab, t *testing.T, b int64) {
			l.node(t, KindFact, "confirmed", map[string]any{"summary": "f"}, b, RelYields)
			goal(l, t, "met", l.node(t, KindFact, "confirmed", map[string]any{"summary": "g"}, l.intent(t, "done", "planner", nil), RelYields))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTournamentLab(t)
			objective, ids := l.open(t, 2)
			tc.show(l, t, ids[1])
			decided, halted, err := l.s.SettleTournaments(t.Context(), []string{"Impact: ", "Decoy: "})
			if err != nil || halted != nil {
				t.Fatal(halted, err)
			}
			var want []TournamentResult
			states := []string{"open", "open"}
			if tc.won {
				want = []TournamentResult{{Objective: objective, Winner: ids[1], Branch: "B", Stopped: 1}}
				states[0] = "stopped"
			}
			if got := l.states(t, ids...); !reflect.DeepEqual(decided, want) || !reflect.DeepEqual(got, states) {
				t.Fatalf("decided = %+v, states %v; want %+v, %v", decided, got, want, states)
			}
			if end := l.end(t, ids[1]); end != "" {
				t.Fatalf("the open branch ended %q", end)
			}
		})
	}
}

// What was shown before the tournament does not decide it, even when a branch reports it
// again.
func TestSettleTournamentsOldEvidence(t *testing.T) {
	l := newTournamentLab(t)
	old := l.intent(t, "done", "planner", map[string]any{"summary": "old"})
	fact := l.node(t, KindFact, "confirmed", map[string]any{"summary": "f"}, old, RelYields)
	if err := l.s.Link(fact, RelProves, l.node(t, KindGoal, "met", map[string]any{"text": "g"}, 0, "")); err != nil {
		t.Fatal(err)
	}
	proven, verified, unproven := l.finding(t, old, "proof", ""), l.finding(t, old, "verification", ""), l.finding(t, old, "supporting", "")
	_, ids := l.open(t, 2)
	if err := l.s.Link(ids[0], RelYields, fact); err != nil {
		t.Fatal(err)
	}
	report := func(rec *RecordedFinding, want bool) {
		t.Helper()
		if result, err := l.s.BranchReported(t.Context(), ids[1], rec.FindingID); err != nil || result != want {
			t.Fatalf("result = %v, %v; want %v", result, err, want)
		}
	}
	for _, rec := range []*RecordedFinding{proven, verified} {
		report(rec, false)
		l.bind(t, rec.FindingID, "proof")
	}
	report(unproven, true)
	if decided, _, err := l.s.SettleTournaments(t.Context(), nil); err != nil || decided != nil {
		t.Fatalf("decided = %+v, %v", decided, err)
	}
	// The first proof of an older finding is something new.
	l.bind(t, unproven.FindingID, "proof")
	if decided, _, err := l.s.SettleTournaments(t.Context(), nil); err != nil || len(decided) != 1 || decided[0].Winner != ids[1] {
		t.Fatalf("decided = %+v, %v; want %d", decided, err, ids[1])
	}
}

// Several branches report one finding. The one that reported it last wins, because the
// proof came with that report.
func TestBranchReported(t *testing.T) {
	other := newTournamentLab(t)
	foreign := other.finding(t, 0, "", "")
	_, theirs := other.open(t, 2)
	for name, tc := range map[string]struct {
		again []int // branches that report it again, in this order
		want  int
	}{
		"nobody else":         {nil, 0},
		"a second branch":     {[]int{1}, 1},
		"the third one":       {[]int{1, 2}, 2},
		"the first one again": {[]int{1, 0}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			l := newTournamentLab(t)
			_, ids := l.open(t, 3)
			rec := l.finding(t, ids[0], "", "")
			planner := l.intent(t, "running", "planner", map[string]any{"summary": "p"})
			for _, i := range tc.again {
				if result, err := l.s.BranchReported(t.Context(), ids[i], rec.FindingID); err != nil || !result {
					t.Fatal(result, err)
				}
			}
			for _, report := range [][2]int64{{planner, rec.FindingID}, {ids[2], foreign.FindingID}, {theirs[0], rec.FindingID}, {0, rec.FindingID}} {
				if result, err := l.s.BranchReported(t.Context(), report[0], report[1]); err != nil || result {
					t.Fatal(report, result, err)
				}
			}
			intents, err := l.s.FindingIntents()
			if err != nil || !reflect.DeepEqual(intents, map[int64]int64{rec.NodeID: ids[tc.want]}) {
				t.Fatalf("intents = %v, %v; want branch %d", intents, err, ids[tc.want])
			}
			if decided, _, err := l.s.SettleTournaments(t.Context(), nil); err != nil || decided != nil {
				t.Fatalf("without a proof: %+v, %v", decided, err)
			}
			l.bind(t, rec.FindingID, "proof")
			decided, _, err := l.s.SettleTournaments(t.Context(), nil)
			if err != nil || len(decided) != 1 || decided[0].Winner != ids[tc.want] || decided[0].Branch != string("ABC"[tc.want]) || decided[0].Stopped != 2 {
				t.Fatalf("decided = %+v, %v; want %d", decided, err, ids[tc.want])
			}
		})
	}
}

// A proof without a doubt answers the remarks on the reports before it. They stay readable
// and no longer keep the finding from deciding, but only a report that is a result does it.
func TestBranchReportedAnswersRemarks(t *testing.T) {
	const remark, decoy = "Impact check: ", "Decoy check: "
	l := newTournamentLab(t)
	planner := l.intent(t, "running", "planner", map[string]any{"summary": "p"})
	_, ids := l.open(t, 2)
	rec := l.finding(t, ids[0], "proof", "tried twice\n"+remark+"no page\n"+decoy+"a trap\n"+remark+"empty")
	other := l.finding(t, planner, "", remark+"no page")
	stands := func(want string) {
		t.Helper()
		var got string
		if err := l.d.QueryRow(`SELECT counterevidence FROM findings WHERE id=$1`, rec.FindingID).Scan(&got); err != nil || got != want {
			t.Fatalf("counterevidence = %q, %v; want %q", got, err, want)
		}
	}
	before := "tried twice\n" + remark + "no page\n" + decoy + "a trap\n" + remark + "empty"
	for _, report := range []struct {
		intent   int64
		answered []string
		want     bool
	}{{planner, []string{remark, decoy}, false}, {ids[1], nil, true}} {
		if ok, err := l.s.BranchReported(t.Context(), report.intent, rec.FindingID, report.answered...); err != nil || ok != report.want {
			t.Fatal(report, ok, err)
		}
		stands(before)
	}
	if decided, _, err := l.s.SettleTournaments(t.Context(), []string{remark, decoy}); err != nil || decided != nil {
		t.Fatalf("decided with a doubt: %+v, %v", decided, err)
	}
	if ok, err := l.s.BranchReported(t.Context(), ids[1], rec.FindingID, remark, decoy, "Other: "); err != nil || !ok {
		t.Fatal(ok, err)
	}
	var untouched string
	if err := l.d.QueryRow(`SELECT counterevidence FROM findings WHERE id=$1`, other.FindingID).Scan(&untouched); err != nil || untouched != remark+"no page" {
		t.Fatalf("the remark on another finding = %q, %v", untouched, err)
	}
	stands("tried twice\nBefore the last proof, impact check: no page\nBefore the last proof, decoy check: a trap\nBefore the last proof, impact check: empty")
	if decided, _, err := l.s.SettleTournaments(t.Context(), []string{remark, decoy}); err != nil || len(decided) != 1 || decided[0].Winner != ids[1] {
		t.Fatalf("decided = %+v, %v; want %d", decided, err, ids[1])
	}
}

// A doubt that nobody answered says that the proofs before it did not do: the branch that
// answers it brought the first one, however old the finding is.
func TestBranchReportedAnswersAnOldDoubt(t *testing.T) {
	const remark = "Impact check: "
	l := newTournamentLab(t)
	planner := l.intent(t, "done", "planner", map[string]any{"summary": "p"})
	doubted, proven := l.finding(t, planner, "proof", remark+"no page"), l.finding(t, planner, "proof", "")
	_, ids := l.open(t, 2)
	for _, report := range []struct {
		rec      *RecordedFinding
		answered []string
		want     bool
	}{{proven, []string{remark}, false}, {doubted, nil, false}, {doubted, []string{"Decoy check: "}, false}, {doubted, []string{"Decoy check: ", remark}, true}} {
		if decided, _, err := l.s.SettleTournaments(t.Context(), []string{remark}); err != nil || decided != nil {
			t.Fatalf("decided = %+v, %v", decided, err)
		}
		if ok, err := l.s.BranchReported(t.Context(), ids[1], report.rec.FindingID, report.answered...); err != nil || ok != report.want {
			t.Fatal(report, ok, err)
		}
	}
	if decided, _, err := l.s.SettleTournaments(t.Context(), []string{remark}); err != nil || len(decided) != 1 || decided[0].Winner != ids[1] {
		t.Fatalf("decided = %+v, %v; want %d", decided, err, ids[1])
	}
}

// A sibling that repeats the finding of the winner in its last report does not take it. A
// finding of its own stays its own.
func TestBranchReportedLeavesTheFindingOfTheWinner(t *testing.T) {
	l := newTournamentLab(t)
	_, ids := l.open(t, 2)
	won, other := l.finding(t, ids[0], "proof", ""), l.finding(t, 0, "", "")
	if decided, _, err := l.s.SettleTournaments(t.Context(), nil); err != nil || len(decided) != 1 || decided[0].Winner != ids[0] {
		t.Fatalf("decided = %+v, %v; want %d", decided, err, ids[0])
	}
	for _, report := range []struct {
		branch  int64
		finding *RecordedFinding
		want    bool
	}{{ids[1], won, false}, {ids[0], won, true}, {ids[1], other, true}} {
		if ok, err := l.s.BranchReported(t.Context(), report.branch, report.finding.FindingID); err != nil || ok != report.want {
			t.Fatal(report, ok, err)
		}
	}
	intents, err := l.s.FindingIntents()
	if want := map[int64]int64{won.NodeID: ids[0], other.NodeID: ids[1]}; err != nil || !reflect.DeepEqual(intents, want) {
		t.Fatalf("intents = %v, %v; want %v", intents, err, want)
	}
}

// A branch can report a finding that already existed — whether saved before the branch
// or saved without an intent after the branch (higher node ID). It stays when the branch
// is deleted, unlike findings the branch actually created (even if re-reported later by
// the same branch) and an older fact that only it yields.
func TestDeletedBranchKeepsAKnownFinding(t *testing.T) {
	l := newTournamentLab(t)
	known, fact := l.finding(t, 0, "", ""), l.node(t, KindFact, "confirmed", map[string]any{"summary": "f"}, 0, "")
	_, ids := l.open(t, 2)
	after := l.finding(t, 0, "", "") // saved without an intent after the branch: after.NodeID > ids[1]
	own := l.finding(t, ids[1], "", "")
	ownReReported := l.finding(t, ids[1], "proof", "Impact check: redirect only")
	if err := l.s.Link(ids[1], RelYields, fact); err != nil {
		t.Fatal(err)
	}
	for _, fid := range []int64{known.FindingID, after.FindingID} {
		if ok, err := l.s.BranchReported(t.Context(), ids[1], fid); err != nil || !ok {
			t.Fatal(fid, ok, err)
		}
	}
	if ok, err := l.s.BranchReported(t.Context(), ids[1], ownReReported.FindingID, "Impact check: "); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err := l.s.CancelIntent(ids[1]); err != nil {
		t.Fatal(err)
	}
	var left []int64
	rows, err := l.d.Query(`SELECT id FROM findings WHERE id IN ($1,$2,$3,$4) ORDER BY id`, known.FindingID, after.FindingID, own.FindingID, ownReReported.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		left = append(left, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []int64{known.FindingID, after.FindingID}
	slices.Sort(want)
	if !slices.Equal(left, want) {
		t.Fatalf("findings left = %v, want %v", left, want)
	}
	for _, keptNode := range []int64{known.NodeID, after.NodeID} {
		if n, err := l.s.GetNode(keptNode); err != nil || n == nil {
			t.Fatalf("kept finding node %d = %+v, %v", keptNode, n, err)
		}
	}
	for _, deletedNode := range []int64{own.NodeID, ownReReported.NodeID, fact} {
		if n, err := l.s.GetNode(deletedNode); err != nil || n != nil {
			t.Fatalf("deleted node %d = %+v, %v", deletedNode, n, err)
		}
	}
}

func TestCancelIntentDeletionSetPreservesReReportedFindings(t *testing.T) {
	t.Parallel()
	t.Run("preserves re-reported finding with higher ID while deleting own findings and facts", func(t *testing.T) {
		// branch 10 re-reported finding 20 (created without an intent after branch 10)
		// and legacy finding 5 (older than branch 10), created finding 21, and yields older fact 4.
		kind := map[int64]string{
			4:  KindFact,
			5:  KindFinding,
			10: KindIntent,
			20: KindFinding,
			21: KindFinding,
		}
		reReported := map[[2]int64]bool{{10, 20}: true}
		parentsOf := map[int64][]int64{
			4:  {10},
			5:  {10},
			20: {10},
			21: {10},
		}
		downOf := map[int64][]int64{
			10: {4, 5, 20, 21},
		}
		del := cancelIntentDeletionSet(10, kind, nil, nil, reReported, parentsOf, downOf)
		for _, wantDel := range []int64{10, 4, 21} {
			if !del[wantDel] {
				t.Errorf("node %d was not deleted: %v", wantDel, del)
			}
		}
		for _, wantKeep := range []int64{5, 20} {
			if del[wantKeep] {
				t.Errorf("re-reported finding %d was wrongly deleted: %v", wantKeep, del)
			}
		}
	})

	t.Run("cascade deletion deletes finding if its creator is also deleted, preserves if all parents only re-reported", func(t *testing.T) {
		// root 1 -> fact 2 -> branchA 10, branchB 11
		// branchA created finding 30; branchB re-reported finding 30.
		// Both branchA and branchB only re-reported intent-less finding 31.
		kind := map[int64]string{
			1:  KindIntent,
			2:  KindFact,
			10: KindIntent,
			11: KindIntent,
			30: KindFinding,
			31: KindFinding,
		}
		reReported := map[[2]int64]bool{
			{11, 30}: true,
			{10, 31}: true,
			{11, 31}: true,
		}
		parentsOf := map[int64][]int64{
			2:  {1},
			10: {2},
			11: {2},
			30: {10, 11},
			31: {10, 11},
		}
		downOf := map[int64][]int64{
			1:  {2},
			2:  {10, 11},
			10: {30, 31},
			11: {30, 31},
		}
		// Deleting branchA alone keeps finding 30 because branchB still points to it.
		if delA := cancelIntentDeletionSet(10, kind, nil, nil, reReported, parentsOf, downOf); delA[30] || delA[31] {
			t.Errorf("deleting branchA alone deleted shared/re-reported finding: %v", delA)
		}
		// Deleting branchB alone keeps both 30 and 31 (both are re-reported by branchB).
		if delB := cancelIntentDeletionSet(11, kind, nil, nil, reReported, parentsOf, downOf); delB[30] || delB[31] {
			t.Errorf("deleting branchB alone deleted re-reported finding: %v", delB)
		}
		// Cascading root 1 deletes both branches: 30 goes (creator 10 is deleted), 31 stays (only re-reported).
		delRoot := cancelIntentDeletionSet(1, kind, nil, nil, reReported, parentsOf, downOf)
		if !delRoot[30] {
			t.Errorf("finding 30 whose creator was deleted should be deleted: %v", delRoot)
		}
		if delRoot[31] {
			t.Errorf("intent-less finding 31 only re-reported by deleted branches was wrongly deleted: %v", delRoot)
		}
	})
}

type branchSQLStep struct {
	match    string
	cols     []string
	rows     [][]driver.Value
	affected int64
}

type branchSQLState struct {
	mu      sync.Mutex
	steps   []branchSQLStep
	pos     int
	queries []string
	args    [][]any
}

type branchSQLDriver struct {
	mu     sync.Mutex
	states map[string]*branchSQLState
}

var (
	branchSQLDriverOnce sync.Once
	branchSQLReg        = &branchSQLDriver{states: map[string]*branchSQLState{}}
)

func openBranchSQLDB(t *testing.T, steps []branchSQLStep) (*DB, *branchSQLState) {
	t.Helper()
	branchSQLDriverOnce.Do(func() {
		sql.Register("artex_test_branch_sql", branchSQLReg)
	})
	dsn := fmt.Sprintf("%s-%d", t.Name(), time.Now().UnixNano())
	st := &branchSQLState{steps: steps}
	branchSQLReg.mu.Lock()
	branchSQLReg.states[dsn] = st
	branchSQLReg.mu.Unlock()
	t.Cleanup(func() {
		branchSQLReg.mu.Lock()
		delete(branchSQLReg.states, dsn)
		branchSQLReg.mu.Unlock()
	})
	raw, err := sql.Open("artex_test_branch_sql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	return &DB{DB: raw}, st
}

func (d *branchSQLDriver) Open(name string) (driver.Conn, error) {
	d.mu.Lock()
	st := d.states[name]
	d.mu.Unlock()
	if st == nil {
		return nil, fmt.Errorf("unknown test dsn %q", name)
	}
	return &branchSQLConn{st: st}, nil
}

type branchSQLConn struct{ st *branchSQLState }
type branchSQLTx struct{}
type branchSQLRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (*branchSQLTx) Commit() error                           { return nil }
func (*branchSQLTx) Rollback() error                         { return nil }
func (c *branchSQLConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *branchSQLConn) Close() error                        { return nil }
func (c *branchSQLConn) Begin() (driver.Tx, error)           { return &branchSQLTx{}, nil }
func (c *branchSQLConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return &branchSQLTx{}, nil
}
func (*branchSQLConn) CheckNamedValue(*driver.NamedValue) error { return nil }

func (c *branchSQLConn) nextStep(query string, args []driver.NamedValue) (branchSQLStep, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	vals := make([]any, len(args))
	for i, a := range args {
		vals[i] = a.Value
	}
	c.st.queries = append(c.st.queries, query)
	c.st.args = append(c.st.args, vals)
	if c.st.pos >= len(c.st.steps) {
		return branchSQLStep{}, fmt.Errorf("unexpected SQL step %d: %s", c.st.pos, query)
	}
	step := c.st.steps[c.st.pos]
	c.st.pos++
	if step.match != "" && !strings.Contains(query, step.match) {
		return branchSQLStep{}, fmt.Errorf("step %d query %q did not match %q", c.st.pos-1, query, step.match)
	}
	return step, nil
}

func (c *branchSQLConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	step, err := c.nextStep(query, args)
	if err != nil {
		return nil, err
	}
	return &branchSQLRows{cols: step.cols, rows: step.rows}, nil
}

func (c *branchSQLConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	step, err := c.nextStep(query, args)
	if err != nil {
		return nil, err
	}
	return driver.RowsAffected(step.affected), nil
}

func (r *branchSQLRows) Columns() []string { return r.cols }
func (r *branchSQLRows) Close() error      { return nil }
func (r *branchSQLRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func TestBranchReportedTracksProofAttributionEdges(t *testing.T) {
	if explorationGraphMutationLockClass == taskScopeTurboLockClass {
		t.Fatalf("explorationGraphMutationLockClass collides with taskScopeTurboLockClass (%#x)", explorationGraphMutationLockClass)
	}

	t.Run("newly inserted edge records branch_reported_findings", func(t *testing.T) {
		d, st := openBranchSQLDB(t, []branchSQLStep{
			{match: "pg_advisory_xact_lock", affected: 1},
			{match: "FOR NO KEY UPDATE OF i", cols: []string{"node_id"}, rows: [][]driver.Value{{int64(200)}}},
			{match: "INSERT INTO exploration_edges", affected: 1},
			{match: "branch_reported_findings", affected: 1},
			{match: "UPDATE findings SET counterevidence", affected: 1},
		})
		ok, err := d.Exploration(1).BranchReported(t.Context(), 100, 55, "Impact check: ")
		if err != nil || !ok {
			t.Fatalf("BranchReported = %v, %v; want true, nil", ok, err)
		}
		if st.pos != len(st.steps) {
			t.Fatalf("executed %d steps, want %d", st.pos, len(st.steps))
		}
		if got := st.args[0]; !reflect.DeepEqual(got, []any{explorationGraphMutationLockClass, int64(1)}) {
			t.Fatalf("advisory lock args = %v, want [%d 1]", got, explorationGraphMutationLockClass)
		}
		if got := st.args[3]; !reflect.DeepEqual(got, []any{int64(1), int64(100), int64(200)}) {
			t.Fatalf("payload update args = %v, want [1 100 200]", got)
		}
	})

	t.Run("existing creation edge refreshes timestamp without marking branch_reported_findings", func(t *testing.T) {
		d, st := openBranchSQLDB(t, []branchSQLStep{
			{match: "pg_advisory_xact_lock", affected: 1},
			{match: "FOR NO KEY UPDATE OF i", cols: []string{"node_id"}, rows: [][]driver.Value{{int64(201)}}},
			{match: "INSERT INTO exploration_edges", affected: 0},
			{match: "UPDATE exploration_edges SET created_at=now()", affected: 1},
			{match: "UPDATE findings SET counterevidence", affected: 1},
		})
		ok, err := d.Exploration(1).BranchReported(t.Context(), 100, 56, "Impact check: ")
		if err != nil || !ok {
			t.Fatalf("BranchReported = %v, %v; want true, nil", ok, err)
		}
		if st.pos != len(st.steps) {
			t.Fatalf("executed %d steps, want %d", st.pos, len(st.steps))
		}
		for _, q := range st.queries {
			if strings.Contains(q, "branch_reported_findings") {
				t.Fatalf("existing edge should not update branch_reported_findings: %s", q)
			}
		}
	})

	t.Run("deleted finding after advisory lock returns false without writing edge or marker", func(t *testing.T) {
		d, st := openBranchSQLDB(t, []branchSQLStep{
			{match: "pg_advisory_xact_lock", affected: 1},
			{match: "FOR NO KEY UPDATE OF i", cols: []string{"node_id"}},
		})
		ok, err := d.Exploration(1).BranchReported(t.Context(), 100, 57, "Impact check: ")
		if err != nil || ok {
			t.Fatalf("BranchReported = %v, %v; want false, nil", ok, err)
		}
		if st.pos != len(st.steps) {
			t.Fatalf("executed %d steps, want %d", st.pos, len(st.steps))
		}
		if got := st.args[0]; !reflect.DeepEqual(got, []any{explorationGraphMutationLockClass, int64(1)}) {
			t.Fatalf("advisory lock args = %v, want [%d 1]", got, explorationGraphMutationLockClass)
		}
	})

	t.Run("CancelIntent locks exploration before snapshot and preserves higher-ID re-reported finding", func(t *testing.T) {
		d, st := openBranchSQLDB(t, []branchSQLStep{
			{match: "pg_advisory_xact_lock", affected: 1},
			{match: "FOR UPDATE", cols: []string{"one"}, rows: [][]driver.Value{{int64(1)}}},
			{
				match: "UNION ALL",
				cols:  []string{"row_kind", "id_a", "id_b", "col1", "state", "origin", "reported"},
				rows: [][]driver.Value{
					{int64(0), int64(100), int64(0), KindIntent, "done", OriginTournament, "[200]"},
					{int64(0), int64(200), int64(0), KindFinding, "confirmed", "worker", ""},
					{int64(0), int64(201), int64(0), KindFinding, "confirmed", "worker", ""},
					{int64(1), int64(100), int64(200), RelYields, "", "", ""},
					{int64(1), int64(100), int64(201), RelYields, "", "", ""},
				},
			},
			// Token rollup query for cancelled intent 100.
			{match: "FROM activity", cols: []string{"kind", "in", "out", "cr", "cw", "created_at"}},
			{match: "DELETE FROM activity", affected: 0},
			{match: "DELETE FROM side_question_sessions", affected: 0},
			// Only finding 201 (created by 100) must be deleted from findings; 200 must be kept.
			{match: "DELETE FROM findings WHERE node_id=$1", affected: 1},
			// Two exploration_nodes deleted: intent 100 and finding 201 (in map iteration order).
			{match: "DELETE FROM exploration_nodes WHERE id=$1", affected: 1},
			{match: "DELETE FROM exploration_nodes WHERE id=$1", affected: 1},
		})
		cleanup, err := d.Exploration(1).CancelIntent(100)
		if err != nil {
			t.Fatalf("CancelIntent failed: %v", err)
		}
		if cleanup.Intents != 1 || cleanup.Findings != 1 {
			t.Fatalf("cleanup = %+v, want 1 intent and 1 finding", cleanup)
		}
		if got := st.args[0]; !reflect.DeepEqual(got, []any{explorationGraphMutationLockClass, int64(1)}) {
			t.Fatalf("advisory lock args = %v, want [%d 1]", got, explorationGraphMutationLockClass)
		}
		if !strings.Contains(st.queries[2], "branch_reported_findings") || !strings.Contains(st.queries[2], "FROM exploration_edges") {
			t.Fatalf("expected single snapshot query reading both nodes and edges, got: %s", st.queries[2])
		}
		if got := st.args[6]; !reflect.DeepEqual(got, []any{int64(201)}) {
			t.Fatalf("deleted finding node_id = %v, want [201]", got)
		}
		deletedNodes := []int64{st.args[7][0].(int64), st.args[8][0].(int64)}
		slices.Sort(deletedNodes)
		if !slices.Equal(deletedNodes, []int64{100, 201}) {
			t.Fatalf("deleted exploration_nodes = %v, want [100 201]", deletedNodes)
		}
	})
}

func waitForExplorationGraphLock(t *testing.T, d *DB, explorationID int64, granted bool, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		var seen bool
		err := d.QueryRow(`SELECT EXISTS (
  SELECT 1 FROM pg_locks
  WHERE locktype = 'advisory'
    AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
    AND objsubid = 2
    AND classid::int4 = $1::int4
    AND objid::int4 = ($2::bigint % 2147483647)::int4
    AND granted = $3
)`, explorationGraphMutationLockClass, explorationID, granted).Scan(&seen)
		if err != nil {
			t.Fatal(err)
		}
		if seen {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("exploration %d advisory lock granted=%v not observed within %v", explorationID, granted, within)
}

func branchHasReportedMarker(payload map[string]any, nodeID int64) bool {
	raw, ok := payload["branch_reported_findings"].([]any)
	if !ok {
		return false
	}
	want := float64(nodeID)
	for _, elem := range raw {
		if v, ok := elem.(float64); ok && v == want {
			return true
		}
	}
	return false
}

// BranchReported(B, F) and CancelIntent(A) on the same exploration serialize on
// lockExplorationGraphMutation so CancelIntent never deletes F after B committed
// a yields edge and branch_reported_findings marker for it, nor leaves a stale
// marker behind when F is deleted first.
func TestBranchReportedAndCancelIntentConcurrency(t *testing.T) {
	type cancelOutcome struct {
		cleanup IntentCleanup
		err     error
	}
	type reportOutcome struct {
		ok  bool
		err error
	}

	assertState := func(t *testing.T, l *tournamentLab, branchB int64, rec *RecordedFinding, reported bool, cleanup IntentCleanup) {
		t.Helper()
		var findingCount, edgeCount int
		if err := l.d.QueryRow(`SELECT count(*) FROM findings WHERE id=$1`, rec.FindingID).Scan(&findingCount); err != nil {
			t.Fatal(err)
		}
		if err := l.d.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4`,
			l.task.ExplorationID, branchB, RelYields, rec.NodeID).Scan(&edgeCount); err != nil {
			t.Fatal(err)
		}
		node, err := l.s.GetNode(rec.NodeID)
		if err != nil {
			t.Fatal(err)
		}
		hasMarker := branchHasReportedMarker(l.keys(t, branchB), rec.NodeID)
		if reported {
			if cleanup.Intents != 1 || cleanup.Findings != 0 || findingCount != 1 || node == nil || edgeCount != 1 || !hasMarker {
				t.Fatalf("BranchReported succeeded, want finding/edge/marker preserved: cleanup=%+v findingCount=%d node=%v edgeCount=%d hasMarker=%v",
					cleanup, findingCount, node != nil, edgeCount, hasMarker)
			}
			return
		}
		if cleanup.Intents != 1 || cleanup.Findings != 1 || findingCount != 0 || node != nil || edgeCount != 0 || hasMarker {
			t.Fatalf("CancelIntent won, want finding deleted and no edge/marker on B: cleanup=%+v findingCount=%d node=%v edgeCount=%d hasMarker=%v",
				cleanup, findingCount, node != nil, edgeCount, hasMarker)
		}
	}

	t.Run("CancelIntent blocks concurrent BranchReported until deletion commits", func(t *testing.T) {
		l := newTournamentLab(t)
		_, ids := l.open(t, 2)
		branchA, branchB := ids[0], ids[1]
		rec := l.finding(t, branchA, "", "")

		holdTx, err := l.d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := holdTx.Exec(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE`, branchA); err != nil {
			_ = holdTx.Rollback()
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cancelDone := make(chan cancelOutcome, 1)
		reportDone := make(chan reportOutcome, 1)

		// Drain any started goroutines before t.Cleanup closes l.d, rolling back
		// holdTx first (LIFO) if an assertion fails mid-test.
		var wg sync.WaitGroup
		defer wg.Wait()
		defer holdTx.Rollback()

		wg.Go(func() {
			cleanup, err := l.s.CancelIntent(branchA)
			cancelDone <- cancelOutcome{cleanup: cleanup, err: err}
		})
		waitForExplorationGraphLock(t, l.d, l.task.ExplorationID, true, 5*time.Second)

		wg.Go(func() {
			ok, err := l.s.BranchReported(ctx, branchB, rec.FindingID)
			reportDone <- reportOutcome{ok: ok, err: err}
		})
		waitForExplorationGraphLock(t, l.d, l.task.ExplorationID, false, 5*time.Second)

		select {
		case res := <-reportDone:
			t.Fatalf("BranchReported completed before CancelIntent released advisory lock: %+v", res)
		default:
		}

		if err := holdTx.Rollback(); err != nil {
			t.Fatal(err)
		}

		cRes := <-cancelDone
		rRes := <-reportDone

		if cRes.err != nil {
			t.Fatalf("CancelIntent error: %v", cRes.err)
		}
		if rRes.err != nil {
			t.Fatalf("BranchReported error: %v", rRes.err)
		}
		if rRes.ok {
			t.Fatalf("BranchReported returned true after CancelIntent deleted finding %d", rec.FindingID)
		}
		assertState(t, l, branchB, rec, false, cRes.cleanup)
	})

	t.Run("BranchReported blocks concurrent CancelIntent so finding is preserved", func(t *testing.T) {
		l := newTournamentLab(t)
		_, ids := l.open(t, 2)
		branchA, branchB := ids[0], ids[1]
		rec := l.finding(t, branchA, "", "")

		holdTx, err := l.d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := holdTx.Exec(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE`, branchB); err != nil {
			_ = holdTx.Rollback()
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		reportDone := make(chan reportOutcome, 1)
		cancelDone := make(chan cancelOutcome, 1)

		var wg sync.WaitGroup
		defer wg.Wait()
		defer holdTx.Rollback()

		wg.Go(func() {
			ok, err := l.s.BranchReported(ctx, branchB, rec.FindingID)
			reportDone <- reportOutcome{ok: ok, err: err}
		})
		waitForExplorationGraphLock(t, l.d, l.task.ExplorationID, true, 5*time.Second)

		wg.Go(func() {
			cleanup, err := l.s.CancelIntent(branchA)
			cancelDone <- cancelOutcome{cleanup: cleanup, err: err}
		})
		waitForExplorationGraphLock(t, l.d, l.task.ExplorationID, false, 5*time.Second)

		select {
		case res := <-cancelDone:
			t.Fatalf("CancelIntent completed before BranchReported released advisory lock: %+v", res)
		default:
		}

		if err := holdTx.Rollback(); err != nil {
			t.Fatal(err)
		}

		rRes := <-reportDone
		cRes := <-cancelDone

		if rRes.err != nil {
			t.Fatalf("BranchReported error: %v", rRes.err)
		}
		if !rRes.ok {
			t.Fatalf("BranchReported returned false despite holding advisory lock first")
		}
		if cRes.err != nil {
			t.Fatalf("CancelIntent error: %v", cRes.err)
		}
		assertState(t, l, branchB, rec, true, cRes.cleanup)
		// Cancelling B afterward still preserves the finding because B only re-reported it.
		cleanupB, err := l.s.CancelIntent(branchB)
		if err != nil {
			t.Fatalf("CancelIntent(B) error: %v", err)
		}
		if cleanupB.Intents != 1 || cleanupB.Findings != 0 {
			t.Fatalf("CancelIntent(B) cleanup = %+v, want 1 intent and 0 findings", cleanupB)
		}
		if node, err := l.s.GetNode(rec.NodeID); err != nil || node == nil {
			t.Fatalf("finding node %d after CancelIntent(B) = %+v, %v; want preserved", rec.NodeID, node, err)
		}
	})

	t.Run("unconstrained race leaves consistent state across rounds", func(t *testing.T) {
		l := newTournamentLab(t)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		for round := range 15 {
			_, ids := l.open(t, 2)
			branchA, branchB := ids[0], ids[1]
			rec := l.finding(t, branchA, "", "")

			var wg sync.WaitGroup
			var cRes cancelOutcome
			var rRes reportOutcome
			start := make(chan struct{})
			wg.Go(func() {
				<-start
				cleanup, err := l.s.CancelIntent(branchA)
				cRes = cancelOutcome{cleanup: cleanup, err: err}
			})
			wg.Go(func() {
				<-start
				ok, err := l.s.BranchReported(ctx, branchB, rec.FindingID)
				rRes = reportOutcome{ok: ok, err: err}
			})
			close(start)
			wg.Wait()

			if cRes.err != nil || rRes.err != nil {
				t.Fatalf("round %d: cancelErr=%v reportErr=%v", round, cRes.err, rRes.err)
			}
			assertState(t, l, branchB, rec, rRes.ok, cRes.cleanup)
			if err := l.s.SetIntentState(branchB, "done"); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// Until autovacuum looked at the tables again their statistics do not know a new task. The
// queries have to be quick then too: one runs with the claim sweep and locks the branches.
func TestTournamentQueriesOnANewTask(t *testing.T) {
	fill := func(l *tournamentLab, intents, facts int) {
		t.Helper()
		for _, q := range []struct {
			sql string
			n   int
		}{
			{`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin,completed_at)
SELECT $1,'intent',jsonb_build_object('summary','p'||g),5,'exhausted','planner',now()-g*interval '1 second' FROM generate_series(1,$2::int) g`, intents},
			{`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
SELECT $1,'fact',jsonb_build_object('summary','f'||g,'outcome','negative'),5,'confirmed','w' FROM generate_series(1,$2::int) g`, facts},
			{`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
SELECT $1,'fact',jsonb_build_object('subtype','capability','proving_ids',jsonb_build_array(g)),5,'confirmed','w' FROM generate_series(1,$2::int) g`, 20},
			{`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
SELECT $1,'intent',jsonb_build_object('summary','q'||g),5,'exhausted','planner' FROM generate_series(1,$2::int) g`, intents},
			{`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) SELECT $1,i.id,'yields',f.id
FROM (SELECT id,row_number() OVER (ORDER BY id) r FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent') i
JOIN (SELECT id,row_number() OVER (ORDER BY id) r FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact') f ON f.r%$2::int+1=i.r`, intents},
		} {
			if _, err := l.d.Exec(q.sql, l.task.ExplorationID, q.n); err != nil {
				t.Fatal(err)
			}
		}
	}
	old := newTournamentLab(t)
	fill(old, 1000, 5000)
	if _, err := old.d.Exec(`ANALYZE exploration_nodes, exploration_edges`); err != nil {
		t.Fatal(err)
	}
	l := newTournamentLab(t)
	l.open(t, 2)
	fill(l, 3000, 12000)
	for name, query := range map[string]func(ctx context.Context) error{
		"SettleTournaments":   func(ctx context.Context) error { _, _, err := l.s.SettleTournaments(ctx, []string{"x"}); return err },
		"UntriedCapabilities": func(ctx context.Context) error { _, err := l.s.UntriedCapabilities(ctx, 1<<60); return err },
		"StalledObjective":    func(ctx context.Context) error { _, err := l.s.StalledObjective(ctx); return err },
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		began := time.Now()
		err := query(ctx)
		cancel()
		if t.Logf("%s: %v", name, time.Since(began)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Another writer that holds a branch is not made to wait for the decision.
func TestSettleTournamentsGivesUpOnALock(t *testing.T) {
	l := newTournamentLab(t)
	_, ids := l.open(t, 2)
	l.finding(t, ids[0], "proof", "")
	tx, err := l.d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE`, ids[1]); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if decided, _, err := l.s.SettleTournaments(ctx, nil); err == nil || decided != nil || ctx.Err() != nil {
		t.Fatalf("decided = %+v, %v beside a lock", decided, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if decided, _, err := l.s.SettleTournaments(ctx, nil); err != nil || len(decided) != 1 {
		t.Fatalf("decided = %+v, %v without it", decided, err)
	}
	// The limit is one of that transaction, not of the connection, which is used again.
	l.d.SetMaxOpenConns(1)
	l.open(t, 2)
	if _, _, err := l.s.SettleTournaments(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var limit string
	if err := l.d.QueryRow(`SHOW lock_timeout`).Scan(&limit); err != nil || limit != "0" {
		t.Fatalf("lock_timeout = %q, %v after a decision", limit, err)
	}
}

// A lost branch that waits for a model is not put back to work once there is one.
func TestSettleTournamentsBlockedBranches(t *testing.T) {
	l := newTournamentLab(t)
	_, ids := l.open(t, 3)
	for _, id := range []int64{ids[0], ids[2]} {
		if err := l.s.SetIntentState(id, "running"); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.s.SetIntentBlockedReason(ids[1], IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}
	l.finding(t, ids[0], "proof", "")
	decided, halted, err := l.s.SettleTournaments(t.Context(), nil)
	if err != nil || len(decided) != 1 || decided[0].Stopped != 2 || !reflect.DeepEqual(halted, []int64{ids[2]}) {
		t.Fatalf("decided = %+v, halted = %v, %v", decided, halted, err)
	}
	// The run of the marked branch ends without a model.
	if err := l.s.SetIntentBlockedReason(ids[2], IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}
	if _, halted, err := l.s.SettleTournaments(t.Context(), nil); err != nil || halted != nil {
		t.Fatal(halted, err)
	}
	var left int
	if err := l.d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE id=ANY($1::bigint[]) AND state='stopped' AND blocked_reason IS NULL AND completed_at IS NOT NULL AND NOT payload ? 'branch_halt'`, ids[1:]).Scan(&left); err != nil || left != 2 {
		t.Fatalf("%d lost branches are stopped, %v; states %v", left, err, l.states(t, ids...))
	}
	if n, err := l.s.ReopenIntentsByBlockedReason(IntentBlockedLLMQuota); err != nil || n != 0 {
		t.Fatalf("%d intents reopened, %v", n, err)
	}
	// A winner that waits for a model goes on once there is one.
	_, ids = l.open(t, 2)
	if err := l.s.SetIntentBlockedReason(ids[0], IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}
	l.finding(t, ids[0], "proof", "")
	if decided, _, err := l.s.SettleTournaments(t.Context(), nil); err != nil || len(decided) != 1 {
		t.Fatalf("decided = %+v, %v", decided, err)
	}
	if n, err := l.s.ReopenIntentsByBlockedReason(IntentBlockedLLMQuota); err != nil || n != 1 || !reflect.DeepEqual(l.states(t, ids...), []string{"open", "stopped"}) {
		t.Fatalf("%d intents reopened, %v; states %v", n, err, l.states(t, ids...))
	}
}

func TestSettleTournaments(t *testing.T) {
	l := newTournamentLab(t)
	settle := func(want []TournamentResult, running ...int64) {
		t.Helper()
		decided, halted, err := l.s.SettleTournaments(t.Context(), nil)
		if err != nil || !reflect.DeepEqual(decided, want) || !reflect.DeepEqual(halted, running) {
			t.Fatalf("decided = %+v, halted = %v, %v; want %+v, %v", decided, halted, err, want, running)
		}
	}
	set := func(id int64, state string) {
		t.Helper()
		if err := l.s.SetIntentState(id, state); err != nil {
			t.Fatal(err)
		}
	}
	other := newTournamentLab(t) // a task whose losers still run
	_, theirs := other.open(t, 3)
	for _, id := range theirs[1:] {
		if err := other.s.SetIntentState(id, "running"); err != nil {
			t.Fatal(err)
		}
	}
	other.finding(t, theirs[0], "proof", "")
	if _, halted, err := other.s.SettleTournaments(t.Context(), nil); err != nil || !reflect.DeepEqual(halted, theirs[1:]) {
		t.Fatalf("halted = %v, %v", halted, err)
	}
	settle(nil) // no tournament
	stranger := l.intent(t, "open", "planner", map[string]any{"branch_group_id": 1, "branch_halt": true})

	// An open and a paused branch are stopped, one that ended keeps its state.
	first, ids := l.open(t, 3)
	set(ids[0], "paused")
	set(ids[1], "exhausted")
	set(ids[2], "running")
	l.finding(t, ids[2], "proof", "")
	version := func(id int64) (v int64) {
		if err := l.d.QueryRow(`SELECT content_version FROM exploration_nodes WHERE id=$1`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before, end := version(ids[0]), l.end(t, ids[1])
	settle([]TournamentResult{{Objective: first, Winner: ids[2], Branch: "C", Stopped: 1}})
	if got := l.states(t, ids...); !reflect.DeepEqual(got, []string{"stopped", "exhausted", "running"}) {
		t.Fatalf("states = %v", got)
	}
	for _, id := range ids {
		if p := l.keys(t, id); p["branch_winner_id"] != float64(ids[2]) || p["branch_halt"] != nil {
			t.Fatalf("branch %d = %v", id, p)
		}
	}
	if after := version(ids[0]); after != before+1 {
		t.Fatalf("version %d after %d", after, before)
	}
	if l.end(t, ids[0]) == "" || l.end(t, ids[1]) != end || l.end(t, ids[2]) != "" {
		t.Fatalf("ends = %q, %q after %q, %q", l.end(t, ids[0]), l.end(t, ids[1]), end, l.end(t, ids[2]))
	}
	settle(nil)
	if got := l.states(t, stranger); got[0] != "open" || l.keys(t, stranger)["branch_halt"] == nil {
		t.Fatalf("an intent of the planner was touched: %v", got)
	}

	// Two branches showed it: the first proof wins, and a later one changes nothing. The
	// other one runs, so it is marked and named until its run has ended.
	set(ids[2], "done")
	second, ids := l.open(t, 2)
	set(ids[0], "running")
	set(ids[1], "running")
	l.finding(t, ids[1], "proof", "")
	l.finding(t, ids[0], "proof", "")
	settle([]TournamentResult{{Objective: second, Winner: ids[1], Branch: "B", Stopped: 1}}, ids[0])
	if p := l.keys(t, ids[0]); p["branch_halt"] != true {
		t.Fatalf("running loser = %v", p)
	}
	settle(nil, ids[0])
	// A restart opens it again. It must not be claimed for another run.
	if n, err := l.s.ResetRunningIntents(); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	before = version(ids[0])
	settle(nil)
	if got := l.states(t, ids...); !reflect.DeepEqual(got, []string{"stopped", "open"}) || l.keys(t, ids[0])["branch_halt"] != nil {
		t.Fatalf("after the restart: %v %v", got, l.keys(t, ids[0]))
	}
	if after := version(ids[0]); after != before+1 || l.end(t, ids[0]) == "" {
		t.Fatalf("version %d after %d, ended %q", after, before, l.end(t, ids[0]))
	}
	// An operator runs the loser again: it stays in play.
	if ok, err := l.s.ReopenIntent(ids[0]); err != nil || !ok {
		t.Fatal(ok, err)
	}
	settle(nil)
	if got := l.states(t, ids[0]); got[0] != "open" {
		t.Fatalf("rerun of the loser = %v", got)
	}

	// The mark of a loser that ended by itself is dropped and its state stays. A rerun
	// before that works too.
	for _, state := range []string{"done", "exhausted", "paused"} {
		if err := l.s.SetIntentState(ids[0], state); err != nil {
			t.Fatal(err)
		}
		if _, err := l.d.Exec(`UPDATE exploration_nodes SET payload=payload||'{"branch_halt":true}' WHERE id=$1`, ids[0]); err != nil {
			t.Fatal(err)
		}
		if state == "exhausted" {
			if ok, err := l.s.ReopenIntent(ids[0]); err != nil || !ok {
				t.Fatal(ok, err)
			}
			settle(nil)
			if got := l.states(t, ids[0]); got[0] != "open" {
				t.Fatalf("rerun before the mark was dropped = %v", got)
			}
			continue
		}
		end := l.end(t, ids[0])
		settle(nil)
		if got, want := l.states(t, ids[0])[0], map[string]string{"done": "done", "paused": "stopped"}[state]; got != want || l.keys(t, ids[0])["branch_halt"] != nil {
			t.Fatalf("marked loser in %s became %s, want %s", state, got, want)
		}
		if state == "done" && l.end(t, ids[0]) != end {
			t.Fatalf("the end of the loser moved from %q to %q", end, l.end(t, ids[0]))
		}
	}

	// The losers do not count as dead ends, and one that was stopped before the decision
	// is not counted as stopped by it.
	third, ids := l.open(t, 3)
	set(ids[1], "stopped")
	stalls, err := l.s.StalledIntents(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	fact := l.node(t, KindFact, "confirmed", map[string]any{"summary": "f"}, ids[0], RelYields)
	if err := l.s.Link(fact, RelProves, l.node(t, KindGoal, "met", map[string]any{"text": "g"}, 0, "")); err != nil {
		t.Fatal(err)
	}
	settle([]TournamentResult{{Objective: third, Winner: ids[0], Branch: "A", Stopped: 1}})
	if after, err := l.s.StalledIntents(t.Context(), 0); err != nil || after != stalls {
		t.Fatalf("stalled = %d, %v; want %d", after, err, stalls)
	}
}

// A group that ended without a proof is still undecided. A late proof decides it together
// with the group after it, each for itself.
func TestSettleTournamentsTwoGroups(t *testing.T) {
	l := newTournamentLab(t)
	var want []TournamentResult
	var losers []int64
	for range 2 {
		objective, ids := l.open(t, 2)
		for _, id := range ids {
			if err := l.s.SetIntentState(id, "exhausted"); err != nil {
				t.Fatal(err)
			}
		}
		want = append(want, TournamentResult{Objective: objective, Winner: ids[0], Branch: "A", Stopped: 1})
		losers = append(losers, ids[1])
	}
	for i, id := range losers { // an operator runs them again
		if ok, err := l.s.ReopenIntent(id); err != nil || !ok {
			t.Fatal(ok, err)
		}
		l.finding(t, want[i].Winner, "proof", "")
	}
	decided, halted, err := l.s.SettleTournaments(t.Context(), nil)
	slices.SortFunc(decided, func(a, b TournamentResult) int { return int(a.Objective - b.Objective) })
	if err != nil || halted != nil || !reflect.DeepEqual(decided, want) {
		t.Fatalf("decided = %+v, halted = %v, %v; want %+v", decided, halted, err, want)
	}
	if got := l.states(t, losers...); !reflect.DeepEqual(got, []string{"stopped", "stopped"}) {
		t.Fatalf("states = %v", got)
	}
	for i, id := range losers {
		if p := l.keys(t, id); p["branch_winner_id"] != float64(want[i].Winner) {
			t.Fatalf("loser %d = %v, want winner %d", i, p, want[i].Winner)
		}
	}
}

// Two branches succeed at the same time while workers claim and end others: one winner,
// and every other branch is either stopped or marked.
func TestSettleTournamentsConcurrently(t *testing.T) {
	l := newTournamentLab(t)
	for round := range 5 {
		_, ids := l.open(t, 3)
		for _, id := range ids[:2] {
			if err := l.s.SetIntentState(id, "running"); err != nil {
				t.Fatal(err)
			}
		}
		var mu sync.Mutex
		var decided []TournamentResult
		var claimed string
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range 6 {
			wg.Go(func() {
				<-start
				if i < 2 {
					rec, err := l.s.RecordFinding(context.Background(), RecordFindingInput{TaskID: l.task.ID, IntentID: ids[i], VulnClass: "x", Name: "n", Severity: "high", Summary: "s", Worker: "w"})
					if err != nil {
						t.Error(err)
						return
					}
					goal, err := l.s.AddNode(KindGoal, map[string]any{"text": "g"}, 0, "met", "w", nil)
					if err != nil {
						t.Error(err)
						return
					}
					if err := l.s.Link(rec.NodeID, RelProves, goal); err != nil {
						t.Error(err)
					}
				}
				if i == 2 {
					token, err := l.s.ClaimIntentToken(ids[2], "w")
					if err != nil {
						t.Error(err)
					}
					mu.Lock()
					claimed = token
					mu.Unlock()
				}
				got, _, err := l.s.SettleTournaments(context.Background(), nil)
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				defer mu.Unlock()
				decided = append(decided, got...)
			})
		}
		close(start)
		wg.Wait()
		if len(decided) != 1 || decided[0].Stopped != 2 || decided[0].Winner == ids[2] {
			t.Fatalf("round %d: decided = %+v", round, decided)
		}
		for i, id := range ids {
			state, p := l.get(t, id).State, l.keys(t, id)
			if p["branch_winner_id"] != float64(decided[0].Winner) {
				t.Fatalf("round %d: branch %d = %v", round, i, p)
			}
			halted := id != decided[0].Winner && (i < 2 || claimed != "")
			if (p["branch_halt"] == true) != halted || strings.Contains(state, "open") {
				t.Fatalf("round %d: branch %d is %s with %v (claimed %v)", round, i, state, p, claimed != "")
			}
			if err := l.s.SetIntentState(id, "done"); err != nil {
				t.Fatal(err)
			}
		}
	}
}
