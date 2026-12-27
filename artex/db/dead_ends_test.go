package db

import (
	"encoding/json"
	"slices"
	"testing"
)

// Every source of a blocker, in two tasks. Nothing of the other task counts, also where an
// edge leads there: no foreign key ties an edge to the exploration of its nodes.
func TestDeadEndsMixedGraph(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	type node struct {
		kind    string
		payload map[string]any
	}
	fact := func(outcome, summary string) node {
		return node{KindFact, map[string]any{"outcome": outcome, "summary": summary}}
	}
	stop := func(reason string) node {
		return node{KindFact, map[string]any{"subtype": FactSubtypeAutoCheckpoint, "outcome": "incomplete", "checkpoint": "Stopped: " + reason + ".\nWork directory: x"}}
	}
	record := func(s *ExplorationStore, n node) int64 {
		t.Helper()
		id, err := s.AddNode(n.kind, n.payload, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	disprove := func(s *ExplorationStore, intent int64, claim string) {
		t.Helper()
		meta := json.RawMessage(`{"debrief":{"falsified_claims":[` + claim + `]}}`)
		if _, err := s.AppendActivity(Activity{NodeID: &intent, Kind: "result", Metadata: meta}); err != nil {
			t.Fatal(err)
		}
	}
	add := func(s *ExplorationStore, state, claim string, yields ...node) int64 {
		t.Helper()
		id := mustIntent(t, s, "was "+state)
		for _, n := range yields {
			mustLink(t, s, id, RelYields, record(s, n))
		}
		if claim != "" {
			disprove(s, id, claim)
		}
		if err := s.SetIntentState(id, state); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const claim = `{"claim":"port 22 is open","exchange_ids":["1766000000-0001"]}`
	verified, negative, turns := fact("verified", "it works"), fact("negative", "quotes are escaped"), stop("the turn limit of the run was reached")
	fill := func() (*ExplorationStore, []DeadEnd) {
		t.Helper()
		id, err := d.CreateExploration("dead ends", "dead ends")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, id) })
		s := d.Exploration(id)
		var want []DeadEnd
		for _, tc := range []struct {
			state, claim string
			yields       []node
			blocker      string // empty: not listed
			unproven     bool
		}{
			{state: "exhausted", claim: claim, yields: []node{negative, turns}, blocker: "disproved: port 22 is open"},
			{state: "exhausted", claim: `{"claim":"x","evidence":"same answer"}`, blocker: "same answer", unproven: true},
			{state: "exhausted", claim: claim, yields: []node{verified}},
			{state: "exhausted", yields: []node{fact("blocked", "older"), negative, turns, fact("incomplete", "half way")}, blocker: "quotes are escaped"},
			{state: "exhausted", yields: []node{negative, {KindFinding, map[string]any{"summary": "xss"}}}},
			{state: "exhausted", yields: []node{stop(StopTaskEnding), turns}, blocker: "Stopped: the turn limit of the run was reached."},
			{state: "exhausted", yields: []node{stop(StopTaskEnding)}},
			{state: "exhausted"},
			{state: "blocked", claim: claim, blocker: "disproved: port 22 is open"},
			{state: "blocked", yields: []node{fact("blocked", "403 on every route")}, blocker: "403 on every route"},
			{state: "blocked", yields: []node{turns}},
			{state: "stopped", claim: claim, yields: []node{negative}},
			{state: "done", claim: claim, yields: []node{negative}},
		} {
			id := add(s, tc.state, tc.claim, tc.yields...)
			if tc.blocker != "" {
				want = append([]DeadEnd{{IntentID: id, Summary: "was " + tc.state, State: tc.state, Blocker: tc.blocker, Unproven: tc.unproven}}, want...)
			}
		}
		return s, want
	}
	check := func(s *ExplorationStore, want []DeadEnd) {
		t.Helper()
		got, err := s.DeadEnds(50)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("got  %+v\nwant %+v", got, want)
		}
	}
	s, want := fill()
	other, wantOther := fill()
	check(s, want)
	check(other, wantOther)

	// Edges into the other task, filed under either one, and a claim filed under the other.
	listed, silent := add(s, "exhausted", claim), add(s, "exhausted", "")
	for _, under := range []*ExplorationStore{s, other} {
		mustLink(t, under, listed, RelYields, record(other, verified))
		mustLink(t, under, silent, RelYields, record(other, negative))
		mustLink(t, under, silent, RelYields, record(other, turns))
	}
	disprove(other, silent, claim)
	check(s, append([]DeadEnd{{IntentID: listed, Summary: "was exhausted", State: "exhausted", Blocker: "disproved: port 22 is open"}}, want...))
	check(other, wantOther)
}

// planNode is a node of EXPLAIN (ANALYZE, FORMAT JSON).
type planNode struct {
	Table   string  `json:"Relation Name"`
	Rows    float64 `json:"Actual Rows"`
	Removed float64 `json:"Rows Removed by Filter"`
	Loops   float64 `json:"Actual Loops"`
	Plans   []planNode
}

// count adds the rows that the plan looked at to those of their table.
func (p planNode) count(read map[string]float64) {
	if p.Table != "" {
		read[p.Table] += (p.Rows + p.Removed) * p.Loops
	}
	for _, c := range p.Plans {
		c.count(read)
	}
}

// Each lookup must stay with its own intent. When it read the whole task instead, 100
// intents took more than 20 seconds.
func TestDeadEndsReadsATaskOnce(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	const facts, results = 25, 10 // of each intent
	for _, tc := range []struct {
		name                string
		older, known, added int    // intents of an older task, and of the task before and after ANALYZE
		fact                string // SQL of the summary
	}{
		{"new task", 200, 0, 40, `repeat('x',200)`},
		{"grown task", 0, 30, 270, `repeat('x',200)`},
		// Long texts are stored outside the table, so that reading all of it looks cheap.
		{"long facts", 0, 40, 0, `(SELECT string_agg(md5(n::text),'') FROM generate_series(1,100) n)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := d.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := tx.Exec(query, args...); err != nil {
					t.Fatal(err)
				}
			}
			// Copies that hide the real tables, so that no other rows and no ANALYZE of the
			// server change the plan.
			for _, table := range []string{"exploration_nodes", "exploration_edges", "activity"} {
				exec(`CREATE TEMP TABLE ` + table + ` (LIKE ` + table + ` INCLUDING ALL)`)
			}
			// Intents that left nothing to list, so that every lookup runs to its end.
			fill := func(task, intents int) {
				t.Helper()
				exec(`WITH i AS (INSERT INTO exploration_nodes(exploration_id,kind,state)
  SELECT $1::bigint,'intent','exhausted' FROM generate_series(1,$2::int) RETURNING id),
f AS (INSERT INTO exploration_nodes(exploration_id,kind,state,payload)
  SELECT $1::bigint,'fact','confirmed',jsonb_build_object('summary',`+tc.fact+`,'intent',id) FROM i, generate_series(1,$3::int)
  RETURNING id, (payload->>'intent')::bigint AS intent),
e AS (INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) SELECT $1::bigint,intent,'yields',id FROM f)
INSERT INTO activity(exploration_id,node_id,kind) SELECT $1::bigint,id,'result' FROM i, generate_series(1,$4::int)`,
					task, intents, facts, results)
			}
			fill(1, tc.older)
			fill(2, tc.known)
			exec(`ANALYZE exploration_nodes, exploration_edges, activity`)
			fill(2, tc.added)
			var raw []byte
			if err := tx.QueryRow(`EXPLAIN (ANALYZE, FORMAT JSON) `+deadEndsSQL, 2, 8, deadEndScan, FactSubtypeAutoCheckpoint).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plan []struct{ Plan planNode }
			if err := json.Unmarshal(raw, &plan); err != nil {
				t.Fatal(err)
			}
			read := map[string]float64{}
			plan[0].Plan.count(read)
			// The facts of each intent are looked up once, and twice more for the newest intents.
			intents := tc.known + tc.added
			scan := min(intents, deadEndScan)
			edges := (intents + 2*scan) * facts
			for table, want := range map[string]int{
				"exploration_nodes": intents + edges, "exploration_edges": edges, "activity": scan * results,
			} {
				if got := read[table]; got < float64(want)/2 || got > float64(2*want) {
					t.Errorf("read %.0f rows of %s, want about %d", got, table, want)
				}
			}
			if t.Failed() {
				t.Logf("%s", raw)
			}
		})
	}
}
