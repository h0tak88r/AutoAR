package db

import (
	"encoding/json"
	"slices"
	"testing"
)

// "Proved but not registered", in measurable form: an intent that yielded facts and
// no finding. The test holds both cases at once, otherwise the gate is green on an
// empty set: intent A (fact, no finding) must be returned, intent B (fact + finding)
// must not.
func TestFactOnlyIntents(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	expID, err := d.CreateExploration("fact only intents", "fact only intents")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)

	// A: fact present, no finding — "proved, not registered".
	intentA, err := store.AddIntent(map[string]any{"summary": "proved X, never registered"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	// Only finished intents count: the state filter keeps A (done) and drops open ones.
	if err := store.SetIntentState(intentA, "done"); err != nil {
		t.Fatal(err)
	}
	factA, err := store.AddNode(KindFact, map[string]any{"summary": "X is injectable"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(intentA, RelYields, factA); err != nil {
		t.Fatal(err)
	}

	// B: fact and finding — must not be returned.
	intentB, err := store.AddIntent(map[string]any{"summary": "proved Y and registered"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	factB, err := store.AddNode(KindFact, map[string]any{"summary": "Y is injectable"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingB, err := store.AddNode(KindFinding, map[string]any{"summary": "Y finding"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(intentB, RelYields, factB); err != nil {
		t.Fatal(err)
	}
	if err := store.Link(intentB, RelYields, findingB); err != nil {
		t.Fatal(err)
	}

	// C: intent with no facts at all — must not be returned either.
	intentC, err := store.AddIntent(map[string]any{"summary": "nothing yet"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	_ = intentC

	got, err := store.FactOnlyIntents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("FactOnlyIntents returned %d intents, want 1 (only the fact-without-finding one): %+v", len(got), got)
	}
	if got[0].IntentID != intentA {
		t.Fatalf("FactOnlyIntents picked intent %d, want %d", got[0].IntentID, intentA)
	}
	if got[0].Facts != 1 {
		t.Fatalf("FactOnlyIntents facts = %d, want 1", got[0].Facts)
	}
	if got[0].Summary == "" {
		t.Fatal("FactOnlyIntents lost the intent summary — the planner cannot act on an id alone")
	}

	// Default cap: limit<=0 must not return nothing.
	if many, err := store.FactOnlyIntents(0); err != nil || len(many) != 1 {
		t.Fatalf("FactOnlyIntents(0) = (%d, %v), want 1 row via the default cap", len(many), err)
	}
}

// Only finished intents (done, blocked, exhausted, stopped) count. An intent that is
// still open or running with a fact and no finding must not be reported as finished.
func TestFactOnlyIntentsStates(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	expID, err := d.CreateExploration("fact only states", "fact only states")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)

	states := []string{"open", "running", "done", "blocked", "exhausted", "stopped"}
	want := map[int64]bool{}
	for _, st := range states {
		id, err := store.AddIntent(map[string]any{"summary": "state " + st}, 1, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := store.SetIntentState(id, st); err != nil {
			t.Fatal(err)
		}
		fact, err := store.AddNode(KindFact, map[string]any{"summary": "fact for " + st}, 1, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Link(id, RelYields, fact); err != nil {
			t.Fatal(err)
		}
		if st == "done" || st == "blocked" || st == "exhausted" || st == "stopped" {
			want[id] = true
		}
	}

	got, err := store.FactOnlyIntents(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("FactOnlyIntents returned %d intents, want %d (terminal states only): %+v", len(got), len(want), got)
	}
	for _, g := range got {
		if !want[g.IntentID] {
			t.Fatalf("FactOnlyIntents returned intent %d in a non-terminal state", g.IntentID)
		}
	}
}

// Two tasks with edges between them, filed under either one. Nothing of the other task
// counts: no foreign key ties an edge to the exploration of its nodes.
func TestFactOnlyIntentsAcrossTasks(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	var tasks [2]*ExplorationStore
	for i := range tasks {
		id, err := d.CreateExploration("fact only across tasks", "fact only across tasks")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, id) })
		tasks[i] = d.Exploration(id)
	}
	var want [2][]FactOnlyIntent
	for i, s := range tasks {
		other := tasks[1-i]
		// add records a finished intent that yields these nodes, and is listed with so many facts.
		add := func(listed int, kinds ...string) int64 {
			t.Helper()
			id := mustIntent(t, s, "approach")
			for _, kind := range kinds {
				mustLink(t, s, id, RelYields, mustNode(t, s, kind, "x"))
			}
			if err := s.SetIntentState(id, "done"); err != nil {
				t.Fatal(err)
			}
			if listed > 0 {
				want[i] = append([]FactOnlyIntent{{IntentID: id, Summary: "approach", Facts: listed}}, want[i]...)
			}
			return id
		}
		// mislead links the intent to nodes of this kind that do not count.
		mislead := func(intent int64, kind string) {
			t.Helper()
			mustLink(t, s, intent, RelSpawns, mustNode(t, s, kind, "x"))
			mustLink(t, s, intent, RelYields, mustNode(t, other, kind, "x"))
			mustLink(t, other, intent, RelYields, mustNode(t, s, kind, "x"))
			mustLink(t, other, intent, RelYields, mustNode(t, other, kind, "x"))
		}
		add(1, KindFact)
		add(0, KindFact, KindFinding)
		mislead(add(0), KindFact)
		listed := add(2, KindFact, KindFact)
		mislead(listed, KindFact)
		mislead(listed, KindFinding)
		mustLink(t, s, listed, RelYields, mustIntent(t, s, "neither a fact nor a finding"))
		add(3, KindFact, KindFact, KindFact)
	}
	for i, s := range tasks {
		for _, limit := range []int{50, 2} {
			got, err := s.FactOnlyIntents(limit)
			if err != nil {
				t.Fatal(err)
			}
			if want := want[i][:min(limit, len(want[i]))]; !slices.Equal(got, want) {
				t.Errorf("task %d, limit %d:\ngot  %+v\nwant %+v", i, limit, got, want)
			}
		}
	}
}

// Each lookup must stay with its own intent. When it read the whole task instead, 100
// intents took 2 seconds.
func TestFactOnlyIntentsReadsATaskOnce(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	const facts, limit = 10, 50
	for _, tc := range []struct {
		name         string
		others       [3]int // older tasks, the intents of each, and the facts of each intent
		known, added int    // intents of the task before and after ANALYZE
		fact         string // SQL of the summary
	}{
		{"new task", [3]int{1, 300, facts}, 0, 200, `repeat('x',200)`},
		{"new task among short ones", [3]int{2000, 1, 1}, 0, 200, `repeat('x',200)`},
		{"grown task", [3]int{1, 300, facts}, 30, 170, `repeat('x',200)`},
		// Long texts are stored outside the table, so that reading all of it looks cheap.
		{"long facts", [3]int{1, 300, facts}, 200, 0, `(SELECT string_agg(md5(n::text),'') FROM generate_series(1,100) n)`},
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
			for _, table := range []string{"exploration_nodes", "exploration_edges"} {
				exec(`CREATE TEMP TABLE ` + table + ` (LIKE ` + table + ` INCLUDING ALL)`)
			}
			fill := func(task, tasks, intents, facts int) {
				t.Helper()
				exec(`WITH i AS (INSERT INTO exploration_nodes(exploration_id,kind,state)
  SELECT task,'intent','done' FROM generate_series($1::bigint,$1::bigint+$2::int-1) task, generate_series(1,$3::int)
  RETURNING id, exploration_id),
f AS (INSERT INTO exploration_nodes(exploration_id,kind,state,payload)
  SELECT exploration_id,'fact','confirmed',jsonb_build_object('summary',`+tc.fact+`,'intent',id) FROM i, generate_series(1,$4::int)
  RETURNING id, exploration_id, (payload->>'intent')::bigint AS intent)
INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) SELECT exploration_id,intent,'yields',id FROM f`,
					task, tasks, intents, facts)
			}
			fill(2, tc.others[0], tc.others[1], tc.others[2])
			fill(1, 1, tc.known, facts)
			exec(`ANALYZE exploration_nodes, exploration_edges`)
			fill(1, 1, tc.added, facts)
			var raw []byte
			if err := tx.QueryRow(`EXPLAIN (ANALYZE, FORMAT JSON) `+factOnlyIntentsSQL, 1, RelYields, KindFact, limit).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plan []struct{ Plan planNode }
			if err := json.Unmarshal(raw, &plan); err != nil {
				t.Fatal(err)
			}
			read := map[string]float64{}
			plan[0].Plan.count(read)
			// The intents are read once, and the facts of those that are listed.
			for table, want := range map[string]int{
				"exploration_nodes": tc.known + tc.added + limit*facts, "exploration_edges": limit * facts,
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
