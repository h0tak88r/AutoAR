package server

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Two tasks with edges between them, filed under either one. Only an intent of Dreamer in
// the same task hides a fact, and only through an edge of that task or an activity of its own:
// no foreign key ties an edge or an activity to the exploration of a fact.
func TestDreamerFactsAcrossTasks(t *testing.T) {
	s, first, profile := dreamerFixture(t)
	second, err := s.m.CreateTask("second memory fixture", "review records", &profile.ID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteTask(mustTaskID(t, second.ID)) })
	tasks := [2]*Task{first, second}
	var intents, activities [2]int64
	for i, task := range tasks {
		if intents[i], err = task.Store.AddNode(db.KindIntent, map[string]any{"summary": "direction"}, 5, "done", "dreamer", nil); err != nil {
			t.Fatal(err)
		}
		activities[i] = mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: "record"})
	}
	shown := func(task *Task) []int64 {
		t.Helper()
		snapshot, _ := mustDreamerSnapshot(t, s, task)
		var facts []int64
		for _, source := range snapshot.Sources {
			if source.Kind == "fact" {
				facts = append(facts, source.ID)
			}
		}
		return facts
	}
	var want [2][]int64
	for i, task := range tasks {
		other := tasks[1-i]
		want[i] = shown(task) // the origin fact of a new task
		planned, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "direction"}, 5, "done", "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		fact := func(listed bool, payload map[string]any) int64 {
			t.Helper()
			payload["summary"] = "observed"
			id := mustDreamerFact(t, task, payload)
			if listed {
				want[i] = append([]int64{id}, want[i]...)
			}
			return id
		}
		for _, edge := range []struct {
			under  *Task
			intent int64
			rel    string
			listed bool
		}{
			{task, planned, db.RelYields, true},
			{task, intents[i], db.RelYields, false},
			{task, intents[i], db.RelSpawns, true},
			{task, intents[1-i], db.RelYields, true},
			{other, intents[i], db.RelYields, true},
			{other, intents[1-i], db.RelYields, true},
		} {
			if err := edge.under.Store.Link(edge.intent, edge.rel, fact(edge.listed, map[string]any{})); err != nil {
				t.Fatal(err)
			}
		}
		fact(true, map[string]any{"provenance_activity_id": activities[i]})
		fact(false, map[string]any{"provenance_activity_id": activities[1-i]})
		for _, cited := range []struct {
			intent int64
			listed bool
		}{{planned, true}, {intents[i], false}, {intents[1-i], true}} {
			activity := mustDreamerActivity(t, task, db.Activity{NodeID: &cited.intent, Kind: "tool_result", Worker: "worker#1", Detail: "record"})
			fact(cited.listed, map[string]any{"provenance_activity_id": activity})
		}
	}
	for i, task := range tasks {
		if got := shown(task); !slices.Equal(got, want[i]) {
			t.Errorf("task %d shows the facts %v, want %v", i, got, want[i])
		}
	}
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

// Each lookup must stay with its own fact. When it read the whole task instead, a task of
// 1,000 facts took more than 25 seconds.
func TestDreamerFactsReadATaskOnce(t *testing.T) {
	s, _, _ := dreamerFixture(t)
	const facts, limit = 10, 20 // facts of each intent, and those that the query returns
	for _, tc := range []struct {
		name         string
		others       [3]int // older tasks, the intents of each, and the facts of each intent
		known, added int    // intents of the task before and after ANALYZE
		fact         string // SQL of the summary
	}{
		{"new task", [3]int{1, 300, facts}, 0, 100, `repeat('x',200)`},
		{"new task among short ones", [3]int{2000, 1, 1}, 0, 100, `repeat('x',200)`},
		{"new task among single nodes", [3]int{2000, 1, 0}, 0, 100, `repeat('x',200)`},
		{"grown task", [3]int{}, 30, 170, `repeat('x',200)`},
		// Long texts are stored outside the table, so that reading all of it looks cheap.
		{"long facts", [3]int{}, 100, 0, `(SELECT string_agg(md5(n::text),'') FROM generate_series(1,100) n)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := s.m.pg.Begin()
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
			// Each fact cites an activity of its own.
			fill := func(task, tasks, intents, facts int) {
				t.Helper()
				exec(`WITH i AS (INSERT INTO exploration_nodes(exploration_id,kind,state,origin)
  SELECT task,'intent','done','planner' FROM generate_series($1::bigint,$1::bigint+$2::int-1) task, generate_series(1,$3::int)
  RETURNING id, exploration_id),
a AS (INSERT INTO activity(exploration_id,node_id,kind) SELECT exploration_id,id,'tool_result' FROM i, generate_series(1,$4::int)
  RETURNING id, exploration_id, node_id),
f AS (INSERT INTO exploration_nodes(exploration_id,kind,state,origin,payload)
  SELECT exploration_id,'fact','confirmed','worker',jsonb_build_object('summary',`+tc.fact+`,'intent',node_id,'provenance_activity_id',id) FROM a
  RETURNING id, exploration_id, (payload->>'intent')::bigint AS intent)
INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) SELECT exploration_id,intent,'yields',id FROM f`,
					task, tasks, intents, facts)
			}
			fill(2, tc.others[0], tc.others[1], tc.others[2])
			fill(1, 1, tc.known, facts)
			exec(`ANALYZE exploration_nodes, exploration_edges, activity`)
			fill(1, 1, tc.added, facts)
			exec(`SET LOCAL statement_timeout='10s'`)
			var raw []byte
			if err := tx.QueryRow(`EXPLAIN (ANALYZE, FORMAT JSON) `+dreamerFactsSQL, 1).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plan []struct{ Plan planNode }
			if err := json.Unmarshal(raw, &plan); err != nil {
				t.Fatal(err)
			}
			read := map[string]float64{}
			plan[0].Plan.count(read)
			// The ids are read once at most. Of each fact that is returned, the query looks at
			// the fact, its edge and the activity, and at the intent of both.
			for table, want := range map[string]int{
				"exploration_nodes": (tc.known+tc.added)*facts + 3*limit, "exploration_edges": limit, "activity": limit,
			} {
				if got := read[table]; got < limit || got > float64(2*want) {
					t.Errorf("read %.0f rows of %s, want at most about %d", got, table, want)
				}
			}
			if t.Failed() {
				t.Logf("%s", raw)
			}
		})
	}
}
