package db

import "testing"

func TestWorkerWorkStarted(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	newTask := func(t *testing.T, sources ...int64) (*Task, *ExplorationStore) {
		t.Helper()
		task, err := d.CreateTaskWithOptions("planner role", "goal", TaskCreateOptions{SourceTaskIDs: sources})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		return task, d.Exploration(task.ExplorationID)
	}
	started := func(t *testing.T, s *ExplorationStore) bool {
		t.Helper()
		got, err := s.WorkerWorkStarted(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	add := func(t *testing.T, s *ExplorationStore, kind, state, origin string) int64 {
		t.Helper()
		id, err := s.AddNode(kind, map[string]any{"summary": "x"}, 0, state, origin, nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	claim := func(t *testing.T, s *ExplorationStore) int64 {
		t.Helper()
		id := add(t, s, KindIntent, "open", "planner")
		if won, err := s.ClaimIntent(id, "work#1"); err != nil || !won {
			t.Fatalf("claim: %v, %v", won, err)
		}
		return id
	}

	for _, c := range []struct {
		name string
		do   func(t *testing.T, s *ExplorationStore)
		want bool
	}{
		{"new task with its origin fact", func(*testing.T, *ExplorationStore) {}, false},
		{"target fingerprint", func(t *testing.T, s *ExplorationStore) {
			if _, err := s.AddNode(KindFact, map[string]any{"subtype": FactSubtypeTargetFingerprint, "summary": "HTTP 200"}, 0, "confirmed", "system", nil); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"fact of the planner", func(t *testing.T, s *ExplorationStore) { add(t, s, KindFact, "confirmed", "planner") }, false},
		{"fact of the operator", func(t *testing.T, s *ExplorationStore) { add(t, s, KindFact, "confirmed", "human") }, false},
		{"fact of the orchestrator", func(t *testing.T, s *ExplorationStore) { add(t, s, KindFact, "confirmed", "orchestrator") }, false},
		{"fact of a callback", func(t *testing.T, s *ExplorationStore) { add(t, s, KindFact, "confirmed", "dnslog") }, false},
		{"fact without an origin", func(t *testing.T, s *ExplorationStore) { add(t, s, KindFact, "confirmed", "") }, false},
		{"hint and goal", func(t *testing.T, s *ExplorationStore) {
			add(t, s, KindHint, "active", "work#1")
			add(t, s, KindGoal, "open", "goals")
		}, false},
		{"queued intent", func(t *testing.T, s *ExplorationStore) { add(t, s, KindIntent, "open", "planner") }, false},
		{"intent paused before it ran", func(t *testing.T, s *ExplorationStore) { add(t, s, KindIntent, "paused", "planner") }, false},
		{"intent stopped before it ran", func(t *testing.T, s *ExplorationStore) { add(t, s, KindIntent, "stopped", "planner") }, false},
		{"running intent", func(t *testing.T, s *ExplorationStore) { add(t, s, KindIntent, "running", "planner") }, true},
		{"done intent", func(t *testing.T, s *ExplorationStore) { add(t, s, KindIntent, "done", "planner") }, true},
		{"exhausted intent", func(t *testing.T, s *ExplorationStore) { add(t, s, KindIntent, "exhausted", "planner") }, true},
		{"blocked intent", func(t *testing.T, s *ExplorationStore) { add(t, s, KindIntent, "blocked", "planner") }, true},
		{"intent killed after it ran", func(t *testing.T, s *ExplorationStore) {
			if err := s.SetIntentState(claim(t, s), "stopped"); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"intent reopened after it ran", func(t *testing.T, s *ExplorationStore) {
			if err := s.SetIntentState(claim(t, s), "open"); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"fact of a worker", func(t *testing.T, s *ExplorationStore) { add(t, s, KindFact, "confirmed", "work#1") }, true},
		{"finding of a worker", func(t *testing.T, s *ExplorationStore) { add(t, s, KindFinding, "confirmed", "work#2") }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, s := newTask(t)
			c.do(t, s)
			if got := started(t, s); got != c.want {
				t.Fatalf("started = %v, want %v", got, c.want)
			}
		})
	}

	t.Run("source tasks", func(t *testing.T) {
		grand, grandStore := newTask(t)
		source, sourceStore := newTask(t, grand.ID)
		_, s := newTask(t, source.ID)
		add(t, grandStore, KindFact, "confirmed", "work#1")
		add(t, sourceStore, KindFact, "confirmed", "system")
		if started(t, s) {
			t.Fatal("a source without worker work, or the source of a source, counts")
		}
		add(t, sourceStore, KindFact, "confirmed", "work#1")
		if !started(t, s) {
			t.Fatal("the worker facts of a source task do not count")
		}
		if err := d.DeleteTask(source.ID); err != nil {
			t.Fatal(err)
		}
		if started(t, s) {
			t.Fatal("a deleted source still counts")
		}
	})
}
