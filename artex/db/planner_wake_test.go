package db

import "testing"

func TestPlanHeartbeatFloor(t *testing.T) {
	for _, tc := range []struct {
		env              string
		floor, none, low int
	}{
		{"", 600, 600, 600}, {"600", 600, 600, 600}, {" 120 ", 120, 600, 120}, {"60", 60, 600, 100},
		{"10", 60, 600, 100}, {"0", 60, 600, 100}, {"-5", 60, 600, 100}, {"900", 900, 900, 900}, {"soon", 600, 600, 600},
	} {
		t.Setenv(MinPlanHeartbeatEnv, tc.env)
		if got := MinPlanHeartbeatSeconds(); got != tc.floor {
			t.Errorf("%q: floor %d, want %d", tc.env, got, tc.floor)
		}
		// A task without an interval keeps the default; 100 is raised to the floor.
		if none, low := NormalizePlanHeartbeat(0), NormalizePlanHeartbeat(100); none != tc.none || low != tc.low {
			t.Errorf("%q: unset gives %d, 100 gives %d; want %d and %d", tc.env, none, low, tc.none, tc.low)
		}
		if got := NormalizePlanHeartbeat(3600); got != 3600 {
			t.Errorf("%q: an hour becomes %d", tc.env, got)
		}
	}
}

func TestPlannerWakeQueries(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("planner wake", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	other, err := d.CreateTaskWithOptions("planner wake neighbour", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	s := d.Exploration(task.ExplorationID)
	add := func(s *ExplorationStore, kind, state string, payload map[string]any) int64 {
		t.Helper()
		id, err := s.AddNode(kind, payload, 0, state, "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	load := func(running, ready int) {
		t.Helper()
		if r, o, err := s.WorkerLoad(); err != nil || r != running || o != ready {
			t.Fatalf("load = %d running, %d ready, %v; want %d and %d", r, o, err, running, ready)
		}
	}
	load(0, 0)
	done := add(s, KindIntent, "done", map[string]any{"summary": "a"})
	running := add(s, KindIntent, "running", map[string]any{"summary": "b"})
	add(s, KindIntent, "open", map[string]any{"summary": "c"})
	add(d.Exploration(other.ExplorationID), KindIntent, "running", map[string]any{"summary": "elsewhere"})
	load(1, 1)

	yields := func(want bool, after int64, ids ...int64) {
		t.Helper()
		if got, err := s.YieldedSince(ids, after); err != nil || got != want {
			t.Fatalf("yielded after %d by %v = %v, %v; want %v", after, ids, got, err, want)
		}
	}
	start, err := s.LastNodeID()
	if err != nil || start < running {
		t.Fatalf("last node = %d, %v", start, err)
	}
	link := func(from, to int64) {
		t.Helper()
		if err := s.Link(from, RelYields, to); err != nil {
			t.Fatal(err)
		}
	}
	yields(false, start)
	yields(false, start, done)
	link(done, add(s, KindFact, "confirmed", map[string]any{"summary": "checkpoint", "subtype": FactSubtypeAutoCheckpoint}))
	yields(false, start, done)
	fact := add(s, KindFact, "confirmed", map[string]any{"summary": "new"})
	link(done, fact)
	yields(true, start, done)
	yields(true, start, running, done)
	yields(false, start, running)
	yields(false, fact, done)
	finding := add(s, KindFinding, "confirmed", map[string]any{"summary": "bug"})
	link(running, finding)
	yields(true, fact, running)
	yields(false, finding, running, done)
}

// Only a ctf task changes the defaults, and what the request sets wins.
func TestCreateTaskCTFDefaults(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	on, off := true, false
	for name, tc := range map[string]struct {
		opts            TaskCreateOptions
		mode            string
		coverage, quiet bool
	}{
		"unset":         {TaskCreateOptions{}, TaskModeGoal, true, true},
		"goal":          {TaskCreateOptions{TaskMode: "goal"}, TaskModeGoal, true, true},
		"coverage":      {TaskCreateOptions{TaskMode: "coverage"}, TaskModeCoverage, true, true},
		"ctf":           {TaskCreateOptions{TaskMode: " CTF "}, TaskModeCTF, false, false},
		"ctf, both on":  {TaskCreateOptions{TaskMode: "ctf", CoverageEnabled: &on, PlanQuietMode: &on}, TaskModeCTF, true, true},
		"goal, all off": {TaskCreateOptions{CoverageEnabled: &off, PlanQuietMode: &off}, TaskModeGoal, false, false},
	} {
		task, err := d.CreateTaskWithOptions("ctf defaults", "g", tc.opts)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		defer d.DeleteTask(task.ID)
		got, err := d.GetTask(task.ID)
		if err != nil || got == nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.TaskMode != tc.mode || got.CoverageEnabled != tc.coverage || got.PlanQuietMode != tc.quiet {
			t.Errorf("%s: mode %q, coverage %v, quiet %v; want %q %v %v", name, got.TaskMode, got.CoverageEnabled, got.PlanQuietMode, tc.mode, tc.coverage, tc.quiet)
		}
	}
	if _, err := d.CreateTaskWithOptions("bad mode", "g", TaskCreateOptions{TaskMode: "lab"}); err != ErrTaskModeInvalid {
		t.Fatalf("an unknown mode gives %v", err)
	}
}
