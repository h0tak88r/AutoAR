package db

import (
	"database/sql/driver"
	"fmt"
	"strings"
	"testing"
)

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

func TestPlannerNews(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("planner news", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	other, err := d.CreateTaskWithOptions("planner news neighbour", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	s, neighbour := d.Exploration(task.ExplorationID), d.Exploration(other.ExplorationID)
	seen, err := s.LastNodeID()
	if err != nil {
		t.Fatal(err)
	}
	add := func(s *ExplorationStore, kind, state, origin string, payload map[string]any) int64 {
		t.Helper()
		id, err := s.AddNode(kind, payload, 0, state, origin, nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	news := func(what string, want bool) {
		t.Helper()
		if got, err := s.NewResultSince(seen); err != nil || got != want {
			t.Fatalf("%s: news %v, %v; want %v", what, got, err, want)
		}
		if seen, err = s.LastNodeID(); err != nil {
			t.Fatal(err)
		}
	}
	news("nothing", false)
	add(neighbour, KindFact, "confirmed", "worker", map[string]any{"summary": "elsewhere"})
	add(s, KindFact, "confirmed", "worker", map[string]any{"summary": "stop", "subtype": FactSubtypeAutoCheckpoint})
	add(s, KindFact, "confirmed", "planner", map[string]any{"subtype": FactSubtypeHypothesis, "hypothesis": "h"})
	add(s, KindFact, "dismissed", "worker", map[string]any{"summary": "wrong"})
	add(s, KindIntent, "open", "planner", map[string]any{"summary": "next"})
	add(s, KindIntent, "done", "worker", map[string]any{"summary": "ended"})
	news("no result", false)
	for _, n := range [][2]string{{KindFact, "confirmed"}, {KindFinding, "confirmed"}, {KindHint, "active"}, {KindGoal, "open"}} {
		add(s, n[0], n[1], "worker", map[string]any{"summary": "new"})
		news("a new "+n[0], true)
		news("the same "+n[0], false)
	}

	mark := func(want PlanMark) {
		t.Helper()
		if got, err := s.PlanMark(); err != nil || got != want {
			t.Fatalf("mark %+v, %v; want %+v", got, err, want)
		}
	}
	mark(PlanMark{})
	link := func(taskID int64, source string) {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(type,domain,task_ids) VALUES('root_domain','news-'||nextval('assets_id_seq')||'.test',ARRAY[$1::bigint]) RETURNING id`, taskID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if err := d.Assets().SetTaskAssetSource(taskID, id, source, "test", nil); err != nil {
			t.Fatal(err)
		}
	}
	link(task.ID, "system")
	link(other.ID, "agent")
	mark(PlanMark{})
	link(task.ID, "agent")
	mark(PlanMark{Assets: 1})
	bind := func(taskID int64, s *ExplorationStore, role string) {
		t.Helper()
		node := add(s, KindFinding, "confirmed", "worker", map[string]any{"summary": "bug"})
		if _, err := d.Exec(`WITH f AS (INSERT INTO findings(task_id,node_id,name) VALUES($1,$2,'bug') RETURNING id),
s AS (INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
  VALUES($4,'t',0,'https://news.test/','GET',200,'','','','',0,0) RETURNING id)
INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,position) SELECT f.id,s.id,$3,1 FROM f,s`, taskID, node, role, fmt.Sprint("news-", node)); err != nil {
			t.Fatal(err)
		}
	}
	bind(task.ID, s, "baseline")
	bind(other.ID, neighbour, "proof")
	mark(PlanMark{Assets: 1})
	bind(task.ID, s, "proof")
	bind(task.ID, s, "verification")
	mark(PlanMark{Assets: 1, Proofs: 2})

	// Replacing one proof binding with another keeps Proofs unchanged while bumping
	// evidence_version, so PlanMark must change; edits on a neighbour task do not.
	if _, err := d.Exec(`UPDATE findings SET evidence_version=1 WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	beforeReplace, err := s.PlanMark()
	if err != nil {
		t.Fatal(err)
	}
	if beforeReplace.Assets != 1 || beforeReplace.Proofs != 2 || beforeReplace.Evidence == "" {
		t.Fatalf("mark with evidence_version=1: %+v", beforeReplace)
	}
	if _, err := d.Exec(`UPDATE findings SET evidence_version=9 WHERE task_id=$1`, other.ID); err != nil {
		t.Fatal(err)
	}
	mark(beforeReplace)
	if _, err := d.Exec(`UPDATE findings SET evidence_version=3 WHERE id=(SELECT max(id) FROM findings WHERE task_id=$1)`, task.ID); err != nil {
		t.Fatal(err)
	}
	afterReplace, err := s.PlanMark()
	if err != nil {
		t.Fatal(err)
	}
	if afterReplace.Proofs != beforeReplace.Proofs || afterReplace.Evidence == beforeReplace.Evidence {
		t.Fatalf("replacement proof did not change mark: before=%+v after=%+v", beforeReplace, afterReplace)
	}
}

func TestPlanMarkScanAndQuery(t *testing.T) {
	t.Parallel()
	s, st := openBranchBudgetStubDB(t, []string{"assets", "proofs", "evidence"}, [][]driver.Value{{int64(2), int64(1), "abc123"}})
	got, err := s.PlanMark()
	if err != nil {
		t.Fatal(err)
	}
	want := PlanMark{Assets: 2, Proofs: 1, Evidence: "abc123"}
	if got != want {
		t.Fatalf("PlanMark = %+v, want %+v", got, want)
	}
	q := st.queries[0]
	for _, needle := range []string{"f.id::text", "f.evidence_version::text", "sha256("} {
		if !strings.Contains(q, needle) {
			t.Errorf("PlanMark query missing %q:\n%s", needle, q)
		}
	}
	if strings.Contains(strings.ToLower(q), "md5(") {
		t.Errorf("PlanMark query must not use md5():\n%s", q)
	}
}
