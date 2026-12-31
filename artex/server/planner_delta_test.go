package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Without quiet mode an edge round runs for whatever changed the task, and is skipped when
// only a nudge asked for it and nothing came in since the last round.
func TestNothingNewForThePlanner(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	s := task.Store
	add := func(kind, state, origin string, payload map[string]any) int64 {
		t.Helper()
		id, err := s.AddNode(kind, payload, 0, state, origin, nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	planned := func() { // as at the end of a round
		t.Helper()
		task.mustPlan.Store(false)
		task.drainTriggers()
		node, err := s.LastNodeID()
		if err != nil {
			t.Fatal(err)
		}
		mark, err := s.PlanMark()
		if err != nil {
			t.Fatal(err)
		}
		e.planSeen.Store(task.ID, node)
		e.planMarks.Store(task.ID, mark)
	}
	open := add(db.KindIntent, "open", "planner", map[string]any{"summary": "queued"})
	running := add(db.KindIntent, "running", "planner", map[string]any{"summary": "under way"})
	// Seed a finding with one proof binding so replacement proof tests can swap it cleanly.
	proofNode := add(db.KindFinding, "confirmed", "worker", map[string]any{"summary": "seeded bug"})
	var seededFindingID int64
	if err := e.m.pg.QueryRow(`WITH f AS (INSERT INTO findings(task_id,node_id,name,evidence_version) VALUES($1,$2,'seeded',1) RETURNING id),
s AS (INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
  VALUES($3,'t1',0,'https://delta.test/1','GET',200,'','','','',0,0) RETURNING id)
INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,position) SELECT f.id,s.id,'proof',1 FROM f,s RETURNING finding_id`,
		mustTaskID(t, task.ID), proofNode, fmt.Sprintf("delta-seed-%d", proofNode)).Scan(&seededFindingID); err != nil {
		t.Fatal(err)
	}
	if e.nothingNew(task) {
		t.Fatal("the first round of a task was skipped")
	}
	for _, tc := range []struct {
		name string
		do   func()
		skip bool
	}{
		{"a bare nudge", task.nudge, true},
		{"a finding that matched a known one", func() { task.NotifyDuplicateFinding(running, "known") }, true},
		{"a hypothesis of the planner itself", func() {
			add(db.KindFact, "confirmed", "planner", map[string]any{"subtype": db.FactSubtypeHypothesis})
			task.nudge()
		}, true},
		{"a new fact", func() { add(db.KindFact, "confirmed", "worker", map[string]any{"summary": "new"}); task.nudge() }, false},
		{"a new finding", func() {
			add(db.KindFinding, "confirmed", "worker", map[string]any{"summary": "bug"})
			task.NotifyFinding(running, "bug")
		}, false},
		{"a new finding committed below afterID", func() {
			// Simulates an unbound finding whose allocated ID committed <= planSeen.
			task.NotifyFinding(running, "late commit")
		}, false},
		{"a replacement proof binding", func() {
			if _, err := e.m.pg.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id=$1`, seededFindingID); err != nil {
				t.Fatal(err)
			}
			if _, err := e.m.pg.Exec(`WITH s AS (INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
  VALUES($2,'t2',0,'https://delta.test/2','GET',200,'','','','',0,0) RETURNING id)
INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,position) SELECT $1,s.id,'proof',1 FROM s`,
				seededFindingID, fmt.Sprintf("delta-repl-%d", seededFindingID)); err != nil {
				t.Fatal(err)
			}
			if _, err := e.m.pg.Exec(`UPDATE findings SET evidence_version=evidence_version+2 WHERE id=$1`, seededFindingID); err != nil {
				t.Fatal(err)
			}
			task.nudge()
		}, false},
		{"a finished worker", func() { task.NotifyDone(running) }, false},
		{"an operator", task.Notify, false},
		{"a hint", func() { task.NotifyHint("human", []string{"look here"}) }, false},
		{"a callback", func() { task.NotifyOOB(running, "dns") }, false},
		{"an approval", func() { task.NotifyApproval("approved") }, false},
		{"a refused completion", func() { e.queueCompletionRetry(task) }, false},
		{"another asset", func() {
			var id int64
			if err := e.m.pg.QueryRow(`INSERT INTO assets(type,domain,task_ids) VALUES('root_domain','delta-'||$1::bigint||'.test',ARRAY[$1::bigint]) RETURNING id`, mustTaskID(t, task.ID)).Scan(&id); err != nil {
				t.Fatal(err)
			}
			if err := e.m.pg.Assets().SetTaskAssetSource(mustTaskID(t, task.ID), id, "agent", "test", nil); err != nil {
				t.Fatal(err)
			}
			task.nudge()
		}, false},
		{"a failed round before", func() { e.planMarks.Delete(task.ID); task.nudge() }, false},
		{"no intent waits", func() {
			if err := s.SetNodeState(open, "done"); err != nil {
				t.Fatal(err)
			}
			task.nudge()
		}, false},
	} {
		planned()
		tc.do()
		events := task.pendingEvents()
		if got := e.nothingNew(task); got != tc.skip {
			t.Errorf("%s: skipped %v, want %v", tc.name, got, tc.skip)
		}
		if left := task.pendingEvents(); tc.skip && left != 0 || !tc.skip && left != events {
			t.Errorf("%s: %d of %d triggers left", tc.name, left, events)
		}
	}

	// An event that comes in after the look at the task is not dropped with the others.
	task.drainTriggers()
	task.queueFinding(running, "a", true)
	task.queueFinding(running, "b", true)
	if task.dropDuplicateFindings(1) || task.pendingEvents() != 2 || !task.dropDuplicateFindings(2) || task.pendingEvents() != 0 {
		t.Fatal("a duplicate finding was dropped unseen")
	}
	// A newly created finding trigger is never dropped even if mustPlan is false.
	task.queueFinding(running, "fresh", false)
	if task.dropDuplicateFindings(1) || task.pendingEvents() != 1 {
		t.Fatal("a newly created finding trigger was dropped")
	}
	task.drainTriggers()
	// Neither is a finished worker whose wake-up comes a moment after its trigger.
	task.NotifyDone(running)
	task.mustPlan.Store(false)
	if task.dropDuplicateFindings(1) || task.pendingEvents() != 1 {
		t.Fatal("a finished worker was dropped")
	}
}

// The loop itself: workers go on, the planner is nudged time and again, and no model call
// is made until a result comes in.
func TestPlannerLoopWaitsForNews(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	off := false
	if _, err := m.UpdateTaskMetadata(task.ID, db.TaskPatch{PlanQuietMode: &off}); err != nil {
		t.Fatal(err)
	}
	provider := &planningLoopProvider{}
	provider.response = func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return planningTool("add_intent", map[string]any{"summary": "Compare supplied fixture A=2 and B=3"}), "tool_use", nil
		}
		return planningText("Queued."), "end_turn", nil
	}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	w, _ := fixtureWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); e.plannerLoop(ctx, task) }() // no worker loop: the intent stays queued
	t.Cleanup(func() { cancel(); <-done })
	rounds := func() (n int) {
		t.Helper()
		if err := m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='round'`, task.Store.ID()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	marked := func() bool { _, ok := e.planMarks.Load(task.ID); return ok }
	task.Notify()
	waitPlanning(t, 5*time.Second, marked)
	calls := provider.calls.Load()
	for range 5 {
		task.nudge()
		task.NotifyDuplicateFinding(1, "matched a known finding")
		time.Sleep(60 * time.Millisecond)
	}
	if provider.calls.Load() != calls || rounds() != 1 {
		t.Fatalf("%d rounds and %d more model calls without news", rounds(), provider.calls.Load()-calls)
	}
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "a cookie is set"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	task.nudge()
	waitPlanning(t, 5*time.Second, func() bool { return rounds() == 2 })
}

// A task on a single host: a branch that spent its turns goes later, and the planner is
// told once it is over the budget.
func TestVerifyBudgetOnASingleHost(t *testing.T) {
	for _, tc := range []struct {
		budget string
		spent  int  // branches over the budget
		first  bool // the spent branch still goes first
	}{{"0", 0, true}, {"60", 0, true}, {"50", 1, false}, {"20", 2, false}} {
		t.Setenv("ARTEX_VERIFY_BUDGET_TURNS", tc.budget)
		l := newPuctLab(t)
		turns := func(summary string, n int) {
			t.Helper()
			l.finished("exhausted", summary)
			if _, err := l.m.pg.Exec(`INSERT INTO activity(exploration_id,node_id,kind)
SELECT $1,(SELECT max(id) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='exhausted'),'usage' FROM generate_series(1,$2)`, l.task.Store.ID(), n); err != nil {
				t.Fatal(err)
			}
		}
		a := l.intent(9, "planner", "try https://a.test/login")
		b := l.intent(6, "planner", "try https://a.test/other")
		turns("look at https://a.test/third", 40)
		turns("tried https://a.test/login", 60)
		got := l.e.spentBranches(t.Context(), l.task)
		if len(got) != tc.spent || tc.spent > 0 && (got[0].Turns != 60 || got[0].Path != (db.PuctPath{Host: "a.test", Route: "/login"})) {
			t.Fatalf("budget %s: spent branches %+v", tc.budget, got)
		}
		if tc.first {
			l.want("budget "+tc.budget, l.claims(2), a, b)
		} else {
			l.want("budget "+tc.budget, l.claims(2), b, a)
		}
	}
}

// On a new task with no finished outcomes and no passive signals, a long-running or paused
// intent that exceeds the branch budget still activates cut-only ranking, while the
// explicit plain-order turn remains preserved.
func TestClaimPuctCutOnlyWithoutOutcomesOrSignals(t *testing.T) {
	t.Setenv("ARTEX_VERIFY_BUDGET_TURNS", "60")
	l := newPuctLab(t)
	busy := l.intent(5, "planner", "keep probing https://a.test/login")
	if err := l.task.Store.SetIntentState(busy, "paused"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.m.pg.Exec(`INSERT INTO activity(exploration_id,node_id,kind)
SELECT $1,$2,'usage' FROM generate_series(1,61)`, l.task.Store.ID(), busy); err != nil {
		t.Fatal(err)
	}
	a := l.intent(6, "planner", "try https://a.test/login")
	b := l.intent(5, "planner", "try https://a.test/other")
	l.want("cut-only without outcomes", l.claims(2), b, a)

	// Re-open both intents and record 4 outcomes so the next claim is the plain-order turn.
	for _, id := range []int64{a, b} {
		if err := l.task.Store.SetIntentState(id, "open"); err != nil {
			t.Fatal(err)
		}
	}
	for range 4 {
		l.finished("done", "unrelated https://c.test/ok")
	}
	if in, _, _ := l.e.claimPuct(l.task, "work#1", nil, nil); in != nil {
		t.Fatalf("plain-order turn ranked intent #%d", in.ID)
	}
	l.want("plain-order turn", l.claims(1), a)
}

type deltaStubRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *deltaStubRows) Columns() []string { return r.cols }
func (r *deltaStubRows) Close() error      { return nil }
func (r *deltaStubRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

type deltaStubState struct {
	mu           sync.Mutex
	readyCount   int64
	newResult    bool
	mark         db.PlanMark
	readyIntents [][]driver.Value
	outcomes     [][]driver.Value
	recentTurns  [][]driver.Value
	running      [][]driver.Value
	claimedOrder []int64
}

type deltaStubDriver struct {
	mu     sync.Mutex
	states map[string]*deltaStubState
}

var (
	deltaStubOnce  sync.Once
	deltaStubDrv   *deltaStubDriver
	deltaStubSeq   int64
	deltaStubSeqMu sync.Mutex
)

func openDeltaStubStore(t *testing.T, st *deltaStubState) *db.ExplorationStore {
	t.Helper()
	deltaStubOnce.Do(func() {
		deltaStubDrv = &deltaStubDriver{states: map[string]*deltaStubState{}}
		sql.Register("server_delta_stub", deltaStubDrv)
	})
	deltaStubSeqMu.Lock()
	deltaStubSeq++
	dsn := fmt.Sprintf("server-delta-stub-%d", deltaStubSeq)
	deltaStubSeqMu.Unlock()
	deltaStubDrv.mu.Lock()
	deltaStubDrv.states[dsn] = st
	deltaStubDrv.mu.Unlock()
	raw, err := sql.Open("server_delta_stub", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	return (&db.DB{DB: raw}).Exploration(1)
}

func (d *deltaStubDriver) Open(name string) (driver.Conn, error) {
	d.mu.Lock()
	st := d.states[name]
	d.mu.Unlock()
	if st == nil {
		return nil, fmt.Errorf("unknown dsn %q", name)
	}
	return &deltaStubConn{st: st}, nil
}

type deltaStubConn struct{ st *deltaStubState }

func (*deltaStubConn) Prepare(string) (driver.Stmt, error)      { return nil, errors.New("unused") }
func (*deltaStubConn) Close() error                             { return nil }
func (*deltaStubConn) Begin() (driver.Tx, error)                { return nil, errors.New("unused") }
func (*deltaStubConn) CheckNamedValue(*driver.NamedValue) error { return nil }

func (c *deltaStubConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	nodeCols := []string{"id", "kind", "payload", "priority", "state", "origin", "owner", "blocked_reason", "delete_reason", "created_at"}
	switch {
	case strings.Contains(query, "FILTER (WHERE state='running')"):
		return &deltaStubRows{cols: []string{"running", "ready"}, rows: [][]driver.Value{{int64(1), c.st.readyCount}}}, nil
	case strings.Contains(query, "COALESCE(origin,'')<>'planner'"):
		return &deltaStubRows{cols: []string{"exists"}, rows: [][]driver.Value{{c.st.newResult}}}, nil
	case strings.Contains(query, "finding_traffic_bindings") && strings.Contains(query, "sha256("):
		return &deltaStubRows{cols: []string{"assets", "proofs", "evidence"}, rows: [][]driver.Value{{int64(c.st.mark.Assets), int64(c.st.mark.Proofs), c.st.mark.Evidence}}}, nil
	case strings.Contains(query, "WITH task_findings AS MATERIALIZED"):
		return &deltaStubRows{cols: append(slices.Clone(nodeCols), "gain_at", "usage_times"), rows: c.st.recentTurns}, nil
	case strings.Contains(query, "WITH found AS MATERIALIZED"):
		return &deltaStubRows{cols: []string{"puct", "standing", "verified", "total"}, rows: c.st.outcomes}, nil
	case strings.Contains(query, "state='running' ORDER BY id LIMIT"):
		return &deltaStubRows{cols: nodeCols, rows: c.st.running}, nil
	case strings.Contains(query, "payload->>'subtype'"):
		return &deltaStubRows{cols: nodeCols}, nil
	case strings.Contains(query, "UPDATE exploration_nodes SET state='running'"):
		if len(args) >= 4 {
			if ids, ok := args[3].Value.([]int64); ok && len(ids) > 0 {
				c.st.claimedOrder = slices.Clone(ids)
				for _, row := range c.st.readyIntents {
					if row[0].(int64) == ids[0] {
						return &deltaStubRows{cols: nodeCols, rows: [][]driver.Value{row}}, nil
					}
				}
			}
		}
		return &deltaStubRows{cols: nodeCols}, nil
	default:
		return &deltaStubRows{cols: nodeCols, rows: c.st.readyIntents}, nil
	}
}

func TestNothingNewAndClaimPuctWithoutPG(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	st := &deltaStubState{
		readyCount: 2,
		mark:       db.PlanMark{Assets: 1, Proofs: 1, Evidence: "v1"},
	}
	store := openDeltaStubStore(t, st)
	task := &Task{ID: "42", Store: store, notify: make(chan struct{}, 1)}
	e := &Engine{}
	e.planSeen.Store(task.ID, int64(101))
	e.planMarks.Store(task.ID, st.mark)

	// Duplicate finding with unchanged marks is skipped and its trigger is dropped.
	task.NotifyDuplicateFinding(10, "duplicate")
	if !e.nothingNew(task) {
		t.Fatal("duplicate finding with unchanged marks should be skipped")
	}
	if left := task.pendingEvents(); left != 0 {
		t.Fatalf("duplicate finding triggers left = %d, want 0", left)
	}

	// Newly created finding whose ID committed <= afterID (newResult=false, mark unchanged)
	// must NOT be skipped and must keep its trigger.
	task.NotifyFinding(10, "new unbound finding below afterID")
	if e.nothingNew(task) {
		t.Fatal("newly created finding below afterID was skipped")
	}
	if left := task.pendingEvents(); left != 1 {
		t.Fatalf("new finding triggers left = %d, want 1", left)
	}

	// Even if mustPlan is cleared concurrently, dropDuplicateFindings refuses to drop a non-duplicate finding.
	task.mustPlan.Store(false)
	if e.nothingNew(task) {
		t.Fatal("newly created finding was dropped when mustPlan was false")
	}
	if left := task.pendingEvents(); left != 1 {
		t.Fatalf("new finding triggers left = %d, want 1", left)
	}
	task.drainTriggers()

	// Replacing a proof binding keeps Proofs=1 while changing Evidence digest: not skipped.
	st.mark.Evidence = "v3"
	task.nudge()
	if e.nothingNew(task) {
		t.Fatal("replacement proof with changed Evidence digest was skipped")
	}

	// Cut-only claimPuct activates without finished outcomes or passive signals.
	t.Setenv("ARTEX_VERIFY_BUDGET_TURNS", "60")
	t.Setenv(db.PuctSchedulerEnv, "on")
	var usage []string
	for i := range 61 {
		usage = append(usage, fmt.Sprintf("%q", now.Add(time.Duration(i)*time.Second).Format(time.RFC3339)))
	}
	usageJSON := "[" + strings.Join(usage, ",") + "]"
	st.readyIntents = [][]driver.Value{
		{int64(1), db.KindIntent, []byte(`{"summary":"try https://a.test/login"}`), int64(6), "open", "planner", "", "", "", now},
		{int64(2), db.KindIntent, []byte(`{"summary":"try https://a.test/other"}`), int64(5), "open", "planner", "", "", "", now},
	}
	st.recentTurns = [][]driver.Value{
		{int64(9), db.KindIntent, []byte(`{"summary":"paused https://a.test/login"}`), int64(5), "paused", "planner", "", "", "", now, nil, usageJSON},
	}
	in, token, _ := e.claimPuct(task, "work#1", nil, nil)
	if in == nil || token == "" || in.ID != 2 || !slices.Equal(st.claimedOrder, []int64{2, 1}) {
		t.Fatalf("cut-only claimPuct = (%+v, %q, order=%v), want intent #2 first", in, token, st.claimedOrder)
	}

	// Explicit plain-order turn (finished = 4) still skips ranking even when cuts exist.
	st.claimedOrder = nil
	st.outcomes = [][]driver.Value{
		{[]byte(`{"host":"c.test","route":"/ok","reward":0}`), false, false, int64(4)},
	}
	if in, _, _ := e.claimPuct(task, "work#1", nil, nil); in != nil {
		t.Fatalf("plain-order turn ranked intent #%d", in.ID)
	}
}
