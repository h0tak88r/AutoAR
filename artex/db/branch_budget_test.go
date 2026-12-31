package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRecentIntentTurns(t *testing.T) {
	p := newPuctTask(t)
	other := newPuctTask(t)
	intent := func(state string, age int) int64 { // age: minutes since its end, 0 = under way
		t.Helper()
		id := addReadyIntent(t, p.s, 5, map[string]any{"summary": "probe"})
		p.exec(`UPDATE exploration_nodes SET state=$2, completed_at=CASE WHEN $3>0 THEN now()-$3*INTERVAL '1 minute' END WHERE id=$1`, id, state, age)
		return id
	}
	turns := func(q *puctTask, id int64, n, age int, kind string) {
		t.Helper()
		q.exec(`INSERT INTO activity(exploration_id,node_id,kind,created_at) SELECT $1,$2,$3,now()-$4*INTERVAL '1 minute' FROM generate_series(1,$5)`,
			q.s.ID(), id, kind, age, n)
	}
	gains := func(id int64, kind string, age int, payload map[string]any) int64 {
		t.Helper()
		nid := p.node(id, kind, "confirmed", payload)
		p.exec(`UPDATE exploration_nodes SET created_at=now()-$2*INTERVAL '1 minute' WHERE id=$1`, nid, age)
		return nid
	}

	old := intent("done", 60)
	turns(p, old, 9, 70, "usage")
	running := intent("running", 0)
	turns(p, running, 4, 5, "usage")
	turns(p, running, 30, 5, "tool_use") // a turn has one usage row, whatever it did
	turns(other, running, 50, 5, "usage")
	// An open intent reopened for rerun retains its prior usage; a never-run open intent stays excluded.
	reopened := intent("open", 0)
	turns(p, reopened, 6, 8, "usage")
	dead := intent("exhausted", 10)
	turns(p, dead, 20, 15, "usage")
	gains(dead, KindFact, 12, map[string]any{"summary": "seen", "outcome": "observed"})
	gains(dead, KindFact, 12, map[string]any{"summary": "no", "outcome": "negative"})
	// A finding rejected by verification does not count as a gain even if node payload status is unchanged.
	rejected := intent("exhausted", 15)
	turns(p, rejected, 8, 18, "usage")
	rejectedNode := gains(rejected, KindFinding, 16, map[string]any{"summary": "bad finding"})
	p.exec(`INSERT INTO findings(task_id,node_id,name,verification_status) VALUES($1,$2,'bad',$3)`, p.task.ID, rejectedNode, VerificationFalsePositive)
	gained := intent("done", 20)
	turns(p, gained, 7, 40, "usage")
	gains(gained, KindFact, 35, map[string]any{"summary": "yes", "outcome": "verified"})
	turns(p, gained, 3, 25, "usage")
	found := intent("stopped", 30)
	turns(p, found, 5, 33, "usage")
	foundNode := gains(found, KindFinding, 31, map[string]any{"summary": "bug"})
	p.exec(`INSERT INTO findings(task_id,node_id,name,verification_status) VALUES($1,$2,'bug',$3)`, p.task.ID, foundNode, VerificationVerified)
	intent("open", 0)
	intent("deleted", 0)

	got, err := p.s.RecentIntentTurns(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	type wantRow struct {
		id     int64
		state  string
		turns  int
		gained bool
	}
	want := []wantRow{
		{reopened, "open", 6, false},
		{running, "running", 4, false},
		{dead, "exhausted", 20, false},
		{rejected, "exhausted", 8, false},
		{gained, "done", 3, true},
		{found, "stopped", 0, true},
		{old, "done", 9, false},
	}
	if len(got) != len(want) {
		t.Fatalf("%d intents, want %d", len(got), len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Intent.ID != w.id || g.Intent.State != w.state || len(g.UsageAt) != w.turns || (!g.GainedAt.IsZero()) != w.gained || len(g.Intent.Payload) == 0 {
			t.Errorf("%d: intent %d (%s) with %d turns, gainedAt %v; want %+v", i, g.Intent.ID, g.Intent.State, len(g.UsageAt), g.GainedAt, w)
		}
	}
}

type branchBudgetStubRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *branchBudgetStubRows) Columns() []string { return r.cols }
func (r *branchBudgetStubRows) Close() error      { return nil }
func (r *branchBudgetStubRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

type branchBudgetStubState struct {
	mu      sync.Mutex
	queries []string
	rows    [][]driver.Value
	cols    []string
}

type branchBudgetStubDriver struct {
	mu     sync.Mutex
	states map[string]*branchBudgetStubState
}

var (
	branchBudgetStubOnce  sync.Once
	branchBudgetStubDrv   *branchBudgetStubDriver
	branchBudgetStubSeq   int64
	branchBudgetStubSeqMu sync.Mutex
)

func openBranchBudgetStubDB(t *testing.T, cols []string, rows [][]driver.Value) (*ExplorationStore, *branchBudgetStubState) {
	t.Helper()
	branchBudgetStubOnce.Do(func() {
		branchBudgetStubDrv = &branchBudgetStubDriver{states: map[string]*branchBudgetStubState{}}
		sql.Register("branch_budget_stub", branchBudgetStubDrv)
	})
	branchBudgetStubSeqMu.Lock()
	branchBudgetStubSeq++
	dsn := fmt.Sprintf("branch-budget-stub-%d", branchBudgetStubSeq)
	branchBudgetStubSeqMu.Unlock()
	st := &branchBudgetStubState{cols: cols, rows: rows}
	branchBudgetStubDrv.mu.Lock()
	branchBudgetStubDrv.states[dsn] = st
	branchBudgetStubDrv.mu.Unlock()
	raw, err := sql.Open("branch_budget_stub", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	return (&DB{DB: raw}).Exploration(7), st
}

func (d *branchBudgetStubDriver) Open(name string) (driver.Conn, error) {
	d.mu.Lock()
	st := d.states[name]
	d.mu.Unlock()
	if st == nil {
		return nil, fmt.Errorf("unknown dsn %q", name)
	}
	return &branchBudgetStubConn{st: st}, nil
}

type branchBudgetStubConn struct{ st *branchBudgetStubState }

func (*branchBudgetStubConn) Prepare(string) (driver.Stmt, error)      { return nil, errors.New("unused") }
func (*branchBudgetStubConn) Close() error                             { return nil }
func (*branchBudgetStubConn) Begin() (driver.Tx, error)                { return nil, errors.New("unused") }
func (*branchBudgetStubConn) CheckNamedValue(*driver.NamedValue) error { return nil }
func (c *branchBudgetStubConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	c.st.queries = append(c.st.queries, query)
	cols, rows := c.st.cols, c.st.rows
	c.st.mu.Unlock()
	return &branchBudgetStubRows{cols: cols, rows: rows}, nil
}

func TestRecentIntentTurnsScanAndQuery(t *testing.T) {
	t.Parallel()
	created := time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC)
	gainAt := time.Date(2026, 12, 31, 11, 30, 0, 123456000, time.UTC)
	u1 := time.Date(2026, 12, 31, 11, 31, 0, 250000000, time.UTC)
	u2 := time.Date(2026, 12, 31, 11, 32, 0, 500000000, time.UTC)
	cols := []string{"id", "kind", "payload", "priority", "state", "origin", "owner", "blocked_reason", "delete_reason", "created_at", "gain_at", "usage_times"}
	rows := [][]driver.Value{
		{int64(11), KindIntent, []byte(`{"summary":"reopened"}`), int64(5), "open", "planner", "", "", "", created, nil, `["2026-12-31T11:31:00.25+00:00","2026-12-31T11:32:00.5+00:00"]`},
		{int64(12), KindIntent, []byte(`{"summary":"gained"}`), int64(5), "done", "planner", "", "", "", created, gainAt, `[]`},
	}
	s, st := openBranchBudgetStubDB(t, cols, rows)
	got, err := s.RecentIntentTurns(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d rows, want 2", len(got))
	}
	if got[0].Intent.ID != 11 || got[0].Intent.State != "open" || !got[0].GainedAt.IsZero() || len(got[0].UsageAt) != 2 || !got[0].UsageAt[0].Equal(u1) || !got[0].UsageAt[1].Equal(u2) {
		t.Fatalf("row 0 = %+v", got[0])
	}
	if got[1].Intent.ID != 12 || !got[1].GainedAt.Equal(gainAt) || len(got[1].UsageAt) != 0 {
		t.Fatalf("row 1 = %+v", got[1])
	}
	q := st.queries[0]
	for _, want := range []string{
		"i.state='open' AND EXISTS",
		"a.kind='usage'",
		"WITH task_findings AS MATERIALIZED",
		standingFinding,
		"json_agg(a.created_at",
	} {
		if !strings.Contains(q, want) {
			t.Errorf("RecentIntentTurns query missing %q:\n%s", want, q)
		}
	}
}
