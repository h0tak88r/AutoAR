package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// Fake SQL driver that verifies committed constraint visibility ordering for
// RetargetTask, UpdateConstraint, AddConstraint, and CheckDenyConstraintsForStart
// without requiring a live PostgreSQL instance.

type constraintVisState struct {
	mu           sync.Mutex
	queries      []string
	committed    bool
	txStarted    bool
	postCommit   []string
	onBeforeCmt  func()
	stampErr     error
	commitErr    error
	pgNow        time.Time
	denyCount    int64
	maxDenyUpd   time.Time
	maxDenyValid bool
}

type constraintVisDriver struct {
	mu     sync.Mutex
	states map[string]*constraintVisState
}

var (
	constraintVisRegOnce sync.Once
	constraintVisDrv     = &constraintVisDriver{states: map[string]*constraintVisState{}}
)

func openConstraintVisDB(t *testing.T, st *constraintVisState) *DB {
	t.Helper()
	constraintVisRegOnce.Do(func() {
		sql.Register("artex_test_constraint_vis", constraintVisDrv)
	})
	dsn := t.Name()
	constraintVisDrv.mu.Lock()
	constraintVisDrv.states[dsn] = st
	constraintVisDrv.mu.Unlock()
	t.Cleanup(func() {
		constraintVisDrv.mu.Lock()
		delete(constraintVisDrv.states, dsn)
		constraintVisDrv.mu.Unlock()
	})
	raw, err := sql.Open("artex_test_constraint_vis", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	return &DB{DB: raw}
}

func (d *constraintVisDriver) Open(dsn string) (driver.Conn, error) {
	d.mu.Lock()
	st := d.states[dsn]
	d.mu.Unlock()
	if st == nil {
		return nil, errors.New("unknown test dsn")
	}
	return &constraintVisConn{st: st}, nil
}

type constraintVisConn struct{ st *constraintVisState }
type constraintVisTx struct{ st *constraintVisState }

func (c *constraintVisConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *constraintVisConn) Close() error                        { return nil }
func (c *constraintVisConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *constraintVisConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.st.mu.Lock()
	c.st.txStarted = true
	c.st.mu.Unlock()
	return &constraintVisTx{st: c.st}, nil
}

func (tx *constraintVisTx) Commit() error {
	tx.st.mu.Lock()
	cb := tx.st.onBeforeCmt
	cerr := tx.st.commitErr
	tx.st.mu.Unlock()
	if cb != nil {
		cb()
	}
	tx.st.mu.Lock()
	tx.st.txStarted = false
	if cerr == nil {
		tx.st.committed = true
	}
	tx.st.mu.Unlock()
	return cerr
}

func (tx *constraintVisTx) Rollback() error {
	tx.st.mu.Lock()
	tx.st.txStarted = false
	tx.st.mu.Unlock()
	return nil
}

func (c *constraintVisConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.st.mu.Lock()
	c.st.queries = append(c.st.queries, query)
	isStamp := strings.Contains(query, "GREATEST(updated_at, clock_timestamp())")
	if c.st.committed && !c.st.txStarted {
		c.st.postCommit = append(c.st.postCommit, query)
	}
	serr := c.st.stampErr
	c.st.mu.Unlock()
	if isStamp && serr != nil {
		return nil, serr
	}
	return driver.RowsAffected(1), nil
}

func (c *constraintVisConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	c.st.queries = append(c.st.queries, query)
	pgNow := c.st.pgNow
	denyCount := c.st.denyCount
	maxUpd := c.st.maxDenyUpd
	maxValid := c.st.maxDenyValid
	c.st.mu.Unlock()
	switch {
	case strings.Contains(query, "FROM tasks"):
		return &constraintVisRows{
			cols: []string{"exploration_id", "goal"},
			data: [][]driver.Value{{int64(7), "scan old.example.com"}},
		}, nil
	case strings.Contains(query, "FROM exploration_nodes"):
		return &constraintVisRows{cols: []string{"id", "payload"}}, nil
	case strings.Contains(query, "SELECT id, text FROM task_constraints"):
		return &constraintVisRows{
			cols: []string{"id", "text"},
			data: [][]driver.Value{{int64(13), "never touch old.example.com/admin"}},
		}, nil
	case strings.Contains(query, "INSERT INTO task_constraints"):
		return &constraintVisRows{
			cols: []string{"id"},
			data: [][]driver.Value{{int64(21)}},
		}, nil
	case strings.Contains(query, "SELECT clock_timestamp(), COUNT(*), MAX(updated_at)"):
		var maxVal driver.Value
		if maxValid {
			maxVal = maxUpd
		}
		return &constraintVisRows{
			cols: []string{"clock_timestamp", "count", "max"},
			data: [][]driver.Value{{pgNow, denyCount, maxVal}},
		}, nil
	default:
		return &constraintVisRows{cols: []string{"id"}}, nil
	}
}

type constraintVisRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *constraintVisRows) Columns() []string { return r.cols }
func (r *constraintVisRows) Close() error      { return nil }
func (r *constraintVisRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func TestRetargetTaskOrdersConstraintVisibilityAfterCommit(t *testing.T) {
	var inFlightSnap ConstraintPolicySnapshot
	st := &constraintVisState{
		pgNow:        time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC),
		denyCount:    1,
		maxDenyUpd:   time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC),
		maxDenyValid: true,
	}
	d := openConstraintVisDB(t, st)
	es := &ExplorationStore{db: d, expID: 7}

	before := es.ConstraintStartSnapshot()
	if !before.Valid || before.Revision != 0 {
		t.Fatalf("unexpected pre-retarget snapshot: %+v", before)
	}
	// Simulate a request starting between the UPDATE and tx.Commit().
	st.onBeforeCmt = func() {
		inFlightSnap = es.ConstraintStartSnapshot()
	}

	if _, err := d.RetargetTask(context.Background(), 42, "old.example.com", "https://new.example.com"); err != nil {
		t.Fatalf("RetargetTask failed: %v", err)
	}

	// No task_constraints UPDATE may use transaction-start now().
	sawClockTS := false
	for _, q := range st.queries {
		if strings.Contains(q, "UPDATE task_constraints") {
			if strings.Contains(strings.ToLower(q), "now()") {
				t.Fatalf("task_constraints UPDATE still uses transaction-start now(): %s", q)
			}
			if strings.Contains(q, "clock_timestamp()") {
				sawClockTS = true
			}
		}
	}
	if !sawClockTS {
		t.Fatalf("expected clock_timestamp() in task_constraints UPDATE, queries=%v", st.queries)
	}
	// Post-commit visibility stamp must execute AFTER Commit().
	if len(st.postCommit) != 1 || !strings.Contains(st.postCommit[0], "GREATEST(updated_at, clock_timestamp())") {
		t.Fatalf("expected post-commit visibility stamp after Commit, got %v", st.postCommit)
	}
	// Request started between write and commit must be marked invalid (fail closed).
	if inFlightSnap.Valid {
		t.Fatalf("request started before Commit got valid snapshot: %+v", inFlightSnap)
	}
	// Both pre-retarget and in-flight requests must be rejected after commit.
	if err := es.CheckDenyConstraintsForStart(context.Background(), before, true); err == nil {
		t.Fatal("pre-retarget request was allowed past retargeted deny constraint")
	}
	if err := es.CheckDenyConstraintsForStart(context.Background(), inFlightSnap, true); err == nil {
		t.Fatal("in-flight request captured before commit was allowed")
	}
	// A request started AFTER retarget commit & stamp must succeed when PG updated_at predates start.
	after := es.ConstraintStartSnapshot()
	if !after.Valid || after.Revision != 1 {
		t.Fatalf("unexpected post-retarget snapshot: %+v", after)
	}
	if err := es.CheckDenyConstraintsForStart(context.Background(), after, true); err != nil {
		t.Fatalf("post-retarget request was rejected: %v", err)
	}
}

func TestUpdateAndAddConstraintVisibilityOrdering(t *testing.T) {
	st := &constraintVisState{
		// Deliberately offset PG clock by +3 hours from wall clock to verify zero
		// sensitivity to PG-vs-Go clock skew.
		pgNow:        time.Now().Add(3 * time.Hour),
		denyCount:    1,
		maxDenyUpd:   time.Now().Add(2 * time.Hour),
		maxDenyValid: true,
	}
	d := openConstraintVisDB(t, st)
	es := &ExplorationStore{db: d, expID: 7}

	// Updating an allow constraint uses clock_timestamp() and does not bump deny revision.
	beforeAllow := es.ConstraintStartSnapshot()
	if err := es.UpdateConstraint(10, "allow", "allow /health"); err != nil {
		t.Fatal(err)
	}
	if err := es.CheckDenyConstraintsForStart(context.Background(), beforeAllow, true); err != nil {
		t.Fatalf("allow update unexpectedly invalidated deny revision: %v", err)
	}

	// Updating a deny constraint uses clock_timestamp(), stamps post-commit, and invalidates earlier requests.
	beforeDenyUpd := es.ConstraintStartSnapshot()
	if err := es.UpdateConstraint(13, "deny", "do not call /go"); err != nil {
		t.Fatal(err)
	}
	if err := es.CheckDenyConstraintsForStart(context.Background(), beforeDenyUpd, true); err == nil {
		t.Fatal("request started before UpdateConstraint(deny) was allowed")
	}
	sawStamp := false
	for _, q := range st.queries {
		if strings.Contains(q, "UPDATE task_constraints") && strings.Contains(strings.ToLower(q), "now()") {
			t.Fatalf("UpdateConstraint still uses now(): %s", q)
		}
		if strings.Contains(q, "GREATEST(updated_at, clock_timestamp())") {
			sawStamp = true
		}
	}
	if !sawStamp {
		t.Fatal("UpdateConstraint(deny) did not perform post-commit visibility stamp")
	}

	// Adding a deny constraint invalidates requests started before it.
	beforeAdd := es.ConstraintStartSnapshot()
	if _, err := es.AddConstraint("deny", "do not call /admin", "human"); err != nil {
		t.Fatal(err)
	}
	if err := es.CheckDenyConstraintsForStart(context.Background(), beforeAdd, true); err == nil {
		t.Fatal("request started before AddConstraint(deny) was allowed")
	}
}

func TestCheckDenyConstraintsForStartFailClosed(t *testing.T) {
	now := time.Now().Add(-5 * time.Hour) // skewed PG clock
	st := &constraintVisState{
		pgNow:        now,
		denyCount:    0,
		maxDenyValid: false,
	}
	d := openConstraintVisDB(t, st)
	es := &ExplorationStore{db: d, expID: 7}

	// 1. No deny constraints: allowed even without request-start provenance.
	if err := es.CheckDenyConstraintsForStart(context.Background(), ConstraintPolicySnapshot{}, false); err != nil {
		t.Fatalf("zero deny constraints rejected: %v", err)
	}

	// 2. Deny constraint present, missing request-start provenance: fail closed.
	st.denyCount = 1
	st.maxDenyUpd = now.Add(-time.Hour)
	st.maxDenyValid = true
	if err := es.CheckDenyConstraintsForStart(context.Background(), ConstraintPolicySnapshot{}, false); err == nil {
		t.Fatal("missing request-start provenance was allowed with active deny constraint")
	}

	// 3. Direct SQL update newer than request start (even without Go rev bump): fail closed.
	snap := es.ConstraintStartSnapshot()
	time.Sleep(10 * time.Millisecond)
	st.maxDenyUpd = now.Add(-1 * time.Millisecond) // newer than request start (10ms ago)
	if err := es.CheckDenyConstraintsForStart(context.Background(), snap, true); err == nil {
		t.Fatal("deny constraint newer than request start was allowed")
	}

	// 4. Failed post-commit stamp marks exploration uncertain: fail closed even for new requests.
	st.maxDenyUpd = now.Add(-time.Hour)
	st.stampErr = errors.New("db hiccup during post-commit stamp")
	if err := es.UpdateConstraint(13, "deny", "deny /secret"); err != nil {
		t.Fatalf("UpdateConstraint failed on post-commit stamp error: %v", err)
	}
	if postSnap := es.ConstraintStartSnapshot(); postSnap.Valid {
		t.Fatalf("snapshot after failed post-commit stamp should be invalid: %+v", postSnap)
	}
	if err := es.CheckDenyConstraintsForStart(context.Background(), snap, true); err == nil {
		t.Fatal("uncertain visibility state was allowed")
	}
}
