package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5"
)

const timeoutRemovedActivitySummary = "Task time limit removed (task is now unlimited)"

var timeoutTestDBSeq atomic.Uint64

func validateServerTestDSNDatabase(dsn string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || strings.Trim(u.Path, "/") == "" {
		return "", fmt.Errorf("invalid PostgreSQL test DSN URL")
	}
	for key := range u.Query() {
		if k := strings.ToLower(strings.TrimSpace(key)); k == "dbname" || k == "database" {
			return "", fmt.Errorf("PostgreSQL test DSN must not use dbname/database query overrides")
		}
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return "", fmt.Errorf("invalid PostgreSQL test DSN")
	}
	want := strings.TrimPrefix(u.Path, "/")
	if cfg.Database != want {
		return "", fmt.Errorf("PostgreSQL test DSN database selection does not match its URL path")
	}
	return want, nil
}

func assertServerDSNDatabase(t *testing.T, dsn, want string) {
	t.Helper()
	got, err := validateServerTestDSNDatabase(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("test DSN selects database %q, want %q", got, want)
	}
}

// isolateTimeoutTestDB gives each test or subtest a fresh empty PostgreSQL
// database so New does not restore unrelated tasks from the shared package DB
// and start background loops before test fixtures finish configuring the engine.
func isolateTimeoutTestDB(t *testing.T) {
	t.Helper()
	baseDSN, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if _, err := validateServerTestDSNDatabase(baseDSN); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatal("invalid PostgreSQL test DSN URL")
	}
	dbName := fmt.Sprintf("artex_tc_%d_%d_%d", os.Getpid(), time.Now().Unix()%100000, timeoutTestDBSeq.Add(1))
	isoURL := *u
	isoURL.Path = "/" + dbName
	isoDSN := isoURL.String()
	assertServerDSNDatabase(t, isoDSN, dbName)
	adminURL := *u
	adminURL.Path = "/postgres"
	adminDSN := adminURL.String()
	assertServerDSNDatabase(t, adminDSN, "postgres")

	t.Setenv("ARTEX_PG_DSN", isoDSN)
	t.Cleanup(func() {
		admin, err := sql.Open("pgx", adminDSN)
		if err != nil {
			return
		}
		defer admin.Close()
		_, _ = admin.Exec(`DROP DATABASE IF EXISTS ` + pgx.Identifier{dbName}.Sanitize() + ` WITH (FORCE)`)
	})
}

func newTimeoutTestHarness(t *testing.T) (*Manager, *Server, http.Handler, string) {
	t.Helper()
	isolateTimeoutTestDB(t)

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() {
		stopTestServer(t, s, cancel)
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer waitCancel()
		if err := s.Wait(waitCtx); err != nil {
			t.Errorf("server wait on teardown: %v", err)
		}
	})

	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return m, s, s.Handler(), tok
}

func doDeleteTimeout(h http.Handler, tok, id string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("DELETE", "/api/tasks/"+id+"/timeout", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doExtendTimeout(h http.Handler, tok, id, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/api/tasks/"+id+"/extend", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func countRemovedActivities(t *testing.T, task *Task) int {
	t.Helper()
	acts, _, err := task.Store.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range acts {
		if a.Summary == timeoutRemovedActivitySummary {
			n++
		}
	}
	return n
}

func waitForPGLockWaiter(t *testing.T, pg *db.DB, queryLike string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		err := pg.QueryRow(`
SELECT COUNT(*)
  FROM pg_stat_activity
 WHERE datname = current_database()
   AND wait_event_type = 'Lock'
   AND query LIKE $1`, queryLike).Scan(&waiting)
		if err == nil && waiting > 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for PostgreSQL lock waiter matching %q", queryLike)
}

func TestClearTaskTimeoutHTTPHandler(t *testing.T) {
	m, s, h, tok := newTimeoutTestHarness(t)

	task, err := m.CreateTaskWithOptions("clear-timeout-test", "Audit https://target.example.test", db.TaskCreateOptions{
		TimeoutSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	origDL, err := m.StampTaskFirstRun(task.ID)
	if err != nil || origDL <= 0 {
		t.Fatalf("StampTaskFirstRun: dl=%d err=%v", origDL, err)
	}
	s.engine.deadline.Store(task.ID, origDL)

	// 404 on unknown task.
	if rec := doDeleteTimeout(h, tok, "999999"); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 200 removes timeout_seconds, deadline_at, live lifecycle values and the
	// engine cached deadline.
	rec := doDeleteTimeout(h, tok, task.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := task.lifecycleSnapshot(); got.TimeoutSeconds != 0 || got.DeadlineAt != 0 {
		t.Fatalf("live lifecycle kept timeout: %+v", got)
	}
	if dl := s.engine.taskDeadline(task); dl != 0 {
		t.Fatalf("engine cached deadline=%d, want 0", dl)
	}
	var storedTimeout int
	var storedDeadline sql.NullTime
	if err := m.pg.QueryRow(`SELECT timeout_seconds, deadline_at FROM tasks WHERE id=$1`, task.ID).Scan(&storedTimeout, &storedDeadline); err != nil {
		t.Fatal(err)
	}
	if storedTimeout != 0 || storedDeadline.Valid {
		t.Fatalf("stored timeout=%d deadline=%v, want 0/NULL", storedTimeout, storedDeadline)
	}

	// Idempotent for an already unbounded task without duplicating activity.
	if rec := doDeleteTimeout(h, tok, task.ID); rec.Code != http.StatusOK {
		t.Fatalf("second clear expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := countRemovedActivities(t, task); got != 1 {
		t.Fatalf("removed activity count = %d, want 1", got)
	}

	// A coordinator still alive from the old deadline must not settle the task
	// after its timeout was removed, even if a stale deadline value is present.
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.TimeoutSeconds = 0
		state.DeadlineAt = time.Now().Add(-time.Minute).Unix()
	})
	coordDone := make(chan struct{})
	go func() {
		s.engine.deadlineCoordinator(s.ctx, task)
		close(coordDone)
	}()
	select {
	case <-coordDone:
	case <-time.After(2 * time.Second):
		t.Fatal("deadline coordinator did not exit after timeout removal")
	}
	if got := m.TaskStatus(task.ID); isTerminalStatus(got) {
		t.Fatalf("task settled as %q after timeout removal", got)
	}

	// Extend refuses an unbounded task after the timeout was removed.
	extendRec := doExtendTimeout(h, tok, task.ID, `{"seconds":300}`)
	if extendRec.Code != http.StatusConflict {
		t.Fatalf("expected extend 409 after clear, got %d (%s)", extendRec.Code, extendRec.Body.String())
	}

	// Terminal task returns 409.
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if rec := doDeleteTimeout(h, tok, task.ID); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on terminal task, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestTaskTimeoutClearDuringSettle(t *testing.T) {
	t.Run("during_settle_returns_409_and_keeps_timeout", func(t *testing.T) {
		m, s, h, tok := newTimeoutTestHarness(t)

		sc := &Scheduler{pg: m.pg}
		sc.newTaskTimeouts() // drain pre-existing timeouts

		provider := &planningLoopProvider{
			response: func(_ int, _ llm.CompletionRequest) (llm.Message, string, error) {
				return planningText("goal remains open"), "end_turn", nil
			},
		}
		planner := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
		planner.SetNonStreaming(func() bool { return true })
		worker, _ := fixtureWorker(t)
		s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
			return planner, worker
		})

		task, err := m.CreateTaskWithOptions("clear-during-settle", "verify settle race", db.TaskCreateOptions{
			TimeoutSeconds: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

		if _, err := m.StampTaskFirstRun(task.ID); err != nil {
			t.Fatal(err)
		}
		past := time.Now().Add(-2 * time.Second).Unix()
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = "running"
			state.DeadlineAt = past
		})
		s.engine.deadline.Store(task.ID, past)

		// Hold an in-flight operation so settlement pauses in its drain loop.
		if !s.engine.beginTaskOperation(task.ID) {
			t.Fatal("failed to register in-flight op")
		}
		inflightReleased := false
		defer func() {
			if !inflightReleased {
				s.engine.decInflight(task.ID)
			}
		}()

		coordCtx, coordCancel := context.WithTimeout(context.Background(), 15*time.Second)
		coordDone := make(chan struct{})
		go func() {
			defer close(coordDone)
			s.engine.deadlineCoordinator(coordCtx, task)
		}()
		defer func() {
			coordCancel()
			if !inflightReleased {
				s.engine.decInflight(task.ID)
				inflightReleased = true
			}
			<-coordDone
		}()

		waitDeadline := time.Now().Add(5 * time.Second)
		for !s.engine.isSettling(task.ID) {
			if time.Now().After(waitDeadline) {
				t.Fatal("coordinator did not enter settling")
			}
			time.Sleep(10 * time.Millisecond)
		}

		// Both DELETE /timeout and POST /extend must fail with 409 while settling.
		delRec := doDeleteTimeout(h, tok, task.ID)
		if delRec.Code != http.StatusConflict {
			t.Fatalf("DELETE during settle = %d (%s), want 409", delRec.Code, delRec.Body.String())
		}
		extRec := doExtendTimeout(h, tok, task.ID, `{"seconds":300}`)
		if extRec.Code != http.StatusConflict {
			t.Fatalf("extend during settle = %d (%s), want 409", extRec.Code, extRec.Body.String())
		}

		var storedTimeout int
		var storedDeadline sql.NullTime
		if err := m.pg.QueryRow(`SELECT timeout_seconds, deadline_at FROM tasks WHERE id=$1`, task.ID).Scan(&storedTimeout, &storedDeadline); err != nil {
			t.Fatal(err)
		}
		if storedTimeout != 1 || !storedDeadline.Valid {
			t.Fatalf("rejected DELETE mutated DB: timeout=%d deadline=%v", storedTimeout, storedDeadline)
		}
		if got := countRemovedActivities(t, task); got != 0 {
			t.Fatalf("removed activity count = %d, want 0", got)
		}

		// Release the in-flight op and verify settlement completes cleanly.
		s.engine.decInflight(task.ID)
		inflightReleased = true
		select {
		case <-coordDone:
		case <-time.After(10 * time.Second):
			t.Fatal("coordinator did not finish settling after in-flight op drained")
		}
		if got := m.TaskStatus(task.ID); got != "timeout" {
			t.Fatalf("final status = %q, want timeout", got)
		}
		taskIDNum, _ := strconv.ParseInt(task.ID, 10, 64)
		foundEvent := false
		for _, ev := range sc.newTaskTimeouts() {
			if ev.TaskID == taskIDNum {
				foundEvent = true
			}
		}
		if !foundEvent {
			t.Fatalf("expected scheduler timeout event for settled task %s", task.ID)
		}
	})

	t.Run("delete_wins_before_settle_prevents_timeout_and_scheduler_event", func(t *testing.T) {
		m, s, h, tok := newTimeoutTestHarness(t)

		sc := &Scheduler{pg: m.pg}
		sc.newTaskTimeouts()

		// Configure the fixture resolver before creating any task so no task
		// loop or settlement goroutine can read it concurrently.
		provider := &planningLoopProvider{
			response: func(_ int, _ llm.CompletionRequest) (llm.Message, string, error) {
				return planningText("goal remains open"), "end_turn", nil
			},
		}
		planner := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
		planner.SetNonStreaming(func() bool { return true })
		worker, _ := fixtureWorker(t)
		s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
			return planner, worker
		})

		task, err := m.CreateTaskWithOptions("clear-before-settle", "verify delete beats settle", db.TaskCreateOptions{
			TimeoutSeconds: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

		if _, err := m.StampTaskFirstRun(task.ID); err != nil {
			t.Fatal(err)
		}
		past := time.Now().Add(-2 * time.Second).Unix()
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = "running"
			state.DeadlineAt = past
		})
		s.engine.deadline.Store(task.ID, past)

		// Lock the task row so DELETE holds the per-task timeout lock while
		// deadlineCoordinator arrives at its settle decision.
		tx, err := m.pg.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		var lockedID int64
		if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(&lockedID); err != nil {
			t.Fatal(err)
		}

		delDone := make(chan *httptest.ResponseRecorder, 1)
		delReceived := false
		go func() {
			delDone <- doDeleteTimeout(h, tok, task.ID)
		}()
		defer func() {
			_ = tx.Rollback()
			if !delReceived {
				<-delDone
			}
		}()
		waitForPGLockWaiter(t, m.pg, "%SET timeout_seconds = 0%")

		coordCtx, coordCancel := context.WithTimeout(context.Background(), 5*time.Second)
		coordDone := make(chan struct{})
		go func() {
			defer close(coordDone)
			s.engine.deadlineCoordinator(coordCtx, task)
		}()
		defer func() {
			_ = tx.Rollback()
			coordCancel()
			<-coordDone
		}()
		// Give the coordinator time to reach tryBeginDeadlineSettle and block on taskTimeoutMu.
		time.Sleep(50 * time.Millisecond)

		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Fatal(err)
		}

		delRec := <-delDone
		delReceived = true
		if delRec.Code != http.StatusOK {
			t.Fatalf("DELETE expected 200, got %d (%s)", delRec.Code, delRec.Body.String())
		}
		select {
		case <-coordDone:
		case <-time.After(3 * time.Second):
			t.Fatal("coordinator did not exit after DELETE won")
		}

		if s.engine.isSettling(task.ID) {
			t.Fatal("task entered settling after DELETE won")
		}
		if got := m.TaskStatus(task.ID); isTerminalStatus(got) {
			t.Fatalf("task became terminal (%q) after DELETE won", got)
		}
		taskIDNum, _ := strconv.ParseInt(task.ID, 10, 64)
		for _, ev := range sc.newTaskTimeouts() {
			if ev.TaskID == taskIDNum {
				t.Fatalf("unexpected scheduler timeout event for unlimited task %s", task.ID)
			}
		}

		// Compute budget exhaustion remains independent of timeout removal.
		s.engine.settleTask(coordCtx, task, true)
		if got := m.TaskStatus(task.ID); got != "timeout" {
			t.Fatalf("budget settle status = %q, want timeout", got)
		}
		var endReason string
		if err := m.pg.QueryRow(`SELECT end_reason FROM tasks WHERE id=$1`, task.ID).Scan(&endReason); err != nil {
			t.Fatal(err)
		}
		if endReason != db.EndReasonBudget {
			t.Fatalf("budget settle end_reason = %q, want %q", endReason, db.EndReasonBudget)
		}
	})
}

func TestTaskTimeoutClearConcurrentExtend(t *testing.T) {
	m, s, h, tok := newTimeoutTestHarness(t)

	task, err := m.CreateTaskWithOptions("clear-concurrent-extend", "verify extend cannot resurrect timeout", db.TaskCreateOptions{
		TimeoutSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	origDL, err := m.StampTaskFirstRun(task.ID)
	if err != nil || origDL <= 0 {
		t.Fatalf("StampTaskFirstRun: dl=%d err=%v", origDL, err)
	}
	s.engine.deadline.Store(task.ID, origDL)

	tx, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(&lockedID); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}

	delDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		delDone <- doDeleteTimeout(h, tok, task.ID)
	}()
	waitForPGLockWaiter(t, m.pg, "%SET timeout_seconds = 0%")

	// Launch extend while DELETE is blocked in PostgreSQL; extend passes the
	// early handler checks (TimeoutSeconds is still 600) and queues behind DELETE.
	extDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		extDone <- doExtendTimeout(h, tok, task.ID, `{"seconds":300}`)
	}()
	time.Sleep(50 * time.Millisecond)

	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		t.Fatal(err)
	}

	delRec := <-delDone
	extRec := <-extDone

	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE expected 200, got %d (%s)", delRec.Code, delRec.Body.String())
	}
	if extRec.Code != http.StatusConflict {
		t.Fatalf("concurrent extend expected 409, got %d (%s)", extRec.Code, extRec.Body.String())
	}

	var storedTimeout int
	var storedDeadline sql.NullTime
	if err := m.pg.QueryRow(`SELECT timeout_seconds, deadline_at FROM tasks WHERE id=$1`, task.ID).Scan(&storedTimeout, &storedDeadline); err != nil {
		t.Fatal(err)
	}
	if storedTimeout != 0 || storedDeadline.Valid {
		t.Fatalf("DB state after DELETE + concurrent extend = (%d, %v), want (0, NULL)", storedTimeout, storedDeadline)
	}
	if snap := task.lifecycleSnapshot(); snap.TimeoutSeconds != 0 || snap.DeadlineAt != 0 {
		t.Fatalf("live lifecycle kept timeout: %+v", snap)
	}
	if dl := s.engine.taskDeadline(task); dl != 0 {
		t.Fatalf("engine deadline = %d, want 0", dl)
	}
}

func TestTaskTimeoutClearConcurrentTerminalStatus(t *testing.T) {
	t.Run("db_terminal_commit_blocks_delete", func(t *testing.T) {
		m, s, h, tok := newTimeoutTestHarness(t)

		task, err := m.CreateTaskWithOptions("clear-concurrent-terminal-db", "verify terminal history preserved", db.TaskCreateOptions{
			TimeoutSeconds: 600,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

		origDL, err := m.StampTaskFirstRun(task.ID)
		if err != nil || origDL <= 0 {
			t.Fatalf("StampTaskFirstRun: dl=%d err=%v", origDL, err)
		}
		s.engine.deadline.Store(task.ID, origDL)

		tx, err := m.pg.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`UPDATE tasks SET status='done', completed_at=now() WHERE id=$1`, task.ID); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}

		delDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			delDone <- doDeleteTimeout(h, tok, task.ID)
		}()
		waitForPGLockWaiter(t, m.pg, "%SET timeout_seconds = 0%")

		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}

		delRec := <-delDone
		if delRec.Code != http.StatusConflict {
			t.Fatalf("DELETE after concurrent terminal commit = %d (%s), want 409", delRec.Code, delRec.Body.String())
		}

		var storedTimeout int
		var storedDeadline sql.NullTime
		if err := m.pg.QueryRow(`SELECT timeout_seconds, deadline_at FROM tasks WHERE id=$1`, task.ID).Scan(&storedTimeout, &storedDeadline); err != nil {
			t.Fatal(err)
		}
		if storedTimeout != 600 || !storedDeadline.Valid {
			t.Fatalf("terminal task timeout history wiped: timeout=%d deadline=%v", storedTimeout, storedDeadline)
		}
		if snap := task.lifecycleSnapshot(); snap.TimeoutSeconds != 600 || snap.DeadlineAt == 0 {
			t.Fatalf("live lifecycle timeout history wiped: %+v", snap)
		}
		if got := countRemovedActivities(t, task); got != 0 {
			t.Fatalf("removed activity count = %d, want 0", got)
		}
	})

	t.Run("manager_set_status_done_blocks_delete", func(t *testing.T) {
		m, s, h, tok := newTimeoutTestHarness(t)

		task, err := m.CreateTaskWithOptions("clear-concurrent-terminal-mgr", "verify manager status race", db.TaskCreateOptions{
			TimeoutSeconds: 600,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

		origDL, err := m.StampTaskFirstRun(task.ID)
		if err != nil || origDL <= 0 {
			t.Fatalf("StampTaskFirstRun: dl=%d err=%v", origDL, err)
		}
		s.engine.deadline.Store(task.ID, origDL)

		tx, err := m.pg.Begin()
		if err != nil {
			t.Fatal(err)
		}
		var lockedID int64
		if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(&lockedID); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}

		statusDone := make(chan error, 1)
		go func() {
			statusDone <- m.SetTaskStatus(task.ID, "done")
		}()
		waitForPGLockWaiter(t, m.pg, "%SET status = $1%")

		// DELETE passes the pre-lock check because status is still non-terminal,
		// then serializes behind SetTaskStatus on taskStateMu.
		delDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			delDone <- doDeleteTimeout(h, tok, task.ID)
		}()
		time.Sleep(50 * time.Millisecond)

		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Fatal(err)
		}

		if err := <-statusDone; err != nil {
			t.Fatalf("SetTaskStatus: %v", err)
		}
		delRec := <-delDone
		if delRec.Code != http.StatusConflict {
			t.Fatalf("DELETE after SetTaskStatus(done) = %d (%s), want 409", delRec.Code, delRec.Body.String())
		}

		var storedTimeout int
		var storedDeadline sql.NullTime
		if err := m.pg.QueryRow(`SELECT timeout_seconds, deadline_at FROM tasks WHERE id=$1`, task.ID).Scan(&storedTimeout, &storedDeadline); err != nil {
			t.Fatal(err)
		}
		if storedTimeout != 600 || !storedDeadline.Valid {
			t.Fatalf("terminal task timeout history wiped: timeout=%d deadline=%v", storedTimeout, storedDeadline)
		}
		if got := countRemovedActivities(t, task); got != 0 {
			t.Fatalf("removed activity count = %d, want 0", got)
		}
	})
}

func TestTaskTimeoutClearConcurrentDoubleDelete(t *testing.T) {
	m, s, h, tok := newTimeoutTestHarness(t)

	task, err := m.CreateTaskWithOptions("clear-double-delete", "verify single removal activity", db.TaskCreateOptions{
		TimeoutSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	origDL, err := m.StampTaskFirstRun(task.ID)
	if err != nil || origDL <= 0 {
		t.Fatalf("StampTaskFirstRun: dl=%d err=%v", origDL, err)
	}
	s.engine.deadline.Store(task.ID, origDL)

	tx, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(&lockedID); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}

	recs := make([]*httptest.ResponseRecorder, 2)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		recs[0] = doDeleteTimeout(h, tok, task.ID)
	}()
	waitForPGLockWaiter(t, m.pg, "%SET timeout_seconds = 0%")

	// Second DELETE enters while the first holds the row lock (TimeoutSeconds is still 600).
	wg.Add(1)
	go func() {
		defer wg.Done()
		recs[1] = doDeleteTimeout(h, tok, task.ID)
	}()
	time.Sleep(50 * time.Millisecond)

	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		t.Fatal(err)
	}
	wg.Wait()

	for i, rec := range recs {
		if rec.Code != http.StatusOK {
			t.Fatalf("DELETE #%d = %d (%s), want 200", i+1, rec.Code, rec.Body.String())
		}
	}
	if got := countRemovedActivities(t, task); got != 1 {
		t.Fatalf("removed activity count after concurrent double DELETE = %d, want 1", got)
	}
}
