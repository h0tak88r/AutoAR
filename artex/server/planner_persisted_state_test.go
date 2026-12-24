package server

import (
	"context"
	"errors"
	"iter"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// parkAtPersistedCheckpoint parks the first mirror that reaches the given
// persisted-state checkpoint phase ("before-read" or "after-read") until
// release is called, so race tests force the exact interleaving instead of
// sleeping and hoping the goroutine reached it.
func parkAtPersistedCheckpoint(e *Engine, phase string) (entered <-chan struct{}, release func()) {
	enteredCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var once atomic.Bool
	e.persistedStateCheckpoint = func(_ *Task, got string) {
		if got == phase && once.CompareAndSwap(false, true) {
			close(enteredCh)
			<-releaseCh
		}
	}
	return enteredCh, func() { close(releaseCh) }
}

func waitCheckpoint(t *testing.T, entered <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("mirror never reached %s", what)
	}
}

// A task paused (or queued, or finished) directly in the database, the
// emergency stop from #2035, must not keep getting planning rounds from a
// process whose in-memory lifecycle and engine pause barrier never saw the
// change. The planner gate has to consult the persisted task state, not only
// the in-memory copies. Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestPlannerRespectsPersistedTaskState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate string
	}{
		{"paused in db", `UPDATE tasks SET paused=true WHERE id=$1`},
		{"queued in db", `UPDATE tasks SET queued=true WHERE id=$1`},
		{"terminal in db", `UPDATE tasks SET status='done' WHERE id=$1`},
		{"paused status in db", `UPDATE tasks SET status='paused' WHERE id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, task, e := planningLoopFixture(t)
			// Persist the stop behind the running process's back: no engine
			// pause barrier, no lifecycle update.
			if _, err := m.pg.Exec(tc.mutate, mustTaskID(t, task.ID)); err != nil {
				t.Fatal(err)
			}
			if e.IsPaused(task.ID) || task.lifecycleSnapshot().Paused {
				t.Fatal("fixture premise broken: in-memory state already knows about the stop")
			}
			provider := &planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
				return planningText("No step generated."), "end_turn", nil
			}}
			p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
			p.SetNonStreaming(func() bool { return true })
			w, _ := fixtureWorker(t)
			e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
			e.Run(t.Context(), task)
			task.Notify()
			// Wait for the gate's observable effect, the mirrored lifecycle
			// state, instead of sleeping: zero provider calls after a fixed
			// sleep would also pass if the planner never ran at all.
			waitPlanning(t, 5*time.Second, func() bool {
				lifecycle := task.lifecycleSnapshot()
				switch tc.name {
				case "paused in db":
					return lifecycle.Paused && e.IsPaused(task.ID)
				case "queued in db":
					return lifecycle.Queued && e.IsPaused(task.ID)
				case "terminal in db":
					return lifecycle.Status == "done"
				case "paused status in db":
					return lifecycle.Status == "paused" && lifecycle.Paused && e.IsPaused(task.ID)
				}
				return false
			})
			if provider.calls.Load() != 0 {
				t.Fatalf("planner ran %d rounds for a task stopped in the database", provider.calls.Load())
			}
			e.StopTask(task.ID)
		})
	}
}

// Applying the persisted-state mirror must be serialized with admission
// and resume through Manager.taskStateMu, the lock every lifecycle write
// commits under, with the lifecycle generation compared on re-acquire.
// Without that, the gate can read a paused row, a resume can then clear
// the database, the lifecycle and the engine barrier, and the gate finally
// applies its stale observation and reinstates the pause in memory. Later
// gates return on the in-memory flags before ever re-reading the database,
// so a successful resume would leave the task stuck paused. The read
// itself runs outside the lock (see
// TestPlanningBlockedReadDoesNotHoldTaskStateMu).
func TestPlanningBlockedMirrorSerializedWithAdmission(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	// Hold the lifecycle write lock the way an in-flight admission does. The
	// gate may read persisted state, but must not apply the mirror until
	// the lock is released. The after-read checkpoint proves the gate read
	// the paused row; from there it can only be waiting on taskStateMu.
	entered, release := parkAtPersistedCheckpoint(e, "after-read")
	m.taskStateMu.Lock()
	done := make(chan bool, 1)
	go func() { done <- e.planningBlocked(t.Context(), task) }()
	waitCheckpoint(t, entered, "the after-read checkpoint")
	release()
	select {
	case <-done:
		m.taskStateMu.Unlock()
		t.Fatal("planningBlocked mirrored persisted state while taskStateMu was held")
	default:
	}
	m.taskStateMu.Unlock()
	if blocked := <-done; !blocked {
		t.Fatal("planningBlocked allowed planning for a task paused in the database")
	}
	if !e.IsPaused(task.ID) || !task.lifecycleSnapshot().Paused {
		t.Fatal("persisted pause was not mirrored into the engine barrier and lifecycle")
	}
	// A resume after the mirror must leave the task runnable: admission
	// clears the row and lifecycle, Resume clears the engine barrier, and
	// the next gate must not resurrect the pause.
	if err := m.ApplyTaskAdmission(task.ID, "running", "running", false, "", false, false, true); err != nil {
		t.Fatal(err)
	}
	e.Resume(task)
	if e.IsPaused(task.ID) || task.lifecycleSnapshot().Paused {
		t.Fatal("resume left the task paused in memory")
	}
	if e.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked still blocks after a successful resume")
	}
}

// Mirroring a persisted queue hold must carry queued_at with it. A running
// task has QueuedAt 0 in memory, and reconcileConcurrency falls back to
// creation time for a zero QueuedAt, so a task queued in the database would
// jump ahead of tasks that queued earlier.
func TestPlanningBlockedMirrorsQueuedAt(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	queuedAt := time.Date(2026, 12, 23, 10, 0, 0, 123456000, time.UTC)
	if _, err := m.pg.Exec(`UPDATE tasks SET queued=true, queued_at=$2 WHERE id=$1`, mustTaskID(t, task.ID), queuedAt); err != nil {
		t.Fatal(err)
	}
	if !e.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task queued in the database")
	}
	lifecycle := task.lifecycleSnapshot()
	if !lifecycle.Queued {
		t.Fatal("persisted queue hold was not mirrored into the lifecycle")
	}
	if lifecycle.QueuedAt != queuedAt.UnixNano() {
		t.Fatalf("mirrored QueuedAt = %d, want %d", lifecycle.QueuedAt, queuedAt.UnixNano())
	}
}

// Mirroring an out-of-band DB pause must run the same cleanup as an operator
// Pause: cancel the live execution context, kill local task processes and
// cancel the chat turn. Mirroring only the barrier and lifecycle flag left
// workers running and made a later operator Pause return "already paused"
// before any cleanup ran.
func TestPlanningBlockedMirrorPauseCancelsLiveExecution(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	execCtx := s.engine.execContextFor(t.Context(), task.ID)
	chatCtx, cancelChat := context.WithCancelCause(context.Background())
	defer cancelChat(context.Canceled)
	s.chatCancel[task.ID] = cancelChat
	s.chatTurn[task.ID] = 1
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if !s.engine.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task paused in the database")
	}
	if execCtx.Err() == nil {
		t.Fatal("mirrored DB pause did not cancel the live execution context")
	}
	if cleanups.Load() != 1 {
		t.Fatalf("mirrored DB pause ran local cleanup %d times, want 1", cleanups.Load())
	}
	if chatCtx.Err() == nil {
		t.Fatal("mirrored DB pause did not cancel the chat turn")
	}
	if !s.engine.IsPaused(task.ID) || !task.lifecycleSnapshot().Paused {
		t.Fatal("persisted pause was not mirrored into the engine barrier and lifecycle")
	}
}

// When the cleanup behind a mirrored DB pause fails, the failure must be
// recorded the way an operator Pause records it, so a later operator Pause
// retries the cleanup instead of returning "already paused".
func TestPlanningBlockedMirrorPauseCleanupFailureAllowsPauseRetry(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	survived := errors.New("fixture: local cleanup incomplete")
	s.engine.localCleanup = func(string, ExecPrivilege) error { return survived }
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if !s.engine.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task paused in the database")
	}
	if !task.localPauseIncomplete {
		t.Fatal("failed cleanup behind a mirrored DB pause was not recorded as incomplete")
	}
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	result, err := s.applyTaskControl(task, "pause")
	if err != nil || !result.Paused {
		t.Fatalf("operator Pause after mirrored pause with failed cleanup: result=%+v err=%v", result, err)
	}
	if cleanups.Load() != 1 {
		t.Fatalf("operator Pause retry ran local cleanup %d times, want 1", cleanups.Load())
	}
	if task.localPauseIncomplete {
		t.Fatal("successful Pause retry left the incomplete cleanup record in place")
	}
}

// Mirroring a DB-only queue hold on an already-running task must stop its
// workers before the freed scheduler slot can be reused: install the engine
// barrier so worker loops stop claiming, cancel the live execution context
// and run local cleanup, exactly like the in-process enqueue paths.
func TestPlanningBlockedMirrorQueueBarsLiveWorkers(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	var cleanups atomic.Int32
	e.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	execCtx := e.execContextFor(t.Context(), task.ID)
	if _, err := m.pg.Exec(`UPDATE tasks SET queued=true, queued_at=now() WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if !e.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task queued in the database")
	}
	if !task.lifecycleSnapshot().Queued {
		t.Fatal("persisted queue hold was not mirrored into the lifecycle")
	}
	if !e.IsPaused(task.ID) {
		t.Fatal("mirrored queue hold did not install the engine barrier, workers can keep claiming")
	}
	if execCtx.Err() == nil {
		t.Fatal("mirrored queue hold did not cancel the live execution context")
	}
	if cleanups.Load() != 1 {
		t.Fatalf("mirrored queue hold ran local cleanup %d times, want 1", cleanups.Load())
	}
	s := &Server{m: m, engine: e}
	if s.occupiesConcurrencySlot(task) {
		t.Fatal("mirrored queued task still occupies a concurrency slot")
	}
}

// Automatic dequeue must not overwrite a newer DB-only pause: admission
// writes paused=false, so it has to refuse when the persisted row is paused
// and this process never knew the task was paused.
func TestReconcileDequeueDoesNotOverwritePersistedPause(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if err := m.EnqueueTask(task.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	// A newer pause recorded only in the database, after the queue hold.
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	var paused, queued bool
	if err := m.pg.QueryRow(`SELECT paused, queued FROM tasks WHERE id=$1`, mustTaskID(t, task.ID)).Scan(&paused, &queued); err != nil {
		t.Fatal(err)
	}
	if !paused || !queued {
		t.Fatalf("automatic dequeue overwrote the persisted pause: paused=%v queued=%v, want both true", paused, queued)
	}
	if !task.lifecycleSnapshot().Queued {
		t.Fatal("task left the in-memory queue despite the persisted pause")
	}
	// The rejected dequeue must mirror the pause into memory. Without the
	// mirror the task is stranded: the planner gate returns on the local
	// queue flag without reading the row, Resume refuses a task memory
	// says is not paused, and Pause cannot adopt a row that is already
	// paused in the database.
	if !task.lifecycleSnapshot().Paused {
		t.Fatal("rejected dequeue did not mirror the persisted pause into the lifecycle")
	}
	result, err := s.applyTaskControl(task, "resume")
	if err != nil {
		t.Fatalf("operator Resume after mirrored dequeue pause: %v", err)
	}
	if result.Queued || result.Status != "running" {
		t.Fatalf("resume result = %+v, want running and not queued", result)
	}
	if err := m.pg.QueryRow(`SELECT paused, queued FROM tasks WHERE id=$1`, mustTaskID(t, task.ID)).Scan(&paused, &queued); err != nil {
		t.Fatal(err)
	}
	if paused || queued {
		t.Fatalf("persisted state after resume: paused=%v queued=%v, want both false", paused, queued)
	}
}

// A persisted status='paused' must be mirrored into the in-memory Status so
// operator Resume admission compares against the stored value and can clear
// it back to running.
func TestResumeClearsPersistedPausedStatus(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, 1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET status='paused' WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if !s.engine.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task with persisted status paused")
	}
	if got := task.lifecycleSnapshot().Status; got != "paused" {
		t.Fatalf("mirrored in-memory Status = %q, want %q", got, "paused")
	}
	result, err := s.applyTaskControl(task, "resume")
	if err != nil {
		t.Fatalf("operator Resume after mirrored status paused: %v", err)
	}
	if result.Queued || result.Status != "running" {
		t.Fatalf("resume result = %+v, want running and not queued", result)
	}
	var status string
	var paused bool
	if err := m.pg.QueryRow(`SELECT status, paused FROM tasks WHERE id=$1`, mustTaskID(t, task.ID)).Scan(&status, &paused); err != nil {
		t.Fatal(err)
	}
	if status != "running" || paused {
		t.Fatalf("persisted state after resume: status=%q paused=%v, want running and false", status, paused)
	}
	if s.engine.IsPaused(task.ID) || task.lifecycleSnapshot().Paused {
		t.Fatal("resume left the task paused in memory")
	}
}

// Waiting for taskStateMu must observe task-context cancellation: a planner
// goroutine blocked behind another task's lifecycle write must not stall
// StopTask teardown until the lock frees.
func TestPlanningBlockedLockWaitObservesCancellation(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	// Park after the persisted read, so cancellation lands exactly on the
	// taskStateMu wait and not on the read before it.
	entered, release := parkAtPersistedCheckpoint(e, "after-read")
	m.taskStateMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() { done <- e.planningBlocked(ctx, task) }()
	waitCheckpoint(t, entered, "the after-read checkpoint")
	release()
	cancel()
	select {
	case blocked := <-done:
		if !blocked {
			m.taskStateMu.Unlock()
			t.Fatal("planningBlocked allowed planning after its context was cancelled")
		}
	case <-time.After(2 * time.Second):
		m.taskStateMu.Unlock()
		<-done
		t.Fatal("planningBlocked stayed blocked on taskStateMu after context cancellation")
	}
	m.taskStateMu.Unlock()
	// The abandoned acquisition must release the lock once it lands, not
	// leak it: the next lifecycle write has to be able to proceed.
	acquired := make(chan struct{})
	go func() {
		m.taskStateMu.Lock()
		close(acquired)
		m.taskStateMu.Unlock()
	}()
	select {
	case <-acquired:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled taskStateMu acquisition leaked the lock")
	}
}

// The persisted-state read must not run under the Manager-wide
// taskStateMu: database lock or query contention for one task would block
// every unrelated task's Pause and admission commits behind it. The gate
// reads outside the lock, then re-acquires it and compares the lifecycle
// generation before applying, so a stale observation is discarded.
func TestPlanningBlockedReadDoesNotHoldTaskStateMu(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	// Block the gate's SELECT behind a table lock, the way database
	// contention would, and check the lifecycle write lock stays free
	// while the read is stuck.
	tx, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`LOCK TABLE tasks IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	// Park the gate at the point where the read is about to run. If the
	// read ran under taskStateMu, the lock would already be held here.
	entered, release := parkAtPersistedCheckpoint(e, "before-read")
	done := make(chan bool, 1)
	go func() { done <- e.planningBlocked(t.Context(), task) }()
	waitCheckpoint(t, entered, "the before-read checkpoint")
	if !m.taskStateMu.TryLock() {
		release()
		tx.Rollback()
		<-done
		t.Fatal("planningBlocked held taskStateMu across the persisted-state read")
	}
	m.taskStateMu.Unlock()
	release()
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if blocked := <-done; !blocked {
		t.Fatal("planningBlocked allowed planning for a task paused in the database")
	}
	if !task.lifecycleSnapshot().Paused || !e.IsPaused(task.ID) {
		t.Fatal("persisted pause was not mirrored after the read unblocked")
	}
}

// A mirrored status='paused' stop is lifted only by explicit operator
// Resume. Automatic revival (the orchestration goal tool, goal edits, chat
// goal adds) must not turn it back into running or queued: on the base the
// admission UPDATE never matched the paused status, and mirroring it must
// not widen what those callers may clear. The goal update itself is
// written before revival is attempted, so refusing admission here does not
// disable ordinary goal updates.
func TestAutomaticRevivalDoesNotClearPersistedPausedStatus(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, 1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET status='paused' WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if !s.engine.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task with persisted status paused")
	}
	s.reviveTaskFromAgent(task)
	s.reviveTask(task)
	var status string
	var paused, queued bool
	if err := m.pg.QueryRow(`SELECT status, paused, queued FROM tasks WHERE id=$1`, mustTaskID(t, task.ID)).Scan(&status, &paused, &queued); err != nil {
		t.Fatal(err)
	}
	if status != "paused" || queued {
		t.Fatalf("automatic revival cleared the persisted paused status: status=%q paused=%v queued=%v", status, paused, queued)
	}
	if !task.lifecycleSnapshot().Paused || !s.engine.IsPaused(task.ID) {
		t.Fatal("automatic revival lifted the mirrored pause in memory")
	}
	result, err := s.applyTaskControl(task, "resume")
	if err != nil {
		t.Fatalf("operator Resume after automatic revival attempts: %v", err)
	}
	if result.Queued || result.Status != "running" {
		t.Fatalf("resume result = %+v, want running and not queued", result)
	}
}

// A queued task paused only in the database must be resumable by the
// operator even before a dequeue attempt mirrors the pause: Resume
// reconciles the persisted hold first instead of refusing a task memory
// says is merely queued.
func TestResumeMirrorsQueuedPersistedPause(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, 1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if err := m.EnqueueTask(task.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	result, err := s.applyTaskControl(task, "resume")
	if err != nil {
		t.Fatalf("operator Resume of queued task paused in the database: %v", err)
	}
	if result.Queued || result.Status != "running" {
		t.Fatalf("resume result = %+v, want running and not queued", result)
	}
	var paused, queued bool
	if err := m.pg.QueryRow(`SELECT paused, queued FROM tasks WHERE id=$1`, mustTaskID(t, task.ID)).Scan(&paused, &queued); err != nil {
		t.Fatal(err)
	}
	if paused || queued {
		t.Fatalf("persisted state after resume: paused=%v queued=%v, want both false", paused, queued)
	}
}

// blockingProvider parks the worker inside its LLM call until the run
// context ends, so a mirrored stop lands mid-execution.
type blockingProvider struct {
	entered chan struct{}
}

func (p *blockingProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	select {
	case p.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}
func (p *blockingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) { y(llm.StreamEvent{}, context.Canceled) }
}

// Mirrored-stop cleanup cancels live execution with the persisted_stop
// cause. That cause must classify as a task pause so the interrupted
// intent rolls back to open and is re-claimed after Resume or dequeue,
// instead of settling blocked, done or exhausted where the frontier never
// selects it again. Covers both a mirrored pause and a mirrored queue
// hold, which share the cleanup cause.
func TestMirroredStopReturnsIntentToFrontier(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate string
	}{
		{"mirrored pause", `UPDATE tasks SET paused=true WHERE id=$1`},
		{"mirrored queue hold", `UPDATE tasks SET queued=true, queued_at=now() WHERE id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, task, e := planningLoopFixture(t)
			intentID, err := task.Store.AddIntent(map[string]any{"summary": "Probe the fixture"}, 5, nil, "planner")
			if err != nil {
				t.Fatal(err)
			}
			token, err := task.Store.ClaimIntentToken(intentID, "work#1")
			if err != nil || token == "" {
				t.Fatalf("claim: token=%q err=%v", token, err)
			}
			intent, err := task.Store.GetNode(intentID)
			if err != nil || intent == nil {
				t.Fatalf("intent=%v err=%v", intent, err)
			}
			provider := &blockingProvider{entered: make(chan struct{}, 1)}
			worker := agent.NewWorker(provider, "fixture-worker", t.TempDir(), nil, 100000, 4)
			worker.SetNonStreaming(func() bool { return true })
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				e.runIntent(t.Context(), task, "work#1", worker, intent, token, time.Now(), "", "")
			}()
			select {
			case <-provider.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("worker never reached its LLM call")
			}
			if _, err := m.pg.Exec(tc.mutate, mustTaskID(t, task.ID)); err != nil {
				t.Fatal(err)
			}
			if !e.planningBlocked(t.Context(), task) {
				t.Fatal("planningBlocked allowed planning for a task stopped in the database")
			}
			select {
			case <-finished:
			case <-time.After(10 * time.Second):
				t.Fatal("runIntent did not settle after the mirrored stop")
			}
			intent, err = task.Store.GetNode(intentID)
			if err != nil || intent == nil {
				t.Fatalf("intent=%v err=%v", intent, err)
			}
			if intent.State != "open" {
				t.Fatalf("intent state after mirrored stop = %q, want open so Resume or dequeue re-claims it", intent.State)
			}
		})
	}
	if !taskExecutionPaused(agent.AbortPersistedStop) {
		t.Fatal("persisted_stop must classify as a task pause for intent settlement")
	}
}

// A delayed mirrored-pause cleanup must not cancel a chat turn accepted
// after Resume moved the task into the FIFO queue. Resume admission ran
// its own Engine cleanup and superseded the cleanup token, so the delayed
// callback no longer owns the stop and must not cancel whatever turn is
// registered now.
func TestCleanupMirroredStopAfterResumeToQueueKeepsChat(t *testing.T) {
	_, s, task := newSandboxPauseTestTask(t)
	token := task.installMirroredStopCleanup()
	// Resume admission discharges the obligation and queues the task.
	task.supersedeMirroredStopCleanup()
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Status = "running"
		state.Paused = false
		state.Queued = true
	})
	chatCtx, cancelChat := context.WithCancelCause(context.Background())
	defer cancelChat(context.Canceled)
	s.chatCancel[task.ID] = cancelChat
	s.chatTurn[task.ID] = 2
	// The delayed cleanup carries the turn the pause covered (1); the
	// registered turn (2) was accepted after the Resume.
	s.cleanupMirroredStop(context.Background(), task, true, 1, token)
	if chatCtx.Err() != nil {
		t.Fatal("delayed mirrored-pause cleanup cancelled the chat turn accepted after Resume")
	}
}

// The chat cancellation identifies the turn the pause covered: the same
// turn is cancelled while the task is still paused, and a newer turn
// registered after the mirror is left alone even when a newer pause has
// set Paused=true again in the meantime.
func TestCleanupMirroredStopCancelsOnlyCoveredChatTurn(t *testing.T) {
	_, s, task := newSandboxPauseTestTask(t)
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Status = "running"
		state.Paused = true
		state.Queued = false
	})
	coveredCtx, cancelCovered := context.WithCancelCause(context.Background())
	defer cancelCovered(context.Canceled)
	s.chatCancel[task.ID] = cancelCovered
	s.chatTurn[task.ID] = 1
	s.cleanupMirroredStop(context.Background(), task, true, 1, task.installMirroredStopCleanup())
	if coveredCtx.Err() == nil {
		t.Fatal("mirrored-pause cleanup did not cancel the chat turn the pause covered")
	}

	newerCtx, cancelNewer := context.WithCancelCause(context.Background())
	defer cancelNewer(context.Canceled)
	s.chatCancel[task.ID] = cancelNewer
	s.chatTurn[task.ID] = 2
	s.cleanupMirroredStop(context.Background(), task, true, 1, task.installMirroredStopCleanup())
	if newerCtx.Err() != nil {
		t.Fatal("delayed mirrored-pause cleanup cancelled a chat turn registered after the mirror")
	}
}

// The mirrored-stop cleanup lock wait must observe task-context
// cancellation: StopTask cancels the planner context and then waits for
// the planner goroutine, so waiting behind another task's admission work
// under concMu would stall teardown. Cleanup itself is not abandoned on
// cancellation: the covered chat turn and live execution are still
// cancelled.
func TestCleanupMirroredStopLockWaitObservesCancellation(t *testing.T) {
	_, s, task := newSandboxPauseTestTask(t)
	if err := s.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { state.Paused = true })
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	execCtx := s.engine.execContextFor(t.Context(), task.ID)
	chatCtx, cancelChat := context.WithCancelCause(context.Background())
	defer cancelChat(context.Canceled)
	s.chatCancel[task.ID] = cancelChat
	s.chatTurn[task.ID] = 1

	s.concMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	waiting := make(chan struct{})
	s.mirroredStopCleanupWaitCheckpoint = func() { close(waiting) }
	go func() {
		defer close(done)
		s.cleanupMirroredStop(ctx, task, true, 1, task.installMirroredStopCleanup())
	}()
	// Cancel at the exact concMu wait, as StopTask would, instead of
	// sleeping and hoping the cleanup reached it.
	select {
	case <-waiting:
	case <-time.After(5 * time.Second):
		s.concMu.Unlock()
		t.Fatal("cleanup never reached the concMu wait")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		s.concMu.Unlock()
		<-done
		t.Fatal("cleanupMirroredStop stayed blocked on concMu after context cancellation")
	}
	s.concMu.Unlock()
	if execCtx.Err() == nil {
		t.Fatal("cancelled cleanup wait abandoned live execution cancellation")
	}
	if chatCtx.Err() == nil {
		t.Fatal("cancelled cleanup wait abandoned the covered chat turn cancellation")
	}
	if cleanups.Load() != 1 {
		t.Fatalf("cancelled cleanup wait ran local cleanup %d times, want 1", cleanups.Load())
	}
	// The abandoned acquisition must release concMu once it lands, not
	// leak it: the next admission has to be able to proceed.
	acquired := make(chan struct{})
	go func() {
		s.concMu.Lock()
		close(acquired)
		s.concMu.Unlock()
	}()
	select {
	case <-acquired:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled concMu acquisition leaked the lock")
	}
}

// A lifecycle commit that lands between the gate's persisted read and its
// mirror apply must discard the stale observation: the generation compare
// on re-acquiring taskStateMu retries the read instead of reinstalling a
// pause a resume already lifted.
func TestPlanningBlockedDiscardsStaleReadAfterLifecycleCommit(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	// Park the gate after it reads the paused row and before the
	// generation check, so the stale observation is established, not
	// slept into. Commit the resume the way admission does (row and
	// lifecycle under taskStateMu) before releasing the gate.
	entered, release := parkAtPersistedCheckpoint(e, "after-read")
	done := make(chan bool, 1)
	go func() { done <- e.planningBlocked(t.Context(), task) }()
	waitCheckpoint(t, entered, "the after-read checkpoint")
	m.taskStateMu.Lock()
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=false WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		m.taskStateMu.Unlock()
		release()
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { state.Paused = false })
	m.taskStateMu.Unlock()
	release()
	if blocked := <-done; blocked {
		t.Fatal("planningBlocked applied a stale paused observation after a resume committed")
	}
	if task.lifecycleSnapshot().Paused || e.IsPaused(task.ID) {
		t.Fatal("stale read reinstalled the pause in memory")
	}
}

// A rejected Resume can be the first path to observe a database-only queue
// hold: its preflight mirrors Queued and installs the engine barrier, so it
// must also run the worker cleanup. Otherwise later planner gates return
// on the mirrored flag and never schedule the skipped cleanup, leaving
// already-running workers active behind the barrier.
func TestResumeFirstObserverMirrorsQueueHoldCleanup(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, 1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	execCtx := s.engine.execContextFor(t.Context(), task.ID)
	if _, err := m.pg.Exec(`UPDATE tasks SET queued=true, queued_at=now() WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	// The task is queued, not paused, so Resume itself is rejected. The
	// mirror and its cleanup must still have run.
	if _, err := s.applyTaskControl(task, "resume"); err == nil {
		t.Fatal("Resume of a merely queued task succeeded, want rejection")
	}
	if !task.lifecycleSnapshot().Queued {
		t.Fatal("rejected Resume did not mirror the persisted queue hold")
	}
	if !s.engine.IsPaused(task.ID) {
		t.Fatal("mirrored queue hold did not install the engine barrier")
	}
	if execCtx.Err() == nil {
		t.Fatal("mirrored queue hold did not cancel the live execution context")
	}
	if cleanups.Load() != 1 {
		t.Fatalf("mirrored queue hold ran local cleanup %d times, want 1", cleanups.Load())
	}
}

// Mirroring a persisted stop frees the concurrency slot at once (Paused or
// Queued in the lifecycle), but the worker cleanup still waits for concMu.
// Until that cleanup runs, the task must keep occupying its slot, or
// reconcileConcurrency can admit a successor while the predecessor's
// workers are still active.
func TestMirroredStopPendingCleanupOccupiesSlot(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	// Hold the scheduler lock so the mirrored-stop cleanup cannot run yet,
	// the window in which a successor could be admitted.
	s.concMu.Lock()
	done := make(chan bool, 1)
	go func() { done <- s.engine.planningBlocked(t.Context(), task) }()
	waitPlanning(t, 5*time.Second, func() bool {
		return task.lifecycleSnapshot().Paused && s.engine.IsPaused(task.ID)
	})
	occupies := s.occupiesConcurrencySlot(task)
	s.concMu.Unlock()
	if blocked := <-done; !blocked {
		t.Fatal("planningBlocked allowed planning for a task paused in the database")
	}
	if !occupies {
		t.Fatal("task with mirrored-stop cleanup still pending does not occupy its concurrency slot")
	}
	if s.occupiesConcurrencySlot(task) {
		t.Fatal("task still occupies a concurrency slot after mirrored-stop cleanup ran")
	}
}

// Delayed mirrored-stop cleanup must not kill processes of a successor run:
// when Resume admission (which runs its own Engine cleanup and supersedes
// the cleanup token) lands between the mirror and the delayed callback,
// the stale callback is scoped out, the same way the chat-turn identity
// check scopes the chat cancellation.
func TestDelayedMirroredCleanupSkipsSuccessorRun(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	mirrored, err := s.engine.mirrorPersistedTaskState(t.Context(), task)
	if err != nil || !mirrored.applied || !mirrored.pause {
		t.Fatalf("mirror = %+v, err = %v, want applied pause", mirrored, err)
	}
	// The operator Resume commits before the delayed cleanup runs:
	// admission discharges the obligation and supersedes the token, the
	// task lands in the FIFO queue and a successor chat turn starts
	// processes.
	task.supersedeMirroredStopCleanup()
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Paused = false
		state.Queued = true
	})
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	s.cleanupMirroredStop(t.Context(), task, mirrored.pause, mirrored.chatTurn, mirrored.token)
	if cleanups.Load() != 0 {
		t.Fatalf("delayed mirrored cleanup killed successor processes %d times, want 0", cleanups.Load())
	}
}

// Publishing a mirrored stop must never expose a state where the engine
// barrier or the lifecycle already reads stopped (slot free) while the
// pending-cleanup marker is not yet stored: a scheduler reader in that
// window frees the slot and admits a successor over the predecessor's
// still-live workers. The publish checkpoint parks the mirror between the
// marker store and the barrier store, so the publication order itself is
// pinned, not slept into.
func TestMirroredStopPublicationKeepsSlotOccupied(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	s.engine.mirroredStopPublishCheckpoint = func(*Task) {
		close(entered)
		<-release
	}
	done := make(chan bool, 1)
	go func() { done <- s.engine.planningBlocked(t.Context(), task) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("mirror never reached the publish checkpoint")
	}
	markerOwed := task.mirroredStopCleanupOwed()
	barrierInstalled := s.engine.IsPaused(task.ID)
	occupies := s.occupiesConcurrencySlot(task)
	close(release)
	if blocked := <-done; !blocked {
		t.Fatal("planningBlocked allowed planning for a task paused in the database")
	}
	if !markerOwed || barrierInstalled {
		t.Fatalf("mid-publication state markerOwed=%v barrierInstalled=%v, want marker stored before the barrier", markerOwed, barrierInstalled)
	}
	if !occupies {
		t.Fatal("mid-publication mirrored stop freed the concurrency slot before cleanup was marked pending")
	}
	if s.occupiesConcurrencySlot(task) {
		t.Fatal("task still occupies a concurrency slot after mirrored-stop cleanup ran")
	}
}

// The mirror-side checkpoint above parks publication between the marker
// and barrier stores, so it cannot catch a reader that snapshot the
// running lifecycle before publication, then observed only the engine
// barrier after it: that reader frees the slot while cleanup is still
// pending if it loads the marker before the barrier. Park the
// reader itself after its lifecycle, barrier and readiness snapshot, publish
// the whole mirrored stop (cleanup held behind concMu), then let the reader
// finish. Its final marker load must see the pending cleanup and keep the
// slot occupied.
func TestOccupiesSlotReaderSnapshotBeforeMirrorPublication(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once atomic.Bool
	s.occupiesSlotCheckpoint = func(*Task) {
		if once.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	}
	// Hold the scheduler lock so the mirrored-stop cleanup cannot run (and
	// clear the marker) before the parked reader finishes.
	s.concMu.Lock()
	unlocked := false
	unlock := func() {
		if !unlocked {
			unlocked = true
			s.concMu.Unlock()
		}
	}
	defer unlock()
	readerDone := make(chan bool, 1)
	go func() { readerDone <- s.occupiesConcurrencySlot(task) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("slot reader never reached its snapshot checkpoint")
	}
	mirrorDone := make(chan bool, 1)
	go func() { mirrorDone <- s.engine.planningBlocked(t.Context(), task) }()
	waitPlanning(t, 5*time.Second, func() bool {
		return task.lifecycleSnapshot().Paused && s.engine.IsPaused(task.ID) &&
			task.mirroredStopCleanupOwed()
	})
	close(release)
	occupies := <-readerDone
	unlock()
	if blocked := <-mirrorDone; !blocked {
		t.Fatal("planningBlocked allowed planning for a task paused in the database")
	}
	if !occupies {
		t.Fatal("slot reader that snapshot before mirror publication freed the slot before cleanup ran")
	}
	if s.occupiesConcurrencySlot(task) {
		t.Fatal("task still occupies a concurrency slot after mirrored-stop cleanup ran")
	}
}

// A name or pin update commits a lifecycle generation but discharges no
// cleanup and starts no successor run. Delayed mirrored-stop cleanup
// waiting behind it must still run: discarding it leaves predecessor
// workers live, and operator Pause then refuses with "already paused".
func TestMirroredCleanupSurvivesMetadataUpdate(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	mirrored, err := s.engine.mirrorPersistedTaskState(t.Context(), task)
	if err != nil || !mirrored.applied || !mirrored.pause {
		t.Fatalf("mirror = %+v, err = %v, want applied pause", mirrored, err)
	}
	name := "renamed while cleanup pending"
	if _, err := m.UpdateTaskMetadata(task.ID, db.TaskPatch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	execCtx := s.engine.execContextFor(t.Context(), task.ID)
	s.cleanupMirroredStop(t.Context(), task, mirrored.pause, mirrored.chatTurn, mirrored.token)
	if cleanups.Load() != 1 {
		t.Fatalf("mirrored cleanup after a metadata update ran %d times, want 1", cleanups.Load())
	}
	if execCtx.Err() == nil {
		t.Fatal("mirrored cleanup after a metadata update did not cancel live execution")
	}
}

// Same as above for the engine-only fallback (no Server hook): a metadata
// update must not scope the pending cleanup out.
func TestMirroredCleanupSurvivesMetadataUpdateEngineFallback(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	mirrored, err := e.mirrorPersistedTaskState(t.Context(), task)
	if err != nil || !mirrored.applied || !mirrored.pause {
		t.Fatalf("mirror = %+v, err = %v, want applied pause", mirrored, err)
	}
	name := "renamed while cleanup pending"
	if _, err := m.UpdateTaskMetadata(task.ID, db.TaskPatch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	var cleanups atomic.Int32
	e.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	e.cleanupMirroredStop(t.Context(), task, mirrored.pause, mirrored.chatTurn, mirrored.token)
	if cleanups.Load() != 1 {
		t.Fatalf("engine fallback cleanup after a metadata update ran %d times, want 1", cleanups.Load())
	}
}

// Clearing the pending marker on a task that remains queued must not
// immediately relaunch reconciliation: when admission keeps being rejected
// (here an unresolved archive fence), reconcile retries the same admission,
// the rejection re-mirrors the stop, cleanup clears the marker and triggers
// reconcile again, a tight loop. The scheduler tick drives the retry, one
// attempt per tick.
func TestMirroredQueueCleanupDoesNotRetryRejectedAdmission(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if err := m.EnqueueTask(task.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	// An unresolved archive fence: admission refuses the task until the
	// archive is recovered, however often reconcile retries it. Inserted
	// directly because QueueTaskArchive requires a paused task.
	var archiveID int64
	if err := m.pg.QueryRow(`INSERT INTO task_archives(task_id, state) VALUES($1,$2) RETURNING id`,
		mustTaskID(t, task.ID), db.Archiving).Scan(&archiveID); err != nil {
		t.Fatal(err)
	}
	// Whatever the outcome, resolve the fence so no reconcile loop outlives
	// the test.
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, archiveID, db.ArchiveReady)
	})
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	s.mirrorPersistedStop(task)
	if cleanups.Load() != 1 {
		t.Fatalf("mirrored queue cleanup ran %d times, want 1", cleanups.Load())
	}
	// Give any self-triggered reconcile loop time to spin. One cleanup, no
	// immediate retry: the next attempt belongs to the scheduler tick.
	time.Sleep(500 * time.Millisecond)
	if cleanups.Load() != 1 {
		t.Fatalf("mirrored queue cleanup relaunched reconciliation into a retry loop: %d cleanups, want 1", cleanups.Load())
	}
	// One tick, one retry, still no loop.
	s.reconcileConcurrency()
	time.Sleep(300 * time.Millisecond)
	if cleanups.Load() != 2 {
		t.Fatalf("after one scheduler tick cleanups = %d, want 2 (one bounded retry)", cleanups.Load())
	}
}

// FIFO must not promote the held task itself before its predecessor cleanup
// discharges. The pending marker only reduces free slots; with limiting
// disabled (or another slot free) dequeue would lift the barrier without
// Engine cleanup, and the delayed cleanup would then discard its
// obligation. The held task is ineligible until cleanup runs.
func TestReconcileDoesNotPromoteTaskWithPendingMirroredCleanup(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, 1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET queued=true, queued_at=now() WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	mirrored, err := s.engine.mirrorPersistedTaskState(t.Context(), task)
	if err != nil || !mirrored.applied || !mirrored.persisted.Queued {
		t.Fatalf("mirror = %+v, err = %v, want applied queue hold", mirrored, err)
	}
	s.reconcileConcurrency()
	if !task.lifecycleSnapshot().Queued {
		t.Fatal("FIFO promoted the held task before its predecessor cleanup discharged")
	}
	if !s.engine.IsPaused(task.ID) {
		t.Fatal("FIFO lifted the mirrored queue barrier before predecessor cleanup")
	}
	var queued bool
	if err := m.pg.QueryRow(`SELECT queued FROM tasks WHERE id=$1`, mustTaskID(t, task.ID)).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if !queued {
		t.Fatal("FIFO dequeued the held task in the database before predecessor cleanup")
	}
	// Once cleanup discharges, the next reconcile promotes it normally.
	s.cleanupMirroredStop(t.Context(), task, mirrored.pause, mirrored.chatTurn, mirrored.token)
	s.reconcileConcurrency()
	if task.lifecycleSnapshot().Queued {
		t.Fatal("task stayed queued after mirrored cleanup discharged and reconcile ran")
	}
}

// A delayed queue-stop callback must not kill processes of a later
// admission. Operator Pause discharges the mirrored hold's cleanup first
// and clears the marker; Resume then re-queues the task and a new chat
// turn starts. The old callback, seeing a zero marker and Queued=true,
// must not proceed with a task-wide kill: it no longer owns the stop.
func TestDelayedMirroredCleanupAfterPauseAndRequeueKeepsSuccessor(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, 1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET queued=true, queued_at=now() WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	mirrored, err := s.engine.mirrorPersistedTaskState(t.Context(), task)
	if err != nil || !mirrored.applied || !mirrored.persisted.Queued {
		t.Fatalf("mirror = %+v, err = %v, want applied queue hold", mirrored, err)
	}
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	// Operator Pause discharges the pending cleanup itself.
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatalf("operator Pause of mirrored queue hold: %v", err)
	}
	if cleanups.Load() != 1 {
		t.Fatalf("operator Pause ran cleanup %d times, want 1", cleanups.Load())
	}
	// Resume re-queues the task and a new chat turn starts processes.
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Paused = false
		state.Queued = true
	})
	chatCtx, cancelChat := context.WithCancelCause(context.Background())
	defer cancelChat(context.Canceled)
	s.chatCancel[task.ID] = cancelChat
	s.chatTurn[task.ID] = 2
	// The delayed callback for the original queue hold arrives now.
	s.cleanupMirroredStop(t.Context(), task, mirrored.pause, mirrored.chatTurn, mirrored.token)
	if cleanups.Load() != 1 {
		t.Fatalf("delayed queue-stop callback killed successor processes: %d cleanups, want 1", cleanups.Load())
	}
	if chatCtx.Err() != nil {
		t.Fatal("delayed queue-stop callback cancelled the successor chat turn")
	}
}

// Mirroring a terminal-only database update must preserve a cleanup path
// for still-live work: install the engine barrier, cancel live execution
// and the covered chat turn, and run local cleanup, instead of publishing
// the terminal status alone while the scheduler stops counting the task.
func TestPlanningBlockedMirrorTerminalCleansUpLiveWork(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	execCtx := s.engine.execContextFor(t.Context(), task.ID)
	chatCtx, cancelChat := context.WithCancelCause(context.Background())
	defer cancelChat(context.Canceled)
	s.chatCancel[task.ID] = cancelChat
	s.chatTurn[task.ID] = 1
	if _, err := m.pg.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if !s.engine.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task terminal in the database")
	}
	if task.lifecycleSnapshot().Status != "done" {
		t.Fatal("persisted terminal status was not mirrored")
	}
	if !s.engine.IsPaused(task.ID) {
		t.Fatal("mirrored terminal state did not install the engine barrier")
	}
	if execCtx.Err() == nil {
		t.Fatal("mirrored terminal state did not cancel the live execution context")
	}
	if cleanups.Load() != 1 {
		t.Fatalf("mirrored terminal state ran local cleanup %d times, want 1", cleanups.Load())
	}
	if chatCtx.Err() == nil {
		t.Fatal("mirrored terminal state did not cancel the covered chat turn")
	}
	if s.occupiesConcurrencySlot(task) {
		t.Fatal("mirrored terminal task still occupies a concurrency slot after cleanup")
	}
}

// When cleanup behind a mirrored terminal state fails, the failure is
// recorded so operator Pause can retry it, even though the task is locally
// terminal.
func TestPlanningBlockedMirrorTerminalCleanupFailureAllowsPauseRetry(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	survived := errors.New("fixture: local cleanup incomplete")
	s.engine.localCleanup = func(string, ExecPrivilege) error { return survived }
	if _, err := m.pg.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if !s.engine.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task terminal in the database")
	}
	if !task.localPauseIncomplete {
		t.Fatal("failed cleanup behind a mirrored terminal state was not recorded as incomplete")
	}
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	result, err := s.applyTaskControl(task, "pause")
	if err != nil || result.Status != "done" {
		t.Fatalf("operator Pause retry on mirrored terminal task: result=%+v err=%v", result, err)
	}
	if cleanups.Load() != 1 {
		t.Fatalf("operator Pause retry ran local cleanup %d times, want 1", cleanups.Load())
	}
	if task.localPauseIncomplete {
		t.Fatal("successful Pause retry left the incomplete cleanup record in place")
	}
}
