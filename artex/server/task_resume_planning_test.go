package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// planningRows counts the task's planner_progress rows.
func planningRows(t *testing.T, g *gateServer, task *Task) int {
	t.Helper()
	var n int
	if err := g.m.pg.QueryRow(`SELECT count(*) FROM planner_progress WHERE exploration_id=$1`, task.ExpID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// seedNeedsAttention stores the planner state that waits for new input or an
// operator: needs_attention, with no next check.
func seedNeedsAttention(t *testing.T, g *gateServer, task *Task) {
	t.Helper()
	ctx := t.Context()
	snap, err := task.Store.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SavePlanningProgress(ctx, snap, "needs_attention", "provider refused the request", nil); err != nil {
		t.Fatal(err)
	}
	if n := planningRows(t, g, task); n != 1 {
		t.Fatalf("seeded planner_progress rows=%d, want 1", n)
	}
}

// resume_planning on a running task clears its planner recovery state and
// leaves it running, unpaused. Needs PostgreSQL (ARTEX_PG_DSN); skipped
// without it.
func TestResumePlanningRunningTask(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	seedNeedsAttention(t, g, task)

	code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/control", `{"action":"resume_planning"}`)
	if code != 200 || body["status"] != "running" || body["paused"] != false || body["queued"] != false {
		t.Fatalf("resume_planning: %d %v, want 200 with status running", code, body)
	}
	if n := planningRows(t, g, task); n != 0 {
		t.Fatalf("planner_progress rows=%d after resume_planning, want 0", n)
	}
	if lifecycle := task.lifecycleSnapshot(); lifecycle.Paused || lifecycle.Status != "running" {
		t.Fatalf("lifecycle=%+v, want running and unpaused", lifecycle)
	}
}

// resume_planning on a paused task is the full resume: the pause is lifted,
// the recovery state cleared, and the result is the one resume returns.
// Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestResumePlanningPausedTaskTakesFullResume(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	path := "/api/tasks/" + task.ID + "/control"
	pause := func() {
		t.Helper()
		if code, body := g.do(t, "POST", path, `{"action":"pause"}`); code != 200 || body["paused"] != true {
			t.Fatalf("pause: %d %v", code, body)
		}
	}

	pause()
	seedNeedsAttention(t, g, task)
	code, viaPlanning := g.do(t, "POST", path, `{"action":"resume_planning"}`)
	if code != 200 {
		t.Fatalf("resume_planning on a paused task: %d %v, want 200", code, viaPlanning)
	}
	if n := planningRows(t, g, task); n != 0 {
		t.Fatalf("planner_progress rows=%d after resume_planning, want 0", n)
	}
	if task.lifecycleSnapshot().Paused || g.s.engine.IsPaused(task.ID) {
		t.Fatalf("task still paused after resume_planning: %+v", task.lifecycleSnapshot())
	}

	pause()
	code, viaResume := g.do(t, "POST", path, `{"action":"resume"}`)
	if code != 200 || viaPlanning["status"] != viaResume["status"] || viaPlanning["queued"] != viaResume["queued"] ||
		viaPlanning["paused"] != viaResume["paused"] {
		t.Fatalf("resume_planning=%v, resume=%d %v; want the same result", viaPlanning, code, viaResume)
	}
}

// resume_planning on a queued task clears its planner recovery state but
// keeps the Engine pause, the admission barrier: the task stays queued and
// paused until it is dequeued. Admission then lifts the pause and starts the
// planner. Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestResumePlanningQueuedTaskKeepsAdmissionBarrier(t *testing.T) {
	g := newGateServer(t)
	defer restoreConcurrencySetting(t, g.m)()
	// Keep task queued until resume_planning runs: with an LLM configured the
	// holder fills the single slot, and without one the limit alone stops
	// reconcileConcurrency from dequeuing it. Holding concMu during setup keeps
	// the reconcile that New starts in the background from parking the new task
	// first, which would pin its queue mode to bootstrap; bootstrap admission
	// never starts the engine here because the server context is cancelled.
	if err := g.m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	holder := g.newTask(t, db.TaskCreateOptions{})
	t.Cleanup(func() { g.s.engine.StopTask(holder.ID) })
	if err := g.m.SetTaskStatus(holder.ID, "running"); err != nil {
		t.Fatal(err)
	}
	g.s.engine.started.Store(holder.ID, true)
	task := func() *Task {
		g.s.concMu.Lock()
		defer g.s.concMu.Unlock()
		task := g.newTask(t, db.TaskCreateOptions{})
		t.Cleanup(func() { g.s.engine.StopTask(task.ID) })
		if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
			t.Fatal(err)
		}
		if err := g.m.EnqueueTask(task.ID, "resume"); err != nil {
			t.Fatal(err)
		}
		g.s.engine.Pause(task.ID, agent.AbortPausedByOrchestrator)
		return task
	}()
	seedNeedsAttention(t, g, task)

	code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/control", `{"action":"resume_planning"}`)
	if code != 200 || body["status"] != "queued" || body["queued"] != true {
		t.Fatalf("resume_planning: %d %v, want 200 with status queued", code, body)
	}
	if n := planningRows(t, g, task); n != 0 {
		t.Fatalf("planner_progress rows=%d after resume_planning, want 0", n)
	}
	if !task.lifecycleSnapshot().Queued || !g.s.engine.IsPaused(task.ID) {
		t.Fatalf("lifecycle=%+v enginePaused=%v, want queued and still paused", task.lifecycleSnapshot(), g.s.engine.IsPaused(task.ID))
	}
	if resets := task.planResets.Load(); resets != 1 {
		t.Fatalf("planResets=%d after resume_planning, want 1", resets)
	}

	// Admission through the FIFO promotion. With the limit off, the queued
	// task is dequeued whether or not an LLM is configured.
	if err := g.m.SetConcurrency(false, 1); err != nil {
		t.Fatal(err)
	}
	g.s.reconcileConcurrency()
	if task.lifecycleSnapshot().Queued || g.s.engine.IsPaused(task.ID) || !g.s.engine.Started(task.ID) {
		t.Fatalf("lifecycle=%+v enginePaused=%v started=%v, want admitted, unpaused and started",
			task.lifecycleSnapshot(), g.s.engine.IsPaused(task.ID), g.s.engine.Started(task.ID))
	}
	if n := planningRows(t, g, task); n != 0 {
		t.Fatalf("planner_progress rows=%d after admission, want 0", n)
	}
	if resets := task.planResets.Load(); resets != 1 {
		t.Fatalf("planResets=%d after admission, want 1 (admission adds no reset)", resets)
	}
}

// A terminal task no longer plans: resume_planning is refused and the state
// kept. Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestResumePlanningTerminalTaskConflict(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	seedNeedsAttention(t, g, task)

	if code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/control", `{"action":"resume_planning"}`); code != 409 {
		t.Fatalf("resume_planning on a terminal task: %d %v, want 409", code, body)
	}
	if n := planningRows(t, g, task); n != 1 {
		t.Fatalf("planner_progress rows=%d after a refused resume_planning, want 1", n)
	}
}

// A done task whose goal was reopened after completion (its sole proof
// withdrawn) has open work again: the operator Resume and Resume Planning
// controls revive it through admission instead of refusing the terminal
// state. A done task with no open goal still refuses (above). Needs
// PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestResumeDoneTaskWithReopenedGoal(t *testing.T) {
	for _, action := range []string{"resume", "resume_planning"} {
		t.Run(action, func(t *testing.T) {
			g := newGateServer(t)
			task := g.newTask(t, db.TaskCreateOptions{})
			if _, err := task.Store.AddGoal(map[string]any{"text": "reopened goal"}, "human"); err != nil {
				t.Fatal(err)
			}
			if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
				t.Fatal(err)
			}
			seedNeedsAttention(t, g, task)

			code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/control", `{"action":"`+action+`"}`)
			if code != 200 || (body["status"] != "running" && body["status"] != "queued") {
				t.Fatalf("%s on a done task with an open goal: %d %v, want 200 running or queued", action, code, body)
			}
			if n := planningRows(t, g, task); n != 0 {
				t.Fatalf("planner_progress rows=%d after %s, want 0", n, action)
			}
			if lifecycle := task.lifecycleSnapshot(); lifecycle.Status == "done" {
				t.Fatalf("lifecycle=%+v, want revived out of done", lifecycle)
			}
		})
	}
}

// A pause whose persistent write fails is compensated with Engine.Resume. That
// automatic resume lifts the Engine pause but must keep needs_attention: only
// an operator resume clears it. Needs PostgreSQL (ARTEX_PG_DSN); skipped
// without it.
func TestFailedPauseKeepsNeedsAttention(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	seedNeedsAttention(t, g, task)
	// The row is already paused in PostgreSQL but not in memory, so
	// ApplyTaskPause fails after the Engine pause was installed.
	if _, err := g.m.pg.Exec(`UPDATE tasks SET paused=true WHERE exploration_id=$1`, task.ExpID); err != nil {
		t.Fatal(err)
	}

	if code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/control", `{"action":"pause"}`); code == 200 {
		t.Fatalf("pause: %d %v, want the persistent write to fail", code, body)
	}
	if g.s.engine.IsPaused(task.ID) {
		t.Fatal("the failed pause was not compensated: Engine still paused")
	}
	if n := planningRows(t, g, task); n != 1 {
		t.Fatalf("planner_progress rows=%d after a failed pause, want 1 (needs_attention kept)", n)
	}
}

// An operator resume of a paused task clears needs_attention. Needs
// PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestOperatorResumeClearsNeedsAttention(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	path := "/api/tasks/" + task.ID + "/control"
	if code, body := g.do(t, "POST", path, `{"action":"pause"}`); code != 200 || body["paused"] != true {
		t.Fatalf("pause: %d %v", code, body)
	}
	seedNeedsAttention(t, g, task)

	if code, body := g.do(t, "POST", path, `{"action":"resume"}`); code != 200 {
		t.Fatalf("resume: %d %v, want 200", code, body)
	}
	if n := planningRows(t, g, task); n != 0 {
		t.Fatalf("planner_progress rows=%d after an operator resume, want 0", n)
	}
	if task.lifecycleSnapshot().Paused || g.s.engine.IsPaused(task.ID) {
		t.Fatalf("task still paused after resume: %+v", task.lifecycleSnapshot())
	}
}

// The batch control endpoint keeps accepting only pause and resume.
func TestBatchControlRefusesResumePlanning(t *testing.T) {
	t.Parallel()
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/control/batch", strings.NewReader(`{"task_ids":["1"],"action":"resume_planning"}`))
	rec := httptest.NewRecorder()
	s.controlTasksBatch(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "action must be pause|resume") {
		t.Fatalf("batch resume_planning: %d %s, want 400", rec.Code, rec.Body.String())
	}
}

// The done-task revival rechecks the open goal inside the admission
// UPDATE: if the reopened goal becomes met again before admission
// commits, the revive refuses and the task stays done instead of
// flapping done to running to done. Needs PostgreSQL (ARTEX_PG_DSN);
// skipped without it.
func TestAdmitDoneTaskWithOpenGoalRechecksAtAdmission(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	goalID, err := task.Store.AddGoal(map[string]any{"text": "reopened goal"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.admitDoneTaskWithOpenGoal(task); err == nil {
		t.Fatal("admission with every goal settled succeeded, want refusal")
	}
	if lifecycle := task.lifecycleSnapshot(); lifecycle.Status != "done" {
		t.Fatalf("lifecycle=%+v, want still done", lifecycle)
	}

	if err := task.Store.SetNodeState(goalID, "open"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.admitDoneTaskWithOpenGoal(task); err != nil {
		t.Fatalf("admission with an open goal: %v", err)
	}
	if lifecycle := task.lifecycleSnapshot(); lifecycle.Status == "done" {
		t.Fatalf("lifecycle=%+v, want revived out of done", lifecycle)
	}
}

// A delayed done-task Resume that reaches admission after the task has
// moved on to timeout or failed must refuse: only a still-done task with
// an open goal revives through this path. Needs PostgreSQL
// (ARTEX_PG_DSN); skipped without it.
func TestAdmitDoneTaskWithOpenGoalRefusesNonDone(t *testing.T) {
	for _, status := range []string{"timeout", "failed"} {
		t.Run(status, func(t *testing.T) {
			g := newGateServer(t)
			task := g.newTask(t, db.TaskCreateOptions{})
			if _, err := task.Store.AddGoal(map[string]any{"text": "reopened goal"}, "human"); err != nil {
				t.Fatal(err)
			}
			if err := g.m.SetTaskStatus(task.ID, status); err != nil {
				t.Fatal(err)
			}
			if _, err := g.s.admitDoneTaskWithOpenGoal(task); err == nil {
				t.Fatalf("admission revived a %s task, want refusal", status)
			}
			if lifecycle := task.lifecycleSnapshot(); lifecycle.Status != status {
				t.Fatalf("lifecycle=%+v, want still %s", lifecycle, status)
			}
		})
	}
}

// In local execution mode, admission of a done task whose predecessor
// processes cannot be confirmed stopped must refuse and record the
// incomplete cleanup, like an explicit Pause. Resume stays blocked until
// a Pause retry finishes cleanup. Needs PostgreSQL (ARTEX_PG_DSN);
// skipped without it.
func TestResumeDoneTaskLocalCleanupFailureBlocks(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if _, err := task.Store.AddGoal(map[string]any{"text": "reopened goal"}, "human"); err != nil {
		t.Fatal(err)
	}
	if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	survived := errors.New("fixture: local cleanup incomplete")
	g.s.engine.localCleanup = func(string, ExecPrivilege) error { return survived }

	if _, err := g.s.applyTaskControl(task, "resume"); !errors.Is(err, survived) {
		t.Fatalf("resume error = %v, want the local cleanup failure", err)
	}
	if lifecycle := task.lifecycleSnapshot(); lifecycle.Status != "done" {
		t.Fatalf("lifecycle=%+v, want still done after refused admission", lifecycle)
	}
	if !task.localPauseIncomplete {
		t.Fatal("admission did not record the incomplete local cleanup")
	}
	if _, err := g.s.applyTaskControl(task, "resume"); !errors.Is(err, errLocalPauseIncomplete) {
		t.Fatalf("resume while cleanup incomplete: %v", err)
	}
	if _, err := g.s.applyTaskControl(task, "pause"); !errors.Is(err, survived) {
		t.Fatalf("pause retry while cleanup still fails: %v", err)
	}

	g.s.engine.localCleanup = func(string, ExecPrivilege) error { return nil }
	result, err := g.s.applyTaskControl(task, "pause")
	if err != nil || result.Status != "done" || task.localPauseIncomplete {
		t.Fatalf("pause retry after successful cleanup: result=%+v err=%v incomplete=%v", result, err, task.localPauseIncomplete)
	}
	if _, err := g.s.applyTaskControl(task, "resume"); err != nil {
		t.Fatalf("resume after cleanup finished: %v", err)
	}
	if lifecycle := task.lifecycleSnapshot(); lifecycle.Status == "done" {
		t.Fatalf("lifecycle=%+v, want revived out of done", lifecycle)
	}
}

// Revival of a done task while terminal sandbox cleanup holds the task's
// sandbox lifecycle lock waits for the delete to finish, then admits
// instead of refusing and leaving the task done with an open goal.
// Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestResumeDoneTaskWaitsForSandboxCleanup(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if _, err := task.Store.AddGoal(map[string]any{"text": "reopened goal"}, "human"); err != nil {
		t.Fatal(err)
	}
	if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	unlock := g.s.lockTaskSandbox(task.ID)
	done := make(chan error, 1)
	go func() {
		_, err := g.s.applyTaskControl(task, "resume")
		done <- err
	}()
	select {
	case err := <-done:
		unlock()
		t.Fatalf("resume finished during sandbox cleanup: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("resume after sandbox cleanup: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("resume did not finish after sandbox cleanup released the lock")
	}
	if lifecycle := task.lifecycleSnapshot(); lifecycle.Status == "done" {
		t.Fatalf("lifecycle=%+v, want revived out of done", lifecycle)
	}
}
