package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type recordingSandboxClient struct {
	mu          sync.Mutex
	health      sandbox.HealthResponse
	deleted     []string
	onDel       func(taskID string)
	healthCalls int
	deleteErr   error
}

func (c *recordingSandboxClient) Health(context.Context) (sandbox.HealthResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.healthCalls++
	return c.health, nil
}

func (c *recordingSandboxClient) healthCallCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.healthCalls
}

func (c *recordingSandboxClient) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}

func (c *recordingSandboxClient) CancelExec(context.Context, string, string) error { return nil }

func (c *recordingSandboxClient) Kill(context.Context, string) (sandbox.KillResponse, error) {
	return sandbox.KillResponse{Killed: true}, nil
}

func (c *recordingSandboxClient) DeleteIfCurrent(ctx context.Context, id, generation string) (sandbox.DeleteResponse, error) {
	c.mu.Lock()
	current := c.health.TaskGenerations[id]
	c.mu.Unlock()
	if generation == "" || generation != current {
		return sandbox.DeleteResponse{}, sandbox.ErrNotFound
	}
	return c.Delete(ctx, id)
}

func (c *recordingSandboxClient) Delete(_ context.Context, taskID string) (sandbox.DeleteResponse, error) {
	c.mu.Lock()
	c.deleted = append(c.deleted, taskID)
	cb := c.onDel
	derr := c.deleteErr
	c.mu.Unlock()
	if cb != nil {
		cb(taskID)
	}
	if derr != nil {
		return sandbox.DeleteResponse{}, derr
	}
	return sandbox.DeleteResponse{Deleted: true}, nil
}

func (c *recordingSandboxClient) deletedIDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.deleted...)
}

func newTestTaskHandle(id, status string) *Task {
	t := &Task{ID: id}
	t.updateLifecycle(func(s *taskLifecycleState) {
		s.Status = status
	})
	return t
}

func TestReleaseFinishedTaskSandboxWaitsAndSkipsRevivedOrBusy(t *testing.T) {
	origQuiet := finishedSandboxQuietWait
	finishedSandboxQuietWait = 200 * time.Millisecond
	t.Cleanup(func() { finishedSandboxQuietWait = origQuiet })

	doneTask := newTestTaskHandle("10", "done")
	revivedTask := newTestTaskHandle("11", "done")
	m := &Manager{
		tasks: map[string]*Task{
			"10": doneTask,
			"11": revivedTask,
		},
	}
	client := &recordingSandboxClient{}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{"10": true},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}

	// Start release while chat is busy: must wait until chat clears.
	s.releaseFinishedTaskSandbox("10")
	time.Sleep(30 * time.Millisecond)
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("deleted while chat still busy: %v", got)
	}
	s.chatMu.Lock()
	delete(s.chatBusy, "10")
	s.chatMu.Unlock()
	s.conversationWG.Wait()
	if got := client.deletedIDs(); len(got) != 1 || got[0] != "10" {
		t.Fatalf("expected task 10 deleted once quiet, got %v", got)
	}

	// Reviving a task before quiescent completion must skip deletion.
	s.chatMu.Lock()
	s.chatBusy["11"] = true
	s.chatMu.Unlock()
	s.releaseFinishedTaskSandbox("11")
	time.Sleep(25 * time.Millisecond)
	revivedTask.updateLifecycle(func(st *taskLifecycleState) { st.Status = "running" })
	s.chatMu.Lock()
	delete(s.chatBusy, "11")
	s.chatMu.Unlock()
	s.conversationWG.Wait()
	if got := client.deletedIDs(); len(got) != 1 {
		t.Fatalf("revived task 11 must not be deleted, got %v", got)
	}
}

func TestReapStaleSandboxesRechecksBeforeEachDeleteAndSkipsRetest(t *testing.T) {
	origRetry := staleSandboxHealthRetryDelay
	staleSandboxHealthRetryDelay = time.Millisecond
	t.Cleanup(func() { staleSandboxHealthRetryDelay = origRetry })

	t1 := newTestTaskHandle("1", "done")
	t2 := newTestTaskHandle("2", "done")
	t3 := newTestTaskHandle("3", "running")
	m := &Manager{
		tasks: map[string]*Task{
			"1": t1,
			"2": t2,
			"3": t3,
		},
	}
	client := &recordingSandboxClient{
		health: sandbox.HealthResponse{
			OK:      true,
			Docker:  true,
			Workers: 4,
			TaskIDs: []string{"1", "2", "3", "retest-9"},
		},
		onDel: func(taskID string) {
			// Simulate operator reviving task 2 while task 1 is being deleted.
			if taskID == "1" {
				t2.updateLifecycle(func(st *taskLifecycleState) { st.Status = "running" })
			}
		},
	}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}

	s.reapStaleSandboxes(context.Background())
	got := client.deletedIDs()
	if len(got) != 1 || got[0] != "1" {
		t.Fatalf("expected only task 1 deleted (skipping revived 2, live 3, and retest-9), got %v", got)
	}
}

func TestFinishTaskChatReapsAlreadyTerminalTask(t *testing.T) {
	t.Parallel()
	doneTask := newTestTaskHandle("25", "done")
	m := &Manager{
		tasks: map[string]*Task{"25": doneTask},
	}
	client := &recordingSandboxClient{}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{"25": true},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}
	_, cancel := context.WithCancelCause(context.Background())
	s.finishTaskChat("25", cancel)
	s.conversationWG.Wait()
	if got := client.deletedIDs(); len(got) != 1 || got[0] != "25" {
		t.Fatalf("expected post-terminal chat cleanup to delete task 25, got %v", got)
	}
}

func pausedReapFixture(t *testing.T, id string) (*Server, *recordingSandboxClient) {
	t.Helper()
	t.Setenv("ARTEX_PAUSED_SANDBOX_IDLE_WAIT", "1h")
	task := newTestTaskHandle(id, "running")
	task.updateLifecycle(func(st *taskLifecycleState) {
		st.Paused = true
		st.FirstRunAt = 1
	})
	m := &Manager{tasks: map[string]*Task{id: task}}
	client := &recordingSandboxClient{health: sandbox.HealthResponse{
		OK: true, Docker: true, Workers: 1, TaskIDs: []string{id},
		InventoryStatus: sandbox.InventoryComplete, TaskGenerations: map[string]string{id: "first"},
	}}
	s := &Server{
		ctx: t.Context(), m: m, engine: NewEngine(m),
		sandboxMode: sandbox.ModeRequired, sandboxClient: client,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
	}
	s.engine.SetActivityHook(s.clearPausedSandboxSeen)
	return s, client
}

func TestReapIdlePausedSandboxAfterGrace(t *testing.T) {
	s, client := pausedReapFixture(t, "20")
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("paused sandbox deleted on first observation before grace: %v", got)
	}
	s.pausedSandboxSeen.Store("20", sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 1 || got[0] != "20" {
		t.Fatalf("expected idle paused task 20 deleted after grace, got %v", got)
	}
}

func TestReapIdlePausedSandboxSkipsBusyQueuedRevivedAndNonNumeric(t *testing.T) {
	t.Setenv("ARTEX_PAUSED_SANDBOX_IDLE_WAIT", "1h")

	pausedTask := newTestTaskHandle("21", "running")
	pausedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	queuedTask := newTestTaskHandle("22", "running")
	queuedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true; s.Queued = true })
	chatTask := newTestTaskHandle("23", "running")
	chatTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	runningTask := newTestTaskHandle("24", "running")
	revivedTask := newTestTaskHandle("25", "running")
	revivedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	m := &Manager{tasks: map[string]*Task{
		"21": pausedTask, "22": queuedTask, "23": chatTask, "24": runningTask, "25": revivedTask,
	}}
	client := &recordingSandboxClient{health: sandbox.HealthResponse{
		OK: true, Docker: true, Workers: 6,
		TaskIDs:         []string{"21", "22", "23", "24", "25", "retest-9"},
		InventoryStatus: sandbox.InventoryComplete,
		TaskGenerations: map[string]string{"21": "first", "22": "first", "23": "first", "24": "first", "25": "first", "retest-9": "first"},
	}}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{"23": true},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}

	s.reapStaleSandboxes(context.Background())
	for _, id := range client.health.TaskIDs {
		s.pausedSandboxSeen.Store(id, sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
	}
	revivedTask.updateLifecycle(func(st *taskLifecycleState) { st.Paused = false; st.Status = "running" })
	s.reapStaleSandboxes(context.Background())
	got := client.deletedIDs()
	if len(got) != 1 || got[0] != "21" {
		t.Fatalf("expected only idle paused task 21 deleted, got %v", got)
	}
}

func TestReapIdlePausedSandboxNonZeroGraceAndActivityReset(t *testing.T) {
	s, client := pausedReapFixture(t, "26")
	s.reapStaleSandboxes(context.Background())
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("paused sandbox deleted before nonzero grace elapsed: %v", got)
	}
	if _, ok := s.pausedSandboxSeen.Load("26"); !ok {
		t.Fatal("paused sandbox idle tracking missing after first sweep")
	}

	// Engine activity must reset the idle clock and block deletion while the LLM
	// call is active; after it ends, a new grace window begins.
	s.engine.BeginLLMCall("26")
	if _, ok := s.pausedSandboxSeen.Load("26"); ok {
		t.Fatal("engine activity did not reset paused sandbox idle tracking")
	}
	s.pausedSandboxSeen.Store("26", sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("paused sandbox deleted during active LLM call: %v", got)
	}
	s.engine.EndLLMCall("26")
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("paused sandbox deleted right after LLM call without fresh grace: %v", got)
	}

	s.pausedSandboxSeen.Store("26", sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 1 || got[0] != "26" {
		t.Fatalf("expected idle paused task 26 deleted after grace, got %v", got)
	}
}

func TestReapSandboxHoldsTaskLockDuringDelete(t *testing.T) {
	s, client := pausedReapFixture(t, "29")
	started := make(chan struct{})
	release := make(chan struct{})
	client.onDel = func(string) {
		close(started)
		<-release
	}
	s.pausedSandboxSeen.Store("29", sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
	reapDone := make(chan struct{})
	go func() {
		s.reapStaleSandboxes(context.Background())
		close(reapDone)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("reaper did not start Delete")
	}
	beginDone := make(chan bool, 1)
	go func() {
		ok := s.engine.beginTaskOperation("29")
		if ok {
			s.engine.decInflight("29")
		}
		beginDone <- ok
	}()
	select {
	case <-beginDone:
		t.Fatal("engine operation admitted while Delete was still blocked")
	case <-time.After(50 * time.Millisecond):
	}
	llmDone := make(chan struct{})
	go func() {
		s.engine.BeginLLMCall("29")
		s.engine.EndLLMCall("29")
		close(llmDone)
	}()
	select {
	case <-llmDone:
		t.Fatal("LLM call admitted while Delete was still blocked")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case ok := <-beginDone:
		if !ok {
			t.Fatal("engine operation unexpectedly rejected after Delete completed")
		}
	case <-time.After(time.Second):
		t.Fatal("engine operation not admitted after Delete")
	}
	select {
	case <-llmDone:
	case <-time.After(time.Second):
		t.Fatal("LLM call not admitted after Delete")
	}
	<-reapDone
}

func TestSandboxLockCoversUnloadedTaskIDs(t *testing.T) {
	t.Parallel()
	m := &Manager{tasks: map[string]*Task{}}
	s := &Server{m: m}
	unlock := s.lockTaskSandbox("77")
	acquired := make(chan struct{})
	done := make(chan struct{})
	go func() {
		unlock2 := s.lockTaskSandbox("77")
		close(acquired)
		unlock2()
		close(done)
	}()
	select {
	case <-acquired:
		t.Fatal("second lock acquired while first still held")
	case <-time.After(50 * time.Millisecond):
	}
	unlock()
	select {
	case <-acquired:
	case <-time.After(time.Second):
		t.Fatal("lock not released for unloaded task id")
	}
	<-done
	m.sandboxLockMu.Lock()
	remaining := len(m.sandboxLocks)
	m.sandboxLockMu.Unlock()
	if remaining != 0 {
		t.Fatalf("sandbox lock registry retained %d idle entries", remaining)
	}
}

func TestSweepDuringPendingAdmissionPreservesPausedSandboxGrace(t *testing.T) {
	s, client := pausedReapFixture(t, "32")
	old := time.Now().Add(-2 * time.Hour)
	s.pausedSandboxSeen.Store("32", sandboxIdleWindow{"first", old})

	// Simulate an admission that passed beginTaskOperation but has not yet
	// validated/committed. A sweep during this window must not clear the timer.
	if !s.engine.beginTaskOperation("32") {
		t.Fatal("beginTaskOperation rejected")
	}
	s.reapStaleSandboxes(context.Background())
	got, ok := s.pausedSandboxSeen.Load("32")
	if !ok {
		t.Fatal("sweep cleared paused sandbox clock during pending admission")
	}
	if got != (sandboxIdleWindow{"first", old}) {
		t.Fatalf("sweep changed paused sandbox clock during pending admission: %v -> %v", old, got)
	}
	if deleted := client.deletedIDs(); len(deleted) != 0 {
		t.Fatalf("sandbox deleted during pending admission: %v", deleted)
	}

	// Reject the admission (no state commit), then a sweep may retire the
	// sandbox that has remained idle past its original grace window.
	s.engine.decInflight("32")
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 1 || got[0] != "32" {
		t.Fatalf("expected preserved-grace task 32 to be reaped after rejection, got %v", got)
	}
}

func TestPausedReapHelperDuringPendingAdmissionPreservesGrace(t *testing.T) {
	s, client := pausedReapFixture(t, "33")
	old := time.Now().Add(-2 * time.Hour)
	s.pausedSandboxSeen.Store("33", sandboxIdleWindow{"first", old})
	if !s.engine.beginTaskOperation("33") {
		t.Fatal("beginTaskOperation rejected")
	}

	// This is the locked inner path. It must preserve the timestamp while the
	// pending operation keeps the paused task transiently non-reapable.
	s.reapPausedSandboxIfIdle(context.Background(), "33", "first")
	got, ok := s.pausedSandboxSeen.Load("33")
	if !ok {
		t.Fatal("locked paused reap cleared grace during pending admission")
	}
	if got != (sandboxIdleWindow{"first", old}) {
		t.Fatalf("locked paused reap changed grace: %v -> %v", old, got)
	}
	if deleted := client.deletedIDs(); len(deleted) != 0 {
		t.Fatalf("sandbox deleted during pending admission: %v", deleted)
	}

	s.engine.decInflight("33")
	s.reapPausedSandboxIfIdle(context.Background(), "33", "first")
	if deleted := client.deletedIDs(); len(deleted) != 1 || deleted[0] != "33" {
		t.Fatalf("expected task 33 reaped after pending admission ended, got %v", deleted)
	}
}

func TestFailedPausedDeletePreservesGraceForRetry(t *testing.T) {
	s, client := pausedReapFixture(t, "34")
	client.deleteErr = errors.New("runner transient failure")
	old := time.Now().Add(-2 * time.Hour)
	s.pausedSandboxSeen.Store("34", sandboxIdleWindow{"first", old})

	s.reapStaleSandboxes(context.Background())
	got, ok := s.pausedSandboxSeen.Load("34")
	if !ok {
		t.Fatal("failed Delete cleared paused grace timestamp")
	}
	if got != (sandboxIdleWindow{"first", old}) {
		t.Fatalf("failed Delete changed grace: %v -> %v", old, got)
	}

	client.mu.Lock()
	client.deleteErr = nil
	client.mu.Unlock()
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 2 || got[0] != "34" || got[1] != "34" {
		t.Fatalf("expected retry of task 34 after transient failure, got %v", got)
	}
}

func TestFailedResumeDoesNotResetPausedSandboxGrace(t *testing.T) {
	s, _ := pausedReapFixture(t, "31")
	task, _ := s.m.Task("31")
	old := time.Now().Add(-2 * time.Hour)
	s.pausedSandboxSeen.Store("31", sandboxIdleWindow{"first", old})
	s.engine.settling.Store("31", true)
	t.Cleanup(func() { s.engine.settling.Delete("31") })

	if _, err := s.admitTaskWhen(task, "resume", true, false, false); err == nil {
		t.Fatal("expected settling admission to be rejected")
	}
	got, ok := s.pausedSandboxSeen.Load("31")
	if !ok {
		t.Fatal("failed resume cleared paused sandbox idle timestamp")
	}
	if got != (sandboxIdleWindow{"first", old}) {
		t.Fatalf("failed resume changed paused sandbox timestamp: %v -> %v", old, got)
	}
}

func TestStartStaleSandboxReapWithoutCancellableContextDoesOneSweep(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{
		{name: "nil", ctx: nil},
		{name: "background", ctx: context.Background()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &recordingSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
			m := &Manager{tasks: map[string]*Task{}}
			s := &Server{
				ctx:           tc.ctx,
				m:             m,
				engine:        NewEngine(m),
				sandboxMode:   sandbox.ModeRequired,
				sandboxClient: client,
				chatBusy:      map[string]bool{},
				chatCancel:    map[string]context.CancelCauseFunc{},
			}
			s.startStaleSandboxReap()
			done := make(chan struct{})
			go func() {
				s.conversationWG.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("one-shot reaper sweep blocked server shutdown")
			}
			if calls := client.healthCallCount(); calls != 1 {
				t.Fatalf("non-cancellable-context reaper health calls=%d, want exactly 1", calls)
			}
		})
	}
}

func TestStartStaleSandboxReapRunsPeriodically(t *testing.T) {
	origInterval := staleSandboxReapInterval
	staleSandboxReapInterval = 10 * time.Millisecond
	t.Cleanup(func() { staleSandboxReapInterval = origInterval })

	// An old runner reports only the running worker count. Probe the finished
	// task at startup, but don't keep deleting it on every tick.
	client := &recordingSandboxClient{
		health:    sandbox.HealthResponse{OK: true, Docker: true, Workers: 1},
		deleteErr: sandbox.ErrNotFound,
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{tasks: map[string]*Task{"1": newTestTaskHandle("1", "done"), "2": newTestTaskHandle("2", "running")}}
	s := &Server{
		ctx:           ctx,
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}
	s.startStaleSandboxReap()
	deadline := time.Now().Add(2 * time.Second)
	for client.healthCallCount() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	s.conversationWG.Wait()
	if ids := client.deletedIDs(); len(ids) != 1 || ids[0] != "1" {
		t.Fatalf("legacy deletes = %v, want [1] once", ids)
	}
	if calls := client.healthCallCount(); calls < 3 {
		t.Fatalf("periodic sandbox reap made %d health calls, want at least 3", calls)
	}
}

func TestReleaseFinishedTaskSandboxNoopInOffMode(t *testing.T) {
	t.Parallel()
	doneTask := newTestTaskHandle("30", "done")
	m := &Manager{tasks: map[string]*Task{"30": doneTask}}
	client := &recordingSandboxClient{}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeOff,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}
	s.releaseFinishedTaskSandbox("30")
	s.conversationWG.Wait()
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("off mode must not call runner Delete, got %v", got)
	}
}

func TestIdleReapDoesNotBlockScheduler(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"resume", "pause", "resume_planning"} {
		t.Run(action, func(t *testing.T) {
			task := newTestTaskHandle("1", "done")
			m := &Manager{tasks: map[string]*Task{"1": task}}
			s := &Server{m: m, engine: NewEngine(m)}
			// Model the reaper holding the task lock until Delete returns.
			release := sync.OnceFunc(s.lockTaskSandbox(task.ID))
			defer release()
			done := make(chan error, 1)
			go func() {
				_, err := s.applyTaskControl(task, action)
				done <- err
			}()
			deadline := time.Now().Add(2 * time.Second)
			for {
				m.sandboxLockMu.Lock()
				waiting := m.sandboxLocks[task.ID].refs > 1
				m.sandboxLockMu.Unlock()
				if waiting {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("control did not reach the sandbox lock")
				}
				time.Sleep(time.Millisecond)
			}
			if s.concMu.TryLock() {
				s.concMu.Unlock()
			} else {
				t.Error("waiting for one sandbox blocked unrelated task controls")
			}
			release()
			if err := <-done; err == nil {
				t.Fatal("control accepted a terminal task")
			}
		})
	}
}

func TestIdleReapChatRejectsDeletedTask(t *testing.T) {
	s, task, _, _ := newArchiveSandboxFixture(t)
	client := &recordingSandboxClient{}
	s.sandboxClient = client
	s.engine.SetSandbox(client, sandbox.ModeRequired, "")
	s.chatBusy = map[string]bool{}
	s.chatCancel = map[string]context.CancelCauseFunc{}
	// The chat endpoint resolved task before deletion. Keep its old handle
	// until the delete barrier has been installed and cleared again.
	req := httptest.NewRequest(http.MethodDelete, "/api/tasks/"+task.ID, strings.NewReader(`{"delete_files":true}`))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.pgDeleteTask(rec, req)
	if rec.Code != http.StatusOK || s.engine.IsDeleting(task.ID) {
		t.Fatalf("delete did not finish: HTTP %d", rec.Code)
	}
	if _, _, err := s.startTaskChat(task, taskChatTurn{Message: "hello"}); !errors.Is(err, errTaskChatDeleting) {
		t.Fatalf("chat on removed task: got %v, want deletion error", err)
	}
}

func TestPausedSandboxGraceEnv(t *testing.T) {
	s := &Server{}
	now := time.Now()
	s.pausedSandboxSeen.Store("1", sandboxIdleWindow{"first", now})
	for _, tc := range []struct {
		raw  string
		want time.Duration
	}{
		{"", 30 * time.Minute}, {" 45m ", 45 * time.Minute}, {"90s", 90 * time.Second},
		{"bad", 30 * time.Minute}, {"0", 30 * time.Minute}, {"-1s", 30 * time.Minute},
	} {
		t.Setenv("ARTEX_PAUSED_SANDBOX_IDLE_WAIT", tc.raw)
		if s.pausedSandboxIdleEnough("1", "first", now.Add(tc.want-time.Nanosecond)) || !s.pausedSandboxIdleEnough("1", "first", now.Add(tc.want)) {
			t.Errorf("grace for %q should be %v", tc.raw, tc.want)
		}
	}
}

func TestIdleReapUploadResetsGraceOnlyOnSuccess(t *testing.T) {
	t.Parallel()
	m := &Manager{dir: t.TempDir(), active: "7", tasks: map[string]*Task{"7": newTestTaskHandle("7", "paused")}}
	s := &Server{m: m, engine: NewEngine(m)}
	old := time.Now().Add(-time.Hour)
	s.pausedSandboxSeen.Store("7", sandboxIdleWindow{"first", old})
	upload := func(field string) int {
		body, ctype := buildUploadMultipart(t, field, "note.txt", "hello")
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=task&id=active", body)
		req.Header.Set("Content-Type", ctype)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)
		return rec.Code
	}
	if code := upload("missing"); code != http.StatusBadRequest {
		t.Fatalf("invalid upload: HTTP %d", code)
	}
	if got, _ := s.pausedSandboxSeen.Load("7"); got != (sandboxIdleWindow{"first", old}) {
		t.Fatal("invalid upload changed grace")
	}
	if code := upload("file"); code != http.StatusOK {
		t.Fatalf("upload: HTTP %d", code)
	}
	if _, ok := s.pausedSandboxSeen.Load("7"); ok {
		t.Error("upload kept stale idle time")
	}

	s.pausedSandboxSeen.Store("7", sandboxIdleWindow{"first", old})
	code, init := initChunkSession(t, s, map[string]any{"target": "chat", "scope": "task", "id": "7", "filename": "part.txt", "totalSize": 1})
	if code != http.StatusOK {
		t.Fatalf("init: HTTP %d", code)
	}
	id := init["uploadId"].(string)
	if rec := putChunkPart(s, id, 0, []byte("a")); rec.Code != http.StatusOK {
		t.Fatalf("chunk: HTTP %d", rec.Code)
	}
	if got, _ := s.pausedSandboxSeen.Load("7"); got != (sandboxIdleWindow{"first", old}) {
		t.Fatal("uncommitted chunks changed grace")
	}
	if code, _ := completeChunkSession(t, s, id); code != http.StatusOK {
		t.Fatalf("complete: HTTP %d", code)
	}
	if _, ok := s.pausedSandboxSeen.Load("7"); ok {
		t.Error("completed chunked upload kept stale idle time")
	}
}

func TestIdleReapTimeoutNeedsConfirmation(t *testing.T) {
	s, client := pausedReapFixture(t, "35")
	task, _ := s.m.Task("35")
	s.engine.settling.Store(task.ID, true) // stop admission after the cleanup check
	client.deleteErr = context.DeadlineExceeded
	s.pausedSandboxSeen.Store(task.ID, sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
	s.reapStaleSandboxes(s.ctx)
	for _, health := range []sandbox.HealthResponse{
		client.health, {}, {OK: true, Docker: true}, {OK: true, Docker: true, Workers: 1},
		{OK: true, Docker: true, InventoryStatus: sandbox.InventoryComplete, Workers: 2, TaskIDs: []string{"36"}},
	} {
		client.health = health
		if _, err := s.admitPausedTask(task); !errors.Is(err, errSandboxCleanupPending) {
			t.Errorf("resume during uncertain cleanup: %v", err)
		}
		if _, _, err := s.startTaskChat(task, taskChatTurn{Message: "hello"}); !errors.Is(err, errSandboxCleanupPending) {
			t.Errorf("chat during uncertain cleanup: %v", err)
		}
		if s.engine.inflightCount(task.ID) != 0 || s.isTaskChatBusy(task.ID) {
			t.Fatal("rejected admission left the task busy")
		}
	}
	calls := client.healthCallCount()
	if _, err := s.applyTaskControl(task, "pause"); errors.Is(err, errSandboxCleanupPending) || client.healthCallCount() != calls {
		t.Fatal("pause waited for runner confirmation")
	}
	// Once the runner confirms removal, the ordinary lifecycle checks apply.
	client.health = sandbox.HealthResponse{OK: true, Docker: true, InventoryStatus: sandbox.InventoryComplete, Workers: 1, TaskIDs: []string{"36"}}
	if _, err := s.admitPausedTask(task); err == nil || !strings.Contains(err.Error(), "settling") {
		t.Fatalf("confirmed cleanup still blocked resume: %v", err)
	}
	if _, pending := s.pendingReaps.Load(task.ID); pending {
		t.Fatal("confirmed cleanup still marked pending")
	}
}

func TestIdleReapLostResponse(t *testing.T) {
	for _, cause := range []error{io.EOF, io.ErrUnexpectedEOF, sandbox.ErrNotFound, sandbox.ErrRunnerUnavailable, context.Canceled} {
		t.Run(cause.Error(), func(t *testing.T) {
			s, client := pausedReapFixture(t, "41")
			client.deleteErr = cause
			s.pausedSandboxSeen.Store("41", sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
			s.reapStaleSandboxes(s.ctx)
			if err := s.checkSandboxCleanup("41"); !errors.Is(err, errSandboxCleanupPending) {
				t.Fatalf("lost response did not gate admission: %v", err)
			}
			client.health = sandbox.HealthResponse{OK: true, Docker: true, InventoryStatus: sandbox.InventoryComplete}
			if err := s.checkSandboxCleanup("41"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestIdleReapUnconfirmedHTTPDelete(t *testing.T) {
	for _, partial := range []bool{false, true} {
		s, _ := pausedReapFixture(t, "42")
		runner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/health":
				io.WriteString(w, `{"ok":true,"docker":true,"workers":1,"task_ids":["42"],"inventory_status":"complete","task_generations":{"42":"first"}}`)
			case "/v1/tasks/42/idle":
				if r.Method != "DELETE" || r.URL.Query().Get("generation") != "first" {
					t.Error("wrong conditional cleanup request")
				}
				if partial {
					w.Header().Set("Content-Length", "16")
					io.WriteString(w, `{"deleted":`)
				} else {
					w.WriteHeader(http.StatusOK)
				}
			default:
				http.NotFound(w, r)
			}
		}))
		s.sandboxClient = sandbox.NewClient(runner.URL, "")
		s.pausedSandboxSeen.Store("42", sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
		s.reapStaleSandboxes(s.ctx)
		err := s.checkSandboxCleanup("42")
		runner.Close()
		if !errors.Is(err, errSandboxCleanupPending) {
			t.Errorf("partial=%t, missing confirmation accepted: %v", partial, err)
		}
	}
}

func TestIdleReapPanelRestart(t *testing.T) {
	s, task, _, _ := newArchiveSandboxFixture(t)
	task.updateLifecycle(func(st *taskLifecycleState) { st.Paused = true })
	t.Setenv("ARTEX_PAUSED_SANDBOX_IDLE_WAIT", "30m")
	client := &recordingSandboxClient{health: sandbox.HealthResponse{
		OK: true, Docker: true, Workers: 1, TaskIDs: []string{task.ID},
		InventoryStatus: sandbox.InventoryComplete, TaskGenerations: map[string]string{task.ID: "first"},
	}, deleteErr: io.EOF}
	s.sandboxClient = client
	restart := func() *Server {
		m := &Manager{pg: s.m.pg, tasks: map[string]*Task{task.ID: task}}
		return &Server{ctx: t.Context(), m: m, engine: NewEngine(m), sandboxClient: client, sandboxMode: sandbox.ModeRequired}
	}
	// A replacement can accept requests before the first health sweep.
	client.onDel = func(id string) {
		if err := restart().checkSandboxCleanup(id); !errors.Is(err, errSandboxCleanupPending) {
			t.Errorf("replacement missed in-progress cleanup: %v", err)
		}
	}
	s.pausedSandboxSeen.Store(task.ID, sandboxIdleWindow{"first", time.Now().Add(-time.Hour)})
	canceled, cancel := context.WithCancel(s.ctx)
	cancel()
	s.reapPausedSandboxIfIdle(canceled, task.ID, "first")
	if len(client.deletedIDs()) != 0 {
		t.Fatal("delete dispatched when the marker could not be committed")
	}
	s.reapStaleSandboxes(s.ctx)
	if ids := client.deletedIDs(); len(ids) != 1 {
		t.Fatalf("expected one cleanup, got %v", ids)
	}
	replacement := restart()
	replacement.ctx = canceled
	if err := replacement.checkSandboxCleanup(task.ID); !errors.Is(err, errSandboxCleanupPending) {
		t.Fatal("failed restore allowed admission")
	}
	replacement.ctx = t.Context()
	if err := replacement.checkSandboxCleanup(task.ID); !errors.Is(err, errSandboxCleanupPending) {
		t.Errorf("replacement missed uncertain cleanup: %v", err)
	}
	// A late acknowledgement for the old request cannot settle a newer one.
	client.onDel = nil
	replacement.reapStaleSandboxes(replacement.ctx)
	if len(client.deletedIDs()) != 2 {
		t.Fatal("replacement did not reconcile pending cleanup")
	}
	old, _ := s.pendingReaps.Load(task.ID)
	if err := s.finishPendingReap(s.ctx, task.ID, old); err != nil {
		t.Fatal(err)
	}
	if err := restart().checkSandboxCleanup(task.ID); !errors.Is(err, errSandboxCleanupPending) {
		t.Fatal("old response cleared the newer marker")
	}
	// A new runner generation also confirms that the old request can no longer
	// touch this task, even though its ID is still present after a restart.
	client.health.TaskGenerations[task.ID] = "worker-replacement"
	if err := replacement.checkSandboxCleanup(task.ID); err != nil {
		t.Fatal(err)
	}
	client.health = sandbox.HealthResponse{OK: true, Docker: true, Workers: 1, TaskIDs: []string{task.ID}}
	if err := restart().checkSandboxCleanup(task.ID); err != nil {
		t.Fatalf("stale cleanup marker affected replacement sandbox: %v", err)
	}
}

func TestIdleReapLegacyInventory(t *testing.T) {
	s, client := pausedReapFixture(t, "43")
	client.health = sandbox.HealthResponse{OK: true, Docker: true, Workers: 1, TaskIDs: []string{"43"}}
	s.pausedSandboxSeen.Store("43", sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
	s.reapStaleSandboxes(s.ctx)
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("unconditional cleanup with only a task ID: %v", got)
	}
}

func TestIdleReapGoalConflictBeforeSave(t *testing.T) {
	s, task, _, _ := newArchiveSandboxFixture(t)
	task.updateLifecycle(func(st *taskLifecycleState) { st.Paused = true })
	s.sandboxClient = &recordingSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, Workers: 1, TaskIDs: []string{task.ID}}}
	s.pendingReaps.Store(task.ID, "pending")
	gid, err := task.Store.AddGoal(map[string]any{"text": "original"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, body string
		handler      http.HandlerFunc
	}{
		{"POST", `{"text":"another"}`, s.addGoal},
		{"PATCH", `{"text":"edited"}`, s.editGoal},
		{"PATCH", `{"state":"abandoned","reason":"reviewed"}`, s.editGoal},
	} {
		req := httptest.NewRequest(tc.method, "/", strings.NewReader(tc.body))
		req.SetPathValue("id", task.ID)
		req.SetPathValue("gid", i64s(gid))
		rec := httptest.NewRecorder()
		tc.handler(rec, req)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "sandbox cleanup") {
			t.Errorf("goal change %s returned HTTP %d", tc.body, rec.Code)
		}
		if s.engine.inflightCount(task.ID) != 0 {
			t.Fatal("goal change left task busy")
		}
	}
	goals, err := task.Store.ListByKind(db.KindGoal, 10)
	if err != nil || len(goals) != 1 || goals[0].State != "open" || goalDTO(goals[0]).Text != "original" {
		t.Fatalf("goal changed during cleanup: count=%d err=%v", len(goals), err)
	}
}

func TestIdleReapReplacementGetsNewGrace(t *testing.T) {
	for _, lost := range []bool{false, true} {
		s, client := pausedReapFixture(t, "44")
		s.pausedSandboxSeen.Store("44", sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
		if lost {
			client.deleteErr = io.EOF
			s.reapStaleSandboxes(s.ctx)
			client.deleteErr = nil
		}
		before := len(client.deletedIDs())
		client.health.TaskGenerations["44"] = "worker-replacement"
		s.reapStaleSandboxes(s.ctx)
		if len(client.deletedIDs()) != before {
			t.Errorf("lost=%t: replacement inherited a cleanup", lost)
		}
		if _, pending := s.pendingReaps.Load("44"); pending {
			t.Error("replacement still gated by old cleanup")
		}
	}
}

func TestIdleReapDoesNotRepeatTerminalDelete(t *testing.T) {
	s, client := pausedReapFixture(t, "45")
	s.m.tasks["46"] = newTestTaskHandle("46", "done")
	client.health.TaskIDs = append(client.health.TaskIDs, "46")
	client.health.TaskGenerations["46"] = "worker"
	client.health.Workers = 2
	client.deleteErr = io.EOF
	s.reapStaleSandboxes(s.ctx)
	client.deleteErr = nil
	s.pausedSandboxSeen.Store("45", sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
	s.reapStaleSandboxes(s.ctx)
	if got := client.deletedIDs(); len(got) != 2 || got[0] != "46" || got[1] != "45" {
		t.Fatalf("expected one startup terminal delete and one periodic paused delete, got %v", got)
	}
}

func TestIdleReapConflictKeepsMarker(t *testing.T) {
	s, client := pausedReapFixture(t, "47")
	client.deleteErr = sandbox.ErrDockerUnavailable // HTTP 409 after partial removal
	s.pausedSandboxSeen.Store("47", sandboxIdleWindow{"first", time.Now().Add(-2 * time.Hour)})
	s.reapStaleSandboxes(s.ctx)
	if err := s.checkSandboxCleanup("47"); !errors.Is(err, errSandboxCleanupPending) {
		t.Fatalf("backend conflict allowed admission: %v", err)
	}
	// Recovery may find only a proxy. Its new token does not prove that
	// the failed removal finished.
	client.health.TaskGenerations["47"] = "residual"
	if err := s.checkSandboxCleanup("47"); !errors.Is(err, errSandboxCleanupPending) {
		t.Fatal("residual resources cleared the marker")
	}
	client.deleteErr = nil
	s.reapStaleSandboxes(s.ctx)
	if len(client.deletedIDs()) != 2 || s.checkSandboxCleanup("47") != nil {
		t.Fatal("successful cleanup did not settle the pending marker")
	}
}

func TestIdleReapIntentConflictPreservesHistory(t *testing.T) {
	s, task, _, _ := newArchiveSandboxFixture(t)
	task.updateLifecycle(func(st *taskLifecycleState) { st.Paused = true })
	s.sandboxClient = &recordingSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, Workers: 1, TaskIDs: []string{task.ID}}}
	s.pendingReaps.Store(task.ID, "pending")
	id, err := task.Store.AddIntent(map[string]any{"summary": "history"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for _, handler := range []http.HandlerFunc{s.rerunIntent, s.rerunBlocked} {
		if _, err := s.m.pg.Exec(`UPDATE exploration_nodes SET state='blocked', blocked_reason='unavailable',
			completed_at='2020-01-01T00:00:00Z' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.SetPathValue("id", task.ID)
		req.SetPathValue("iid", i64s(id))
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "sandbox cleanup") || s.engine.inflightCount(task.ID) != 0 {
			t.Errorf("expected cleanup conflict without a pending operation, got HTTP %d", rec.Code)
		}
		var unchanged bool
		if err := s.m.pg.QueryRow(`SELECT state='blocked' AND blocked_reason='unavailable'
			AND completed_at='2020-01-01T00:00:00Z' FROM exploration_nodes WHERE id=$1`, id).Scan(&unchanged); err != nil || !unchanged {
			t.Errorf("rejected request rewrote intent history: %v", err)
		}
	}
}

func TestIdleReapStartupWaitsForHealth(t *testing.T) {
	old := staleSandboxHealthAttempts
	staleSandboxHealthAttempts = 1
	t.Cleanup(func() { staleSandboxHealthAttempts = old })
	for _, legacy := range []bool{false, true} {
		s, client := pausedReapFixture(t, "48")
		s.m.tasks["48"] = newTestTaskHandle("48", "done")
		client.health.OK = false
		if legacy {
			client.health.TaskIDs, client.health.TaskGenerations, client.health.InventoryStatus = nil, nil, ""
		}
		s.reapStaleSandboxes(s.ctx)
		client.health.OK = true
		if !legacy {
			client.health.InventoryStatus = sandbox.InventoryIncomplete
			s.reapStaleSandboxes(s.ctx)
			if len(client.deletedIDs()) != 0 {
				t.Fatal("terminal cleanup used an incomplete inventory")
			}
			client.health.InventoryStatus = sandbox.InventoryComplete
		}
		client.deleteErr = io.EOF
		s.reapStaleSandboxes(s.ctx)
		s.reapStaleSandboxes(s.ctx)
		if ids := client.deletedIDs(); len(ids) != 1 || ids[0] != "48" {
			t.Fatalf("legacy=%t, expected exactly one terminal attempt after recovery, got %v", legacy, ids)
		}
	}
}

func TestIdleReapColdAdmissionOnlyReadsOwnMarker(t *testing.T) {
	s, task, _, _ := newArchiveSandboxFixture(t)
	const other = "9000000000000000000"
	if _, err := s.m.pg.Exec(`INSERT INTO scheduler_state(key,value) VALUES ($1,'other')`, reapKeyPrefix+other); err != nil {
		t.Fatal(err)
	}
	defer s.m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, reapKeyPrefix+other)
	if err := s.checkSandboxCleanup(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, loaded := s.pendingReaps.Load(other); loaded {
		t.Fatal("unrelated admission loaded all cleanup markers")
	}
	canceled, cancel := context.WithCancel(s.ctx)
	cancel()
	s.reapStaleSandboxes(canceled)
	s.ctx = canceled
	unlock, err := s.lockTaskControl(task, "bootstrap")
	if err != nil {
		t.Fatalf("fresh task depended on marker storage: %v", err)
	}
	unlock()
	s.pendingReaps.Store(task.ID, "local")
	if unlock, err := s.lockTaskControl(task, "bootstrap"); err == nil {
		unlock()
		t.Fatal("bootstrap ignored a local cleanup")
	}
	s.pendingReaps.Delete(task.ID)
	s.ctx = t.Context()
	client := &recordingSandboxClient{health: sandbox.HealthResponse{
		OK: true, Docker: true, Workers: 1, TaskIDs: []string{other}, InventoryStatus: sandbox.InventoryComplete,
	}}
	s.sandboxClient = client
	s.reapStaleSandboxes(t.Context())
	if ids := client.deletedIDs(); len(ids) != 1 || ids[0] != other {
		t.Fatalf("failed database read consumed startup orphan sweep: %v", ids)
	}
}

func TestIdleReapIncompleteInventoryRetainsMarker(t *testing.T) {
	runner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"ok":true,"docker":true,"workers":0,"inventory_status":"incomplete"}`)
	}))
	defer runner.Close()
	s, _ := pausedReapFixture(t, "49")
	s.sandboxClient = sandbox.NewClient(runner.URL, "")
	s.pendingReaps.Store("49", "original:worker-a")
	if err := s.checkSandboxCleanup("49"); !errors.Is(err, errSandboxCleanupPending) {
		t.Error("healthy ping after failed adoption released admission")
	}
	s.reapStaleSandboxes(s.ctx)
	if _, ok := s.pendingReaps.Load("49"); !ok {
		t.Error("incomplete inventory retired a pending cleanup")
	}
}

func TestIdleReapTerminalNotFoundRetainsMarker(t *testing.T) {
	s, client := pausedReapFixture(t, "50")
	s.m.tasks["50"] = newTestTaskHandle("50", "done")
	s.pendingReaps.Store("50", "original:worker-a")
	client.deleteErr = sandbox.ErrNotFound
	s.releaseTaskSandboxWhenQuiet(s.ctx, "50")
	if _, ok := s.pendingReaps.Load("50"); !ok || len(client.deletedIDs()) != 1 {
		t.Fatal("terminal 404 cannot confirm removal after failed discovery")
	}
}
