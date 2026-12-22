package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

type recordingSandboxClient struct {
	mu      sync.Mutex
	health  sandbox.HealthResponse
	deleted []string
	onDel   func(taskID string)
}

func (c *recordingSandboxClient) Health(context.Context) (sandbox.HealthResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.health, nil
}

func (c *recordingSandboxClient) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}

func (c *recordingSandboxClient) CancelExec(context.Context, string, string) error { return nil }

func (c *recordingSandboxClient) Kill(context.Context, string) (sandbox.KillResponse, error) {
	return sandbox.KillResponse{}, nil
}

func (c *recordingSandboxClient) Delete(_ context.Context, taskID string) (sandbox.DeleteResponse, error) {
	c.mu.Lock()
	c.deleted = append(c.deleted, taskID)
	cb := c.onDel
	c.mu.Unlock()
	if cb != nil {
		cb(taskID)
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

func TestReleaseFinishedTaskSandboxNoopInOffMode(t *testing.T) {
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
