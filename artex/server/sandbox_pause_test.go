package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestSandboxToolTimeoutDoesNotPauseTask(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	var calls atomic.Int32
	runner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte(`{"exit_code":124,"timed_out":true,"stdout":"partial"}`))
		} else {
			_, _ = w.Write([]byte(`{"exit_code":0,"stdout":"next command"}`))
		}
	}))
	defer runner.Close()
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	agent.SetSandboxExecutor(&agent.SandboxExecutor{
		Mode: sandbox.ModeRequired, Runner: sandbox.NewClient(runner.URL, "fixture"),
		OnUnavailable: s.pauseTaskForSandboxFailure,
	})
	ctx := agent.WithSandboxRunInfo(s.engine.execContextFor(t.Context(), task.ID), agent.SandboxRunInfo{TaskID: task.ID})
	res, err := agent.ExecInSandbox(ctx, []string{"sleep", "60"}, "", 1, nil)
	if err != nil || !res.TimedOut || res.ExitCode != 124 || res.Stdout != "partial" {
		t.Fatalf("timeout result lost: %+v, %v", res, err)
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || stored == nil || stored.Paused || task.lifecycleSnapshot().Paused || s.engine.IsPaused(task.ID) {
		t.Fatalf("tool timeout paused task: %+v, %v", stored, err)
	}
	res, err = agent.ExecInSandbox(ctx, []string{"true"}, "", 1000, nil)
	if err != nil || res.ExitCode != 0 || res.Stdout != "next command" || calls.Load() != 2 {
		t.Fatalf("task could not continue after timeout: %+v, %v (calls=%d)", res, err, calls.Load())
	}
}

func TestSandboxCanceledRunDoesNotPauseTask(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	for _, before := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		stub := &stubSandboxClient{execFn: func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
			calls++
			cancel()
			return sandbox.ExecResponse{}, sandbox.ErrRunnerUnavailable
		}}
		agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: stub, OnUnavailable: func(string, error) { t.Error("canceled run paused task") }})
		if before {
			cancel()
		}
		ctx = agent.WithSandboxRunInfo(ctx, agent.SandboxRunInfo{TaskID: "1"})
		if _, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err == nil {
			t.Fatal("cancellation returned success")
		}
		if before && calls != 0 {
			t.Fatal("already canceled run reached runner")
		}
		cancel()
	}
}

func newSandboxPauseTestTask(t *testing.T) (*Manager, *Server, *Task) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("sandbox pause regression", "test lifecycle only", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid := mustTaskID(t, task.ID)
	t.Cleanup(func() {
		// A failure test closes the manager connection. Cleanup uses its own handle.
		dsn, _, err := db.DSN()
		if err != nil {
			t.Error(err)
			return
		}
		pg, err := db.Open(dsn)
		if err != nil {
			t.Error(err)
			return
		}
		defer pg.Close()
		if err := pg.DeleteTask(tid); err != nil {
			t.Error(err)
		}
	})
	return m, newAdmissionTestServer(m, nil), task
}

func TestSandboxFailurePersistsPauseAndCanResume(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	ctx := s.engine.execContextFor(context.Background(), task.ID)
	s.pauseTaskForSandboxFailure(task.ID, sandbox.ErrRunnerUnavailable)
	if !task.lifecycleSnapshot().Paused || !s.engine.IsPaused(task.ID) {
		t.Fatal("pause not reflected in lifecycle and engine")
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || stored == nil || !stored.Paused || stored.Queued {
		t.Fatalf("persisted pause=%+v err=%v", stored, err)
	}
	if !errors.Is(context.Cause(ctx), agent.AbortSandboxUnavailable) || !taskExecutionPaused(context.Cause(ctx)) {
		t.Fatalf("wrong cause: %v", context.Cause(ctx))
	}
	if _, err := s.applyTaskControl(task, "resume"); err != nil {
		t.Fatal(err)
	}
	if task.lifecycleSnapshot().Paused || s.engine.IsPaused(task.ID) {
		t.Fatal("resume left task paused")
	}
	stored, err = m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || stored == nil || stored.Paused {
		t.Fatalf("resume not persisted: %+v %v", stored, err)
	}
}

// A runner transport timeout is not the task's deadline: while the task
// context is alive, a wrapped context.DeadlineExceeded from the runner stays a
// runner failure (#1295 review).
func TestSandboxTransportTimeoutKeepsRunnerCause(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	stub := &stubSandboxClient{execFn: func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		return sandbox.ExecResponse{}, fmt.Errorf("%w: %w", sandbox.ErrRunnerUnavailable, context.DeadlineExceeded)
	}}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: stub, OnUnavailable: s.pauseTaskForSandboxFailure})
	ctx := agent.WithSandboxRunInfo(s.engine.execContextFor(t.Context(), task.ID), agent.SandboxRunInfo{TaskID: task.ID})
	if _, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err == nil {
		t.Fatal("transport timeout returned success")
	}
	if !s.engine.IsPaused(task.ID) || !task.lifecycleSnapshot().Paused {
		t.Fatal("transport timeout pause not reflected in lifecycle and engine")
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || stored == nil || !stored.Paused {
		t.Fatalf("persisted pause=%+v err=%v", stored, err)
	}
	if cause := context.Cause(ctx); !errors.Is(cause, agent.AbortSandboxUnavailable) || !taskExecutionPaused(cause) {
		t.Fatalf("pause cause = %v, want the runner-unavailable cause", cause)
	}
}

// A real HTTP client timeout is a transport failure, not the task deadline,
// while the task context still has an hour left (#1295 review).
func TestSandboxHTTPTransportTimeoutKeepsRunnerCause(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	runner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(250 * time.Millisecond)
		_, _ = w.Write([]byte(`{"exit_code":0}`))
	}))
	defer runner.Close()
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	agent.SetSandboxExecutor(&agent.SandboxExecutor{
		Mode:          sandbox.ModeRequired,
		Runner:        &httpTimeoutRunner{url: runner.URL, client: &http.Client{Timeout: 50 * time.Millisecond}},
		OnUnavailable: s.pauseTaskForSandboxFailure,
	})
	taskCtx := s.engine.execContextFor(t.Context(), task.ID)
	ctx, cancel := context.WithTimeout(taskCtx, time.Hour)
	defer cancel()
	ctx = agent.WithSandboxRunInfo(ctx, agent.SandboxRunInfo{TaskID: task.ID})
	if _, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err == nil {
		t.Fatal("HTTP transport timeout returned success")
	}
	if !s.engine.IsPaused(task.ID) || !task.lifecycleSnapshot().Paused {
		t.Fatal("HTTP transport timeout pause not reflected in lifecycle and engine")
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || stored == nil || !stored.Paused {
		t.Fatalf("persisted pause=%+v err=%v", stored, err)
	}
	if cause := context.Cause(taskCtx); !errors.Is(cause, agent.AbortSandboxUnavailable) || !taskExecutionPaused(cause) {
		t.Fatalf("pause cause = %v, want the runner-unavailable cause", cause)
	}
}

type httpTimeoutRunner struct {
	url    string
	client *http.Client
}

func (r *httpTimeoutRunner) Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return sandbox.ExecResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url+"/v1/tasks/"+taskID+"/exec", bytes.NewReader(body))
	if err != nil {
		return sandbox.ExecResponse{}, err
	}
	resp, err := r.client.Do(httpReq)
	if err != nil {
		return sandbox.ExecResponse{}, fmt.Errorf("%w: %w", sandbox.ErrRunnerUnavailable, err)
	}
	resp.Body.Close()
	return sandbox.ExecResponse{}, nil
}

func (r *httpTimeoutRunner) CancelExec(context.Context, string, string) error { return nil }

// A run's own deadline expiring must not pause the task: the context error is
// not a runner outage (#1295).
func TestSandboxExpiredDeadlineDoesNotPauseTask(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	var calls int
	stub := &stubSandboxClient{execFn: func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		calls++
		return sandbox.ExecResponse{}, sandbox.ErrRunnerUnavailable
	}}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: stub, OnUnavailable: func(string, error) { t.Error("expired run deadline paused task") }})
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	ctx = agent.WithSandboxRunInfo(ctx, agent.SandboxRunInfo{TaskID: "1"})
	if _, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context deadline exceeded", err)
	}
	if calls != 0 {
		t.Fatal("expired run deadline reached the runner")
	}
}

func TestSandboxFailureStaysPausedWhenPersistenceFails(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	ctx := s.engine.execContextFor(context.Background(), task.ID)
	chat, cancel := context.WithCancelCause(context.Background())
	defer cancel(context.Canceled)
	s.chatCancel[task.ID] = cancel
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}
	s.pauseTaskForSandboxFailure(task.ID, sandbox.ErrDockerUnavailable)
	if !s.engine.IsPaused(task.ID) || !errors.Is(context.Cause(ctx), agent.AbortSandboxUnavailable) {
		t.Fatal("failed persistence lifted safety pause")
	}
	if !errors.Is(context.Cause(chat), agent.AbortSandboxUnavailable) {
		t.Fatal("main chat still active after safety pause")
	}
}

func TestSandboxLegacyPauseCanResumeButQueueCannot(t *testing.T) {
	for _, queued := range []bool{false, true} {
		name := "legacy"
		if queued {
			name = "queue"
		}
		t.Run(name, func(t *testing.T) {
			m, s, task := newSandboxPauseTestTask(t)
			defer restoreConcurrencySetting(t, m)()
			if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
				t.Fatal(err)
			}
			if queued {
				if err := m.EnqueueTask(task.ID, "bootstrap"); err != nil {
					t.Fatal(err)
				}
			}
			s.engine.Pause(task.ID, agent.AbortSandboxUnavailable)
			_, err := s.applyTaskControl(task, "resume")
			if queued {
				if err == nil || !s.engine.IsPaused(task.ID) || !task.lifecycleSnapshot().Queued {
					t.Fatal("resume bypassed queue barrier")
				}
			} else if err != nil || s.engine.IsPaused(task.ID) {
				t.Fatalf("legacy resume failed: %v", err)
			}
		})
	}
}

func TestSandboxFailureHonorsExistingControlBarriers(t *testing.T) {
	for _, state := range []string{"paused", "terminal", "deleting", "queued"} {
		t.Run(state, func(t *testing.T) {
			m, s, task := newSandboxPauseTestTask(t)
			ctx := s.engine.execContextFor(context.Background(), task.ID)
			switch state {
			case "paused":
				if _, err := s.applyTaskControl(task, "pause"); err != nil {
					t.Fatal(err)
				}
			case "terminal":
				if err := m.SetTaskStatus(task.ID, "done"); err != nil {
					t.Fatal(err)
				}
			case "deleting":
				s.engine.BeginDelete(task.ID)
			case "queued":
				if err := m.EnqueueTask(task.ID, "bootstrap"); err != nil {
					t.Fatal(err)
				}
				s.engine.Pause(task.ID, agent.AbortPausedRaceGuard)
			}
			s.pauseTaskForSandboxFailure(task.ID, sandbox.ErrRunnerUnavailable)
			switch state {
			case "paused":
				if !errors.Is(context.Cause(ctx), agent.AbortPausedByUser) {
					t.Fatal("user pause cause replaced")
				}
			case "terminal":
				if s.engine.IsPaused(task.ID) || task.lifecycleSnapshot().Paused {
					t.Fatal("terminal task paused")
				}
			case "deleting":
				if !errors.Is(context.Cause(ctx), agent.AbortTaskDeleted) || task.lifecycleSnapshot().Paused {
					t.Fatal("deletion barrier changed")
				}
			case "queued":
				if !task.lifecycleSnapshot().Paused || task.lifecycleSnapshot().Queued {
					t.Fatal("safety pause did not dequeue task")
				}
			}
		})
	}
}
