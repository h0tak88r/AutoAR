package server

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

func TestChaosConcurrentDoubleCancel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := NewEngine(nil)
		task := e.execContextFor(t.Context(), "t1")
		work, cancel := context.WithCancelCause(task)
		defer cancel(nil)
		e.registerWork(42, cancel)

		start := make(chan struct{})
		results := make(chan error, 2)
		for range 2 {
			go func() {
				<-start
				results <- e.ControlWork(t.Context(), 42, "cancel")
			}()
		}
		close(start)
		synctest.Wait()
		// One caller must still be waiting for the worker's final write.
		if len(results) != 1 || !errors.Is(<-results, errWorkControlConflict) {
			t.Fatal("expected one conflict and one pending cancellation")
		}
		if !errors.Is(context.Cause(work), agent.AbortWorkCancelledByUser) || task.Err() != nil {
			t.Fatalf("wrong cancellation scope: work=%v task=%v", context.Cause(work), task.Err())
		}
		action, complete := e.detachWork(42)
		if action != "cancel" {
			t.Fatalf("winning control = %q", action)
		}
		complete(nil)
		if err := <-results; err != nil {
			t.Fatalf("winning cancel: %v", err)
		}
		if err := e.ControlWork(t.Context(), 42, "cancel"); !errors.Is(err, errWorkControlConflict) {
			t.Fatalf("settled work still controllable: %v", err)
		}
	})
}

func TestChaosConcurrentPauseResume(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatal(err)
	}
	s.engine.started.Store(task.ID, true)
	runner := &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
	s.engine.SetSandbox(runner, sandbox.ModeRequired, "")
	old := s.engine.execContextFor(t.Context(), task.ID)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Hold the pause between cancelling the old worker and persisting the
	// pause. A concurrent resume must serialize behind this same transition.
	m.taskStateMu.Lock()
	paused := make(chan error, 1)
	go func() {
		_, err := s.applyTaskControl(task, "pause")
		paused <- err
	}()
	select {
	case <-old.Done():
	case <-ctx.Done():
		m.taskStateMu.Unlock()
		t.Fatal("pause did not stop the original worker")
	}
	resuming := make(chan struct{})
	resumed := make(chan error, 1)
	go func() {
		close(resuming)
		_, err := s.applyTaskControl(task, "resume")
		resumed <- err
	}()
	<-resuming
	m.taskStateMu.Unlock()
	for _, result := range []<-chan error{paused, resumed} {
		select {
		case err := <-result:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("pause/resume did not settle")
		}
	}

	record, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || record == nil {
		t.Fatalf("reload task: %v", err)
	}
	live := task.lifecycleSnapshot()
	if record.Status != "running" || live.Status != record.Status || record.Paused || record.Queued ||
		live.Paused || live.Queued || s.engine.IsPaused(task.ID) {
		t.Fatalf("inconsistent resume: db=%s paused=%v queued=%v live=%+v enginePaused=%v",
			record.Status, record.Paused, record.Queued, live, s.engine.IsPaused(task.ID))
	}
	fresh := s.engine.execContextFor(t.Context(), task.ID)
	if !errors.Is(context.Cause(old), agent.AbortPausedByUser) || fresh.Err() != nil || s.engine.inflightCount(task.ID) != 0 {
		t.Fatalf("old=%v fresh=%v inflight=%d", context.Cause(old), fresh.Err(), s.engine.inflightCount(task.ID))
	}
}
