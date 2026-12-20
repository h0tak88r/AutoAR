package hunt

import (
	"context"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// blockingWorker signals when it starts, then blocks until the context is
// cancelled — so a test can Stop the run while a worker is mid-flight.
type blockingWorker struct{ started chan struct{} }

func (w *blockingWorker) Execute(ctx context.Context, runID string, intent *db.HuntNode) (int, error) {
	w.started <- struct{}{}
	<-ctx.Done()
	return 0, ctx.Err()
}

func TestServiceRunsToCompletion(t *testing.T) {
	newTestDB(t)
	run, err := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(2)
	svc.newEngine = func(string) *Engine {
		return &Engine{Planner: &fakePlanner{intents: 2}, Worker: fakeWorker{}, Validator: fakeValidator{}}
	}
	done := make(chan string, 1)
	svc.OnDone = func(_ string, status string, _ error) { done <- status }

	if err := svc.Start(run.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(run.ID); err != ErrAlreadyRunning {
		t.Errorf("double Start err = %v, want ErrAlreadyRunning", err)
	}

	select {
	case status := <-done:
		if status != db.RunDone {
			t.Fatalf("terminal status = %q, want done", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not finish in time")
	}
	if svc.IsRunning(run.ID) {
		t.Error("run should not be listed running after it finished")
	}
	got, _ := db.GetRun(run.ID)
	if got.Status != db.RunDone {
		t.Errorf("stored run status = %q, want done", got.Status)
	}
}

func TestServiceStopPauses(t *testing.T) {
	newTestDB(t)
	run, err := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(1)
	bw := &blockingWorker{started: make(chan struct{}, 1)}
	svc.newEngine = func(string) *Engine {
		return &Engine{Planner: &fakePlanner{intents: 1}, Worker: bw, Validator: fakeValidator{}}
	}
	done := make(chan string, 1)
	svc.OnDone = func(_ string, status string, _ error) { done <- status }

	if err := svc.Start(run.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case <-bw.started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never started")
	}
	if !svc.IsRunning(run.ID) {
		t.Error("run should be listed running")
	}
	if !svc.Stop(run.ID) {
		t.Error("Stop should report the run was running")
	}
	select {
	case status := <-done:
		if status != db.RunPaused {
			t.Fatalf("terminal status = %q, want paused", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop in time")
	}
}
