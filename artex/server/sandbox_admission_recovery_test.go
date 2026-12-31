package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

type unconfirmedDeleteClient struct{ memoryMissingWorker }

func (unconfirmedDeleteClient) Delete(context.Context, string) (sandbox.DeleteResponse, error) {
	return sandbox.DeleteResponse{}, nil
}

func TestWorkerMemoryProfileDeleteRequiresConfirmation(t *testing.T) {
	s, c, a, b := heavyPairWithGoals(t)
	if err := s.m.EnqueueTask(b.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	s.engine.started.Store(a.ID, true)
	c.deleteErr = sandbox.ErrNotFound
	client := memoryMissingWorker{c}
	s.engine.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
	remove := func() int {
		req := httptest.NewRequest(http.MethodDelete, "/api/tasks/"+a.ID, strings.NewReader(`{"delete_files":true}`))
		req.SetPathValue("id", a.ID)
		rec := httptest.NewRecorder()
		s.pgDeleteTask(rec, req)
		return rec.Code
	}
	checkHeld := func() {
		t.Helper()
		code := remove()
		s.reconcileConcurrency()
		row, err := s.m.pg.GetTask(mustTaskID(t, a.ID))
		if code != http.StatusServiceUnavailable || err != nil || row == nil || s.engine.IsDeleting(a.ID) ||
			s.engine.IsPaused(a.ID) || s.m.ResolveTask(a.ID) != a || s.engine.Started(b.ID) {
			t.Fatalf("unconfirmed deletion returned HTTP %d, original row present=%v, successor started=%v, err=%v", code, row != nil, s.engine.Started(b.ID), err)
		}
	}
	s.sandboxClient = client
	c.health.InventoryStatus = sandbox.InventoryIncomplete
	checkHeld()
	c.health.InventoryStatus, c.health.Workers, c.health.TaskIDs = sandbox.InventoryComplete, 1, []string{a.ID}
	checkHeld()
	c.health.Workers, c.health.TaskIDs = 0, nil
	s.sandboxClient = unconfirmedDeleteClient{client}
	checkHeld()
	s.sandboxClient = client
	if code := remove(); code != http.StatusOK {
		t.Fatalf("confirmed absence returned HTTP %d", code)
	}
	s.reconcileConcurrency()
	if !s.engine.Started(b.ID) || s.m.ResolveTask(a.ID) != nil {
		t.Fatal("confirmed deletion did not release the slot")
	}
}

func TestWorkerMemoryProfileParkingMirrorsPause(t *testing.T) {
	s, _, a, b := heavyPairWithGoals(t)
	client := &stubSandboxClient{health: memoryHeavyHealth()}
	s.engine.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
	s.engine.started.Store(a.ID, true)
	s.engine.SetAuthoritativeAgentResolver(func(task *Task) (*agent.Planner, *agent.Worker) {
		if task == a {
			return nil, nil
		}
		return new(agent.Planner), new(agent.Worker)
	})
	if err := s.m.EnqueueTask(b.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec("UPDATE tasks SET paused=true WHERE id=$1", mustTaskID(t, a.ID)); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		s.reconcileConcurrency()
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	if !a.lifecycleSnapshot().Paused || a.localPauseIncomplete || !s.engine.IsPaused(a.ID) || !s.engine.Started(b.ID) {
		t.Fatal("a persisted pause blocked the next task after confirmed cleanup")
	}
	if len(client.kills) != 1 || client.kills[0] != a.ID {
		t.Fatalf("expected one stop for the parked task, got %v", client.kills)
	}
}

func TestWorkerMemoryProfileLateFollowupPreservesPause(t *testing.T) {
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
	s, c, tasks := memoryAdmissionFixture(t, "heavy")
	task := tasks[0]
	s.ctx = t.Context()
	c.health = memoryHeavyHealth()
	s.engine.started.Store(task.ID, true)
	probe := &memoryBlockingProbe{c, make(chan struct{}), make(chan struct{})}
	s.engine.SetSandbox(probe, sandbox.ModeRequired, t.TempDir())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.reviveTaskFromAgent(task)
	}()
	<-probe.entered
	_, err := s.applyTaskControl(task, "pause")
	close(probe.release)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	saved, err := s.m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || saved == nil || !saved.Paused || !task.lifecycleSnapshot().Paused || !s.engine.IsPaused(task.ID) {
		t.Fatalf("the follow-up overrode a newer pause: %v", err)
	}
}

func TestWorkerMemoryProfilePendingParkSurvivesDeleteRollback(t *testing.T) {
	s, c, a, b := heavyPairWithGoals(t)
	s.engine.started.Store(a.ID, true)
	if err := s.m.EnqueueTask(b.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	constraint := "reject_park_" + a.ID
	if _, err := s.m.pg.Exec("ALTER TABLE tasks ADD CONSTRAINT " + constraint + " CHECK (NOT queued OR id <> " + a.ID + ") NOT VALID"); err != nil {
		t.Fatal(err)
	}
	drop := "ALTER TABLE tasks DROP CONSTRAINT IF EXISTS " + constraint
	t.Cleanup(func() { _, _ = s.m.pg.Exec(drop) })
	client := &stubSandboxClient{health: memoryHeavyHealth()}
	s.engine.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
	if err := s.parkSandboxTask(t.Context(), a, "resume", agent.AbortPausedOnReload); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	if len(client.kills) != 1 || !s.engine.Started(b.ID) || !s.engine.IsPaused(a.ID) {
		t.Fatal("a failed write retried worker cleanup or retained a confirmed slot")
	}
	c.health.InventoryStatus = sandbox.InventoryIncomplete
	c.deleteErr = sandbox.ErrNotFound
	req := httptest.NewRequest(http.MethodDelete, "/api/tasks/"+a.ID, nil)
	req.SetPathValue("id", a.ID)
	rec := httptest.NewRecorder()
	s.pgDeleteTask(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !s.engine.IsPaused(a.ID) || s.engine.IsDeleting(a.ID) {
		t.Fatalf("failed delete returned HTTP %d and lost the queue barrier", rec.Code)
	}
	if _, err := s.m.pg.Exec(drop); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	if st := a.lifecycleSnapshot(); !st.Queued || st.QueueMode != "resume" || !s.engine.IsPaused(a.ID) {
		t.Fatalf("pending queue write was lost: %+v", st)
	}
}

func TestWorkerMemoryProfileLateChatPreservesPause(t *testing.T) {
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
	s, c, tasks := memoryAdmissionFixture(t, "heavy")
	task := tasks[0]
	s.ctx = t.Context()
	c.health = memoryHeavyHealth()
	s.engine.started.Store(task.ID, true)
	s.llmOn, s.llmProv = true, &scriptedLLMProvider{}
	s.taskAgents = map[string]*taskAgentBundle{task.ID: {}}
	probe := &memoryBlockingProbe{c, make(chan struct{}), make(chan struct{})}
	s.sandboxClient = probe
	done := make(chan error, 1)
	go func() {
		_, _, err := s.startTaskChat(task, taskChatTurn{Message: "status"})
		done <- err
	}()
	<-probe.entered
	_, err := s.applyTaskControl(task, "pause")
	close(probe.release)
	chatErr := <-done
	if err != nil || chatErr == nil || s.chatTurnSeq != 0 {
		t.Fatalf("late request started a chat after pause: pause=%v chat=%v", err, chatErr)
	}
}
