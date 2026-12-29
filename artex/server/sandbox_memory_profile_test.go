package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestCheckSandboxWorkerMemoryProfile(t *testing.T) {
	t.Parallel()
	stub := &stubSandboxClient{health: memoryHeavyHealth()}
	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: stub}
	if err := s.checkSandboxWorkerMemoryProfile(context.Background(), "standard"); err != nil {
		t.Fatalf("standard profile rejected: %v", err)
	}
	if err := s.checkSandboxWorkerMemoryProfile(context.Background(), "heavy"); err != nil {
		t.Fatalf("enabled heavy profile rejected: %v", err)
	}
	stub.health.WorkerMemoryProfiles.HeavyEnabled = false
	if err := s.checkSandboxWorkerMemoryProfile(context.Background(), "heavy"); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("disabled heavy profile error = %v", err)
	}
	stub.health.WorkerMemoryProfiles = nil
	if err := s.checkSandboxWorkerMemoryProfile(context.Background(), "heavy"); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("unsupported heavy profile error = %v", err)
	}
	s.sandboxMode = sandbox.ModeOff
	if err := s.checkSandboxWorkerMemoryProfile(context.Background(), "heavy"); err == nil || !strings.Contains(err.Error(), "ARTEX_SANDBOX=required") {
		t.Fatalf("sandbox-off heavy profile error = %v", err)
	}
}

func TestHeavyConcurrencyLimitEnv(t *testing.T) {
	m := &Manager{}
	for raw, want := range map[string]int{"": 0, "0": 0, "1": 1, "2": 2, "bad": 0, "-1": 0, "101": 0} {
		t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", raw)
		if got := m.HeavyConcurrencyLimit(); got != want {
			t.Errorf("HeavyConcurrencyLimit(%q) = %d, want %d", raw, got, want)
		}
	}
}

func TestGetWorkerMemoryProfilesEndpoint(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                string
		resp                sandbox.HealthResponse
		err                 error
		required, available bool
	}{
		{"enabled", memoryHeavyHealth(), nil, true, true},
		{"sandbox off", memoryHeavyHealth(), nil, false, false},
		{"legacy health", sandbox.HealthResponse{OK: true, Docker: true}, nil, true, false},
		{"missing standard limit", sandbox.HealthResponse{OK: true, Docker: true, WorkerMemoryProfiles: &sandbox.WorkerMemoryProfilesHealth{HeavyMiB: 6144, HeavyEnabled: true}}, nil, true, false},
		{"equal limits", sandbox.HealthResponse{OK: true, Docker: true, WorkerMemoryProfiles: &sandbox.WorkerMemoryProfilesHealth{StandardMiB: 4096, HeavyMiB: 4096, HeavyEnabled: true}}, nil, true, false},
		{"unhealthy docker", sandbox.HealthResponse{OK: true, Docker: false}, nil, true, false},
		{"disabled heavy", sandbox.HealthResponse{OK: true, Docker: true, WorkerMemoryProfiles: &sandbox.WorkerMemoryProfilesHealth{StandardMiB: 4096, HeavyMiB: 6144, HeavyEnabled: false}}, nil, true, false},
		{"runner error", sandbox.HealthResponse{}, errors.New("unavailable"), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &stubSandboxClient{health: tc.resp, healthEr: tc.err}
			s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: stub}
			if !tc.required {
				s.sandboxMode = sandbox.ModeOff
			}
			rec := httptest.NewRecorder()
			s.getWorkerMemoryProfiles(rec, httptest.NewRequest("GET", "/api/sandbox/worker-memory-profiles", nil))
			if rec.Code != 200 {
				t.Fatalf("status = %d", rec.Code)
			}
			var got map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got["heavy_available"] != tc.available || got["sandbox_required"] != tc.required {
				t.Fatalf("response = %v", got)
			}
			if tc.available && (got["heavy_mib"] != float64(6144) || got["standard_mib"] != float64(4096)) {
				t.Fatalf("limits = %v", got)
			}
		})
	}
}

func memoryHeavyHealth() sandbox.HealthResponse {
	return sandbox.HealthResponse{OK: true, Docker: true, WorkerMemoryProfiles: &sandbox.WorkerMemoryProfilesHealth{StandardMiB: 4096, HeavyEnabled: true, HeavyMiB: 6144}}
}

func memoryAdmissionFixture(t *testing.T, profiles ...string) (*Server, *recordingSandboxClient, []*Task) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	db.SkipPGUnavailable(t, err)
	t.Cleanup(func() { _ = m.Close() })
	t.Cleanup(restoreConcurrencySetting(t, m))
	if err := m.SetConcurrency(false, 1); err != nil {
		t.Fatal(err)
	}
	s := newAdmissionTestServer(m, nil)
	c := &recordingSandboxClient{}
	s.sandboxMode, s.sandboxClient = sandbox.ModeRequired, c
	s.reapsRestored.Store(true)
	s.engine.SetSandbox(c, sandbox.ModeRequired, t.TempDir())
	var tasks []*Task
	for _, profile := range profiles {
		task, err := m.CreateTaskWithOptions("memory admission", "example", db.TaskCreateOptions{WorkerMemoryProfile: profile})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		tasks = append(tasks, task)
	}
	t.Cleanup(func() {
		s.conversationWG.Wait()
		if err := s.engine.Wait(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return s, c, tasks
}

// Drop the in-memory handles so restore must reload the persisted task rows.
func reloadMemoryTasks(s *Server, tasks []*Task) {
	s.m.mu.Lock()
	for _, task := range tasks {
		delete(s.m.tasks, task.ID)
	}
	s.m.mu.Unlock()
	s.restoreTaskRuntimes()
}

func heavyPairWithGoals(t *testing.T) (*Server, *recordingSandboxClient, *Task, *Task) {
	t.Helper()
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
	s, c, tasks := memoryAdmissionFixture(t, "heavy", "heavy")
	c.health = memoryHeavyHealth()
	for _, task := range tasks {
		s.skipGoalDecomposition(task)
	}
	return s, c, tasks[0], tasks[1]
}

func TestWorkerMemoryProfileOutagePreservesQueue(t *testing.T) {
	s, c, tasks := memoryAdmissionFixture(t, "standard", "standard", "heavy")
	var position []int64
	for _, task := range tasks {
		queued, err := s.admitTask(task, "resume")
		if err != nil || !queued {
			t.Errorf("admission while unavailable: queued=%v err=%v", queued, err)
		}
		position = append(position, task.lifecycleSnapshot().QueuedAt)
	}
	before := c.healthCallCount()
	s.reconcileConcurrency()
	if n := c.healthCallCount() - before; n != 1 {
		t.Errorf("health probes in one pass = %d", n)
	}
	for i, task := range tasks {
		if st := task.lifecycleSnapshot(); !st.Queued || st.QueuedAt == 0 || st.QueuedAt != position[i] {
			t.Errorf("lost FIFO position: %+v", st)
		}
	}
	c.health = sandbox.HealthResponse{OK: true, Docker: true}
	s.reconcileConcurrency()
	if !s.engine.Started(tasks[0].ID) || !s.engine.Started(tasks[1].ID) || !tasks[2].lifecycleSnapshot().Queued {
		t.Fatal("legacy runner must start only standard tasks")
	}
}

func TestWorkerMemoryProfileActiveDoesNotAdmit(t *testing.T) {
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
	s, c, tasks := memoryAdmissionFixture(t, "heavy", "heavy", "standard")
	c.health = memoryHeavyHealth()
	a, b := tasks[0], tasks[1]
	s.engine.started.Store(a.ID, true)
	for _, task := range tasks[1:] {
		w := httptest.NewRecorder()
		s.setActive(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"`+task.ID+`"}`)))
		if w.Code != 200 || s.engine.Started(task.ID) {
			t.Fatalf("view started %s task before bootstrap: status=%d", task.WorkerMemoryProfile, w.Code)
		}
	}
	s.engine.SetAuthoritativeAgentResolver(nil)
	if s.hasExecutionSlot(b, false) {
		t.Fatal("running task released its slot before being paused")
	}
	if queued, err := s.admitTask(b, "resume"); err != nil || !queued {
		t.Fatalf("second heavy task: queued=%v err=%v", queued, err)
	}
}

func TestWorkerMemoryProfileBootstrapRetryResumes(t *testing.T) {
	s, _, tasks := memoryAdmissionFixture(t, "heavy")
	s.ctx = t.Context()
	task := tasks[0]
	s.skipGoalDecomposition(task)
	s.startTaskEngine(task)
	if st := task.lifecycleSnapshot(); !st.Queued || st.QueueMode != "resume" || !s.engine.IsPaused(task.ID) {
		t.Fatalf("post-decomposition retry: %+v", st)
	}
}

func TestWorkerMemoryProfileRetryQueueWrite(t *testing.T) {
	s, _, tasks := memoryAdmissionFixture(t, "heavy", "heavy", "standard")
	s.ctx = t.Context()
	// Reject only these tasks' queue writes while allowing goal creation.
	ids := fmt.Sprintf("%d,%d,%d", mustTaskID(t, tasks[0].ID), mustTaskID(t, tasks[1].ID), mustTaskID(t, tasks[2].ID))
	constraint := "reject_queue_" + tasks[0].ID
	if _, err := s.m.pg.Exec("ALTER TABLE tasks ADD CONSTRAINT " + constraint + " CHECK (NOT queued OR id NOT IN (" + ids + ")) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	drop := "ALTER TABLE tasks DROP CONSTRAINT IF EXISTS " + constraint
	t.Cleanup(func() { _, _ = s.m.pg.Exec(drop) })
	// A newly published task can fail its first admission before it has goals.
	if _, err := s.admitTask(tasks[2], "bootstrap"); err == nil {
		t.Fatal("expected the initial queue write to fail")
	}
	for _, task := range tasks[:2] {
		s.skipGoalDecomposition(task)
		s.startTaskEngine(task)
		if task.lifecycleSnapshot().Queued || !s.engine.IsPaused(task.ID) || s.engine.Started(task.ID) {
			t.Fatal("failed queue write must hold execution")
		}
	}
	s.reconcileConcurrency() // the first retry also fails
	if _, err := s.m.pg.Exec(drop); err != nil {
		t.Fatal(err)
	}
	if out, err := s.applyTaskControl(tasks[0], "resume_planning"); err != nil || !out.Queued || !s.engine.IsPaused(tasks[0].ID) {
		t.Fatalf("resume planning lost the pending admission: %+v, %v", out, err)
	}
	if err := s.m.ApplyTaskPause(tasks[1].ID); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	if st := tasks[0].lifecycleSnapshot(); !st.Queued || st.QueueMode != "resume" {
		t.Fatalf("missing resume after queue recovery: %+v", st)
	}
	if st := tasks[1].lifecycleSnapshot(); st.Queued || !st.Paused {
		t.Fatalf("retry overrode pause: %+v", st)
	}
	if st := tasks[2].lifecycleSnapshot(); !st.Queued || st.QueueMode != "bootstrap" || !s.engine.IsPaused(tasks[2].ID) {
		t.Fatalf("failed first admission lost bootstrap: %+v", st)
	}
	for i, want := range map[int]string{0: "resume", 2: "bootstrap"} {
		var mode string
		if err := s.m.pg.QueryRow("SELECT queue_mode FROM tasks WHERE id=$1 AND queued", mustTaskID(t, tasks[i].ID)).Scan(&mode); err != nil || mode != want {
			t.Fatalf("durable queue mode = %q, want %q, err = %v", mode, want, err)
		}
	}
}

func TestWorkerMemoryProfileChatReservesWithoutRestart(t *testing.T) {
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
	s, _, tasks := memoryAdmissionFixture(t, "heavy", "heavy")
	holder, chat := tasks[0], tasks[1]
	s.engine.started.Store(holder.ID, true)
	if err := s.m.ApplyTaskPause(chat.ID); err != nil {
		t.Fatal(err)
	}
	turn := taskChatTurn{Message: "hint example"}
	if _, _, err := s.startTaskChat(chat, turn); err == nil {
		t.Fatal("paused chat exceeded the heavy limit")
	}
	if err := s.m.ApplyTaskPause(holder.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.startTaskChat(chat, turn); err != nil {
		t.Fatalf("paused chat with a free slot: %v", err)
	}
	if !chat.lifecycleSnapshot().Paused || s.isTaskChatBusy(chat.ID) || s.engine.Started(chat.ID) {
		t.Fatal("chat leaked a reservation or resumed the planner")
	}
	if err := s.m.SetTaskStatus(holder.ID, "done"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "0")
	if _, _, err := s.startTaskChat(holder, turn); err != nil {
		t.Fatalf("post-completion chat: %v", err)
	}
	if holder.lifecycleSnapshot().Status != "done" || s.isTaskChatBusy(holder.ID) {
		t.Fatal("chat changed the completed task or leaked a reservation")
	}
}

type memoryBlockingProbe struct {
	*recordingSandboxClient
	entered, release chan struct{}
}

func (c *memoryBlockingProbe) Health(ctx context.Context) (sandbox.HealthResponse, error) {
	close(c.entered)
	<-c.release
	return c.recordingSandboxClient.Health(ctx)
}

func TestWorkerMemoryProfileLateProbeCannotUndoPause(t *testing.T) {
	s, c, tasks := memoryAdmissionFixture(t, "heavy")
	s.ctx = t.Context()
	task := tasks[0]
	s.skipGoalDecomposition(task)
	probe := &memoryBlockingProbe{c, make(chan struct{}), make(chan struct{})}
	s.engine.SetSandbox(probe, sandbox.ModeRequired, t.TempDir())
	done := make(chan struct{})
	go func() { defer close(done); s.startTaskEngine(task) }()
	<-probe.entered
	s.engine.Pause(task.ID, context.Canceled)
	err := s.m.ApplyTaskPause(task.ID)
	close(probe.release)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if st := task.lifecycleSnapshot(); !st.Paused || st.Queued || s.engine.Started(task.ID) {
		t.Fatalf("late result overrode pause: %+v", st)
	}
}

func TestWorkerMemoryProfileBootstrapRechecksCapacity(t *testing.T) {
	for _, profile := range []string{"heavy", "standard"} {
		t.Run(profile, func(t *testing.T) {
			s, c, tasks := memoryAdmissionFixture(t, profile, "heavy")
			if profile == "heavy" {
				t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
			} else if err := s.m.SetConcurrency(true, 1); err != nil {
				t.Fatal(err)
			}
			task, chat := tasks[0], tasks[1]
			if err := s.m.ApplyTaskPause(chat.ID); err != nil {
				t.Fatal(err)
			}
			s.skipGoalDecomposition(task)
			c.health = memoryHeavyHealth()
			probe := &memoryBlockingProbe{c, make(chan struct{}), make(chan struct{})}
			s.engine.SetSandbox(probe, sandbox.ModeRequired, t.TempDir())
			// The provider disappears after decomposition, freeing the slot for a chat.
			resolve := s.engine.resolve
			s.engine.SetAuthoritativeAgentResolver(nil)
			idle := s.ctx
			s.ctx = t.Context()
			done := make(chan struct{})
			go func() { defer close(done); s.startTaskEngine(task) }()
			<-probe.entered
			s.concMu.Lock()
			if !s.canStartHeavyChat(chat) {
				t.Error("paused chat should be able to borrow the free slot")
			}
			s.chatBusy[chat.ID] = true
			s.engine.SetAuthoritativeAgentResolver(resolve)
			s.ctx = idle
			s.concMu.Unlock()
			close(probe.release)
			<-done
			if st := task.lifecycleSnapshot(); !st.Queued || st.QueueMode != "resume" || s.engine.Started(task.ID) {
				t.Fatalf("bootstrap exceeded capacity: %+v", st)
			}
			delete(s.chatBusy, chat.ID)
			s.engine.SetSandbox(c, sandbox.ModeRequired, t.TempDir())
			s.reconcileConcurrency()
			if task.lifecycleSnapshot().Queued || !s.engine.Started(task.ID) {
				t.Fatal("task did not resume when capacity returned")
			}
		})
	}
}

func TestWorkerMemoryProfileChatCleanupDoesNotBlockScheduler(t *testing.T) {
	s, c, tasks := memoryAdmissionFixture(t, "heavy")
	s.ctx = t.Context()
	task := tasks[0]
	s.pendingReaps.Store(task.ID, "legacy")
	probe := &memoryBlockingProbe{c, make(chan struct{}), make(chan struct{})}
	s.sandboxClient = probe
	done := make(chan error, 1)
	go func() {
		_, _, err := s.startTaskChat(task, taskChatTurn{Message: "example"})
		done <- err
	}()
	<-probe.entered
	if s.concMu.TryLock() {
		s.concMu.Unlock()
	} else {
		t.Error("cleanup probe blocked unrelated task controls")
	}
	close(probe.release)
	if err := <-done; !errors.Is(err, errSandboxCleanupPending) || s.engine.inflightCount(task.ID) != 0 {
		t.Fatalf("pending cleanup did not release chat admission: %v", err)
	}
}

func TestWorkerMemoryProfileChatRequiresSandbox(t *testing.T) {
	s, c, tasks := memoryAdmissionFixture(t, "heavy")
	task := tasks[0]
	if err := s.m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	s.ctx = t.Context()
	s.llmOn, s.llmProv = true, &scriptedLLMProvider{}
	s.taskAgents = map[string]*taskAgentBundle{task.ID: {}}
	c.health = sandbox.HealthResponse{OK: true, Docker: true}
	if _, _, err := s.startTaskChat(task, taskChatTurn{Message: "example"}); err == nil || !strings.Contains(err.Error(), "not enabled") || s.chatTurnSeq != 0 {
		t.Fatalf("heavy LLM chat admitted after profile removal: %v", err)
	}
	s.sandboxMode = sandbox.ModeOff
	s.engine.SetSandbox(nil, sandbox.ModeOff, "")
	_, _, err := s.startTaskChat(task, taskChatTurn{Message: "example"})
	if err == nil || !strings.Contains(err.Error(), "ARTEX_SANDBOX=required") || s.chatTurnSeq != 0 {
		t.Fatalf("heavy chat admitted with sandbox off: %v", err)
	}
}

func TestWorkerMemoryProfileRestorePreservesBootstrap(t *testing.T) {
	s, _, tasks := memoryAdmissionFixture(t, "heavy", "heavy")
	s.skipGoalDecomposition(tasks[1])
	s.restoreTaskRuntimes()
	for i, want := range []string{"bootstrap", "resume"} {
		st := s.m.ResolveTask(tasks[i].ID).lifecycleSnapshot()
		if !st.Queued || st.QueueMode != want {
			t.Errorf("expected %s after restore, got %+v", want, st)
		}
	}
}

func TestWorkerMemoryProfileRestartPauseAndChat(t *testing.T) {
	s, _, first, second := heavyPairWithGoals(t)
	reloadMemoryTasks(s, []*Task{first, second})
	first, second = s.m.ResolveTask(first.ID), s.m.ResolveTask(second.ID)
	if !s.engine.Started(first.ID) || s.engine.Started(second.ID) || !second.lifecycleSnapshot().Queued {
		t.Fatal("restart did not preserve one running heavy task and one waiter")
	}
	turn := taskChatTurn{Message: "example"}
	if _, _, err := s.startTaskChat(second, turn); err == nil {
		t.Fatal("queued chat bypassed admission")
	}
	if _, err := s.applyTaskControl(first, "pause"); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	if !s.engine.Started(second.ID) || second.lifecycleSnapshot().Queued || !first.lifecycleSnapshot().Paused {
		t.Fatal("pause did not transfer the slot to the waiter")
	}
	if _, _, err := s.startTaskChat(first, turn); err == nil {
		t.Fatal("paused chat exceeded capacity")
	}
	if _, err := s.applyTaskControl(first, "resume"); err != nil || !first.lifecycleSnapshot().Queued {
		t.Fatalf("resume must rejoin the queue: %v", err)
	}
}

type memoryKillFailure struct {
	*recordingSandboxClient
	busy string
}

func (c *memoryKillFailure) Kill(_ context.Context, id string) (sandbox.KillResponse, error) {
	if id == c.busy {
		return sandbox.KillResponse{}, errors.New("worker cleanup not confirmed")
	}
	return sandbox.KillResponse{Killed: true}, nil
}

func TestWorkerMemoryProfilePauseRequiresConfirmation(t *testing.T) {
	s, c, a, b := heavyPairWithGoals(t)
	client := &memoryKillFailure{c, a.ID}
	s.engine.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
	s.sandboxClient = client
	s.restoreTaskRuntimes()
	if !s.engine.Started(a.ID) || !b.lifecycleSnapshot().Queued {
		t.Fatal("expected one running task and one waiter")
	}
	if _, err := s.applyTaskControl(a, "pause"); err == nil {
		t.Error("pause hid failed worker cleanup")
	}
	s.reconcileConcurrency()
	if s.engine.Started(b.ID) || !b.lifecycleSnapshot().Queued {
		t.Fatal("slot transferred before cleanup confirmation")
	}
	if _, err := s.applyTaskControl(a, "resume"); err == nil {
		t.Fatal("unconfirmed worker resumed")
	}
	client.busy = ""
	if _, err := s.applyTaskControl(a, "pause"); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	if !s.engine.Started(b.ID) || b.lifecycleSnapshot().Queued {
		t.Fatal("slot not released after cleanup retry")
	}
}

func TestWorkerMemoryProfileHealthyRestartBeforeGoals(t *testing.T) {
	s, c, tasks := memoryAdmissionFixture(t, "heavy")
	c.health = memoryHeavyHealth()
	id := tasks[0].ID
	reloadMemoryTasks(s, tasks)
	if st := s.m.ResolveTask(id).lifecycleSnapshot(); s.engine.Started(id) || !st.Queued || st.QueueMode != "bootstrap" {
		t.Fatalf("restart bypassed goal creation: %+v", st)
	}
}

func TestWorkerMemoryProfileProbeDoesNotHoldScheduler(t *testing.T) {
	for _, action := range []string{"admit", "reconcile"} {
		t.Run(action, func(t *testing.T) {
			s, c, tasks := memoryAdmissionFixture(t, "heavy")
			s.ctx = t.Context()
			if action == "reconcile" {
				if err := s.m.EnqueueTask(tasks[0].ID, "bootstrap"); err != nil {
					t.Fatal(err)
				}
			}
			probe := &memoryBlockingProbe{c, make(chan struct{}), make(chan struct{})}
			s.engine.SetSandbox(probe, sandbox.ModeRequired, t.TempDir())
			done := make(chan struct{})
			go func() {
				defer close(done)
				if action == "admit" {
					_, _ = s.admitTask(tasks[0], "bootstrap")
				} else {
					s.reconcileConcurrency()
				}
			}()
			<-probe.entered
			if s.concMu.TryLock() {
				s.concMu.Unlock()
			} else {
				t.Error("runner health probe blocked scheduler")
			}
			if action == "admit" {
				if _, err := s.applyTaskControl(tasks[0], "pause"); err != nil {
					t.Error(err)
				}
			}
			close(probe.release)
			<-done
			if action == "admit" {
				if st := tasks[0].lifecycleSnapshot(); !st.Paused || st.Queued || s.engine.Started(tasks[0].ID) {
					t.Errorf("late first admission undid pause: %+v", st)
				}
			}
		})
	}
}

func TestWorkerMemoryProfileCreateRoute(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	c := &recordingSandboxClient{}
	g := newGateServerWithProxy(t, "", WithSandbox(c, sandbox.ModeRequired))
	const path = "/api/tasks-heavy"
	const req = `{"goal":"[targetless] Compare worker memory limits.","worker_memory_profile":"heavy"}`
	if code, _ := g.do(t, "POST", path, `{"goal":"[targetless] Compare worker memory limits."}`); code != 400 {
		t.Fatalf("missing heavy profile: %d", code)
	}
	if code, _ := g.do(t, "POST", path, req); code != 503 {
		t.Fatalf("unsupported heavy profile: %d", code)
	}
	if len(g.m.List()) != 0 {
		t.Fatal("rejected create persisted a task")
	}
	c.mu.Lock()
	c.health = memoryHeavyHealth()
	c.mu.Unlock()
	code, body := g.do(t, "POST", path, req)
	id, _ := body["id"].(string)
	if id != "" {
		g.cleanupTask(t, id)
	}
	if code != 201 || id == "" || body["worker_memory_profile"] != "heavy" {
		t.Fatalf("create returned %d, profile %v", code, body["worker_memory_profile"])
	}
}

func TestWorkerMemoryProfileRestoreCountsLiveAdmission(t *testing.T) {
	s, _, a, b := heavyPairWithGoals(t)
	// A scheduler promotion won while startup was probing the runner.
	s.engine.started.Store(b.ID, true)
	s.restoreTaskRuntimes()
	if s.engine.Started(a.ID) || !a.lifecycleSnapshot().Queued || b.lifecycleSnapshot().Queued {
		t.Fatal("restore over-admitted or queued the already running task")
	}
}

func TestWorkerMemoryProfileBoundParkingCleanup(t *testing.T) {
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
	s, _, tasks := memoryAdmissionFixture(t, "heavy", "heavy", "heavy")
	client := &stubSandboxClient{}
	s.engine.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
	s.engine.SetAuthoritativeAgentResolver(nil)
	for _, task := range tasks {
		s.engine.started.Store(task.ID, true)
		s.chatBusy[task.ID] = true // admitted, before BeginLLMCall
	}
	s.reconcileConcurrency()
	if len(client.kills) != 0 {
		t.Fatal("parked a worker between chat admission and the first model call")
	}
	for _, task := range tasks {
		delete(s.chatBusy, task.ID)
	}
	for i := 1; i <= len(tasks); i++ {
		s.reconcileConcurrency()
		if len(client.kills) != i {
			t.Fatalf("pass %d: %d remote cleanups", i, len(client.kills))
		}
	}
}

func TestWorkerMemoryProfileStandardParkingKeepsSlots(t *testing.T) {
	s, c, tasks := memoryAdmissionFixture(t, "standard", "standard", "standard", "standard")
	c.health = memoryHeavyHealth()
	client := &memoryKillFailure{c, ""}
	s.engine.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
	if err := s.m.SetConcurrency(true, 2); err != nil {
		t.Fatal(err)
	}
	a, b := tasks[0], tasks[1]
	s.engine.SetAuthoritativeAgentResolver(func(task *Task) (*agent.Planner, *agent.Worker) {
		if task == a || task == b {
			return nil, nil
		}
		return new(agent.Planner), new(agent.Worker)
	})
	for _, task := range tasks[:2] {
		s.engine.started.Store(task.ID, true)
	}
	for _, task := range tasks[2:] {
		if err := s.m.EnqueueTask(task.ID, "resume"); err != nil {
			t.Fatal(err)
		}
	}
	s.reconcileConcurrency()
	if !s.engine.Started(tasks[2].ID) || s.engine.Started(tasks[3].ID) {
		t.Fatal("only one standard worker has stopped, expected one promotion")
	}
	client.busy = a.ID
	if a.lifecycleSnapshot().Queued {
		client.busy = b.ID
	}
	s.reconcileConcurrency()
	if s.engine.Started(tasks[3].ID) {
		t.Fatal("failed parking released a slot")
	}
	client.busy = ""
	s.reconcileConcurrency()
	if !s.engine.Started(tasks[3].ID) {
		t.Fatal("second waiter never started after cleanup recovered")
	}
}

func TestWorkerMemoryProfileRestartCleanup(t *testing.T) {
	for _, paused := range []bool{false, true} {
		label := "lower cap"
		if paused {
			label = "paused before restart"
		}
		t.Run(label, func(t *testing.T) {
			s, c, first, second := heavyPairWithGoals(t)
			a, b := first.ID, second.ID
			if paused {
				if err := s.m.ApplyTaskPause(b); err != nil {
					t.Fatal(err)
				}
				if err := s.m.EnqueueTask(a, "resume"); err != nil {
					t.Fatal(err)
				}
			}
			client := &memoryKillFailure{c, b}
			s.engine.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
			reloadMemoryTasks(s, []*Task{first, second})
			s.reconcileConcurrency()
			if s.engine.Started(a) || s.engine.Started(b) {
				t.Fatal("started before prior worker stopped")
			}
			client.busy = ""
			s.reconcileConcurrency()
			if !s.engine.Started(a) || s.engine.Started(b) {
				t.Fatal("recovery did not start only the oldest eligible task")
			}
			if st := s.m.ResolveTask(b).lifecycleSnapshot(); st.Paused != paused || st.Queued == paused {
				t.Fatalf("unexpected lifecycle after recovery: %+v", st)
			}
		})
	}
}

func TestWorkerMemoryProfileStopRecovery(t *testing.T) {
	for _, stop := range []string{"terminal", "mirrored pause"} {
		t.Run(stop, func(t *testing.T) {
			s, c, tasks := memoryAdmissionFixture(t, "heavy", "heavy")
			t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
			a, b := tasks[0], tasks[1]
			s.skipGoalDecomposition(b)
			s.engine.started.Store(a.ID, true)
			if err := s.m.EnqueueTask(b.ID, "resume"); err != nil {
				t.Fatal(err)
			}
			c.health = memoryHeavyHealth()
			c.health.InventoryStatus, c.health.Workers, c.health.TaskIDs = sandbox.InventoryComplete, 1, []string{a.ID}
			client := &memoryKillFailure{c, a.ID}
			s.engine.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
			s.sandboxClient = client
			if stop == "terminal" {
				saved := s.ctx
				s.ctx = t.Context()
				c.deleteErr = errors.New("worker still running")
				s.m.SetTerminalHook(s.releaseFinishedTask)
				if ok, err := s.m.CompleteTaskIfGoalsSettled(a.ID); !ok || err != nil {
					t.Fatalf("complete: %v, %v", ok, err)
				}
				s.conversationWG.Wait()
				s.ctx = saved
				if len(c.deletedIDs()) == 0 {
					t.Fatal("terminal cleanup was not attempted")
				}
			} else {
				if _, err := s.m.pg.Exec("UPDATE tasks SET paused=true WHERE id=$1", mustTaskID(t, a.ID)); err != nil {
					t.Fatal(err)
				}
				s.mirrorPersistedStop(a)
			}
			s.reconcileConcurrency()
			if s.engine.Started(b.ID) {
				t.Fatal("successor started with a live predecessor")
			}
			client.busy = ""
			s.reconcileConcurrency()
			if !s.engine.Started(b.ID) || !a.lifecycleSnapshot().stopped() {
				t.Fatal("cleanup recovery must release the slot without reviving its owner")
			}
		})
	}
}

func TestWorkerMemoryProfileQueuedFollowup(t *testing.T) {
	for _, parked := range []bool{false, true} {
		t.Run(fmt.Sprintf("parked=%v", parked), func(t *testing.T) {
			s, c, a, b := heavyPairWithGoals(t)
			s.engine.started.Store(a.ID, true)
			if parked {
				s.engine.started.Store(b.ID, true)
				if err := s.parkSandboxTask(t.Context(), b, "resume", agent.AbortPausedOnReload); err != nil {
					t.Fatal(err)
				}
			} else if queued, err := s.admitTask(b, "resume"); !queued || err != nil {
				t.Fatalf("first admission: %v, %v", queued, err)
			}
			position := b.lifecycleSnapshot().QueuedAt
			c.health = sandbox.HealthResponse{}
			s.engine.SetSandbox(&memoryKillFailure{c, b.ID}, sandbox.ModeRequired, t.TempDir())
			if queued, err := s.admitTask(b, "resume"); !queued || err != nil || b.lifecycleSnapshot().QueuedAt != position {
				t.Fatalf("follow-up during outage lost its queue position: %v, %v", queued, err)
			}
			c.health = memoryHeavyHealth()
			if err := s.m.ApplyTaskPause(a.ID); err != nil {
				t.Fatal(err)
			}
			s.reconcileConcurrency()
			if !s.engine.Started(b.ID) || s.engine.IsPaused(b.ID) || b.lifecycleSnapshot().Queued {
				t.Fatal("follow-up left a task blocked")
			}
		})
	}
}

func TestWorkerMemoryProfileTerminalDrain(t *testing.T) {
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
	s, c, tasks := memoryAdmissionFixture(t, "heavy", "heavy")
	c.health = memoryHeavyHealth()
	a, b := tasks[0], tasks[1]
	if err := s.m.EnqueueTask(b.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	if !s.engine.beginTaskOperation(a.ID) {
		t.Fatal("start operation")
	}
	a.updateLifecycle(func(st *taskLifecycleState) { st.Status = "done" })
	s.reconcileConcurrency()
	s.engine.decInflight(a.ID)
	if s.engine.Started(b.ID) {
		t.Fatal("successor started before terminal worker drained")
	}
	s.reconcileConcurrency()
	if !s.engine.Started(b.ID) {
		t.Fatal("successor blocked after drain")
	}
}

func TestWorkerMemoryProfileLateClaim(t *testing.T) {
	s, _, tasks := memoryAdmissionFixture(t, "heavy")
	task := tasks[0]
	id, err := task.Store.AddIntent(map[string]any{"summary": "late work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	// Completion won after the loop checked the task but before it registered.
	if err := s.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if !s.engine.beginTaskOperation(task.ID) {
		t.Fatal("register late worker")
	}
	claimed := s.engine.runWorkerStep(s.ctx, task, "late", new(agent.Worker))
	s.engine.decInflight(task.ID)
	if claimed {
		t.Error("late worker claimed an intent after completion")
	}
	token, err := task.Store.ClaimIntentToken(id, "fixture")
	if err != nil || token == "" {
		t.Fatal("expected untouched intent", err)
	}
	if err := task.Store.SettleIntentClaim(id, token, "paused"); err != nil {
		t.Fatal(err)
	}
	if err := s.engine.runDetachedIntent(s.ctx, task, id, "request", "continue", "continue"); !errors.Is(err, db.ErrIntentStateConflict) {
		t.Fatalf("late worker message after completion: %v", err)
	}
}

func TestWorkerMemoryProfileTerminalDuringRestart(t *testing.T) {
	s, c, a, b := heavyPairWithGoals(t)
	c.health.InventoryStatus, c.health.Workers, c.health.TaskIDs = sandbox.InventoryComplete, 1, []string{a.ID}
	probe := &memoryBlockingProbe{c, make(chan struct{}), make(chan struct{})}
	s.engine.SetSandbox(probe, sandbox.ModeRequired, t.TempDir())
	done := make(chan struct{})
	go func() {
		defer close(done)
		reloadMemoryTasks(s, []*Task{a, b})
	}()
	<-probe.entered
	_, won, err := s.m.SettleTaskTerminal(a.ID, false, "")
	close(probe.release)
	<-done
	if err != nil || !won {
		t.Fatalf("terminal transition: %v, %v", won, err)
	}
	if s.engine.Started(b.ID) || !s.m.ResolveTask(b.ID).lifecycleSnapshot().Queued {
		t.Fatal("restart skipped a worker that finished during the readiness probe")
	}
	s.engine.SetSandbox(c, sandbox.ModeRequired, t.TempDir())
	s.reconcileConcurrency()
	if !s.engine.Started(b.ID) {
		t.Fatal("confirmed cleanup did not release the slot")
	}
}

func TestWorkerMemoryProfileTerminalRestart(t *testing.T) {
	for _, queued := range []bool{false, true} {
		t.Run(fmt.Sprintf("queued=%v", queued), func(t *testing.T) {
			t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
			s, c, tasks := memoryAdmissionFixture(t, "heavy", "heavy")
			a, b := tasks[0].ID, tasks[1].ID
			s.skipGoalDecomposition(tasks[1])
			if err := s.m.SetTaskStatus(a, "done"); err != nil {
				t.Fatal(err)
			}
			if queued {
				if err := s.m.EnqueueTask(b, "resume"); err != nil {
					t.Fatal(err)
				}
			}
			c.health = memoryHeavyHealth()
			c.health.InventoryStatus, c.health.Workers, c.health.TaskIDs = sandbox.InventoryComplete, 1, []string{a}
			client := &memoryKillFailure{c, a}
			s.engine.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
			reloadMemoryTasks(s, tasks)
			s.reconcileConcurrency()
			if s.engine.Started(b) || !s.m.ResolveTask(b).lifecycleSnapshot().Queued {
				t.Fatal("successor ran before terminal sandbox cleanup")
			}
			client.busy = ""
			s.reconcileConcurrency()
			if !s.engine.Started(b) || s.engine.Started(a) || s.m.TaskStatus(a) != "done" {
				t.Fatal("cleanup must release the slot without reviving the terminal task")
			}
		})
	}
}

type memoryMissingWorker struct{ *recordingSandboxClient }

func (c memoryMissingWorker) Kill(context.Context, string) (sandbox.KillResponse, error) {
	return sandbox.KillResponse{}, sandbox.ErrNotFound
}

func TestWorkerMemoryProfileUnconfirmedStop(t *testing.T) {
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
	s, c, tasks := memoryAdmissionFixture(t, "heavy")
	task := tasks[0]
	c.health = memoryHeavyHealth()
	c.health.InventoryStatus = sandbox.InventoryIncomplete
	s.engine.SetSandbox(memoryMissingWorker{c}, sandbox.ModeRequired, t.TempDir())
	if err := s.engine.killSandboxTask(task.ID); err == nil {
		t.Fatal("a missing worker during runner recovery does not confirm a stop")
	}
	c.health.InventoryStatus = sandbox.InventoryComplete
	c.health.Workers, c.health.TaskIDs = 1, []string{task.ID}
	if err := s.engine.killSandboxTask(task.ID); err == nil {
		t.Fatal("the worker is still in the inventory")
	}
	c.health.Workers, c.health.TaskIDs = 0, nil
	if err := s.engine.killSandboxTask(task.ID); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerMemoryProfilePausedChatDrainsBeforePromotion(t *testing.T) {
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "1")
	s, c, tasks := memoryAdmissionFixture(t, "heavy", "heavy")
	a, b := tasks[0], tasks[1]
	if err := s.m.ApplyTaskPause(a.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.m.EnqueueTask(b.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	// A command can leave a process running after the model's final reply.
	c.health = memoryHeavyHealth()
	client := &memoryKillFailure{c, a.ID}
	s.engine.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
	provider := newScopeProbeProviderFor("graph_overview")
	s.llmOn, s.llmProv = true, provider
	s.taskAgents = map[string]*taskAgentBundle{a.ID: {main: agent.NewMainAgent(provider, "test", s.m.dir, nil, 0, 3)}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.ctx = ctx
	done := make(chan error, 1)
	mode, _, err := s.startTaskChat(a, taskChatTurn{Message: "status", Done: func(_ string, err error) { done <- err }})
	if err != nil || mode != "llm" {
		t.Fatalf("start chat: %q %v", mode, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	cancel()
	s.reconcileConcurrency()
	if s.engine.Started(b.ID) || !b.lifecycleSnapshot().Queued {
		t.Fatal("chat released a heavy slot before worker cleanup")
	}
	client.busy = ""
	s.reconcileConcurrency()
	if !s.engine.Started(b.ID) || !a.lifecycleSnapshot().Paused {
		t.Fatal("cleanup must admit the waiter and leave the chat task paused")
	}
}

func TestWorkerMemoryProfileRestartRechecksFailedStops(t *testing.T) {
	t.Setenv("ARTEX_HEAVY_TASK_CONCURRENCY", "2")
	s, c, tasks := memoryAdmissionFixture(t, "heavy", "heavy", "heavy")
	for _, task := range tasks {
		s.skipGoalDecomposition(task)
	}
	// Only the two newer workers survived the restart. Kill reports not found,
	// but the inventory still shows both occupying the entire heavy budget.
	c.health = memoryHeavyHealth()
	c.health.InventoryStatus, c.health.Workers = sandbox.InventoryComplete, 2
	c.health.TaskIDs = []string{tasks[1].ID, tasks[2].ID}
	s.engine.SetSandbox(memoryMissingWorker{c}, sandbox.ModeRequired, t.TempDir())
	s.restoreTaskRuntimes()
	if s.engine.Started(tasks[0].ID) || !tasks[0].lifecycleSnapshot().Queued {
		t.Fatal("oldest task started while both heavy slots were still occupied")
	}
	c.health.Workers, c.health.TaskIDs = 0, nil
	s.reconcileConcurrency()
	if !s.engine.Started(tasks[0].ID) || s.engine.Started(tasks[1].ID) || s.engine.Started(tasks[2].ID) {
		t.Fatal("the first confirmed stop should admit only the oldest task")
	}
}
