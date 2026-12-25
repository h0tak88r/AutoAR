package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// autoarResumeServer is a manager with a data directory of its own, and a
// function that boots a server on it the way a restart does. The returned stop
// ends the running one.
func autoarResumeServer(t *testing.T) (m *Manager, boot func() (s *Server, stop func())) {
	t.Helper()
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	// A start resumes every task in the database, also those other tests left.
	if _, err := m.pg.Exec(`UPDATE tasks SET status='done' WHERE status NOT IN ('done','failed','timeout')`); err != nil {
		t.Fatal(err)
	}
	oldDelay, oldSpread := autoResumeDelay, autoResumeSpread
	autoResumeDelay, autoResumeSpread = 300*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { autoResumeDelay, autoResumeSpread = oldDelay, oldSpread })
	return m, func() (*Server, func()) {
		m.mu.Lock()
		m.tasks = map[string]*Task{}
		m.mu.Unlock()
		s := newAdmissionTestServer(m, nil)
		s.autoar = testAutoARMode("")
		ctx, cancel := context.WithCancel(context.Background())
		s.ctx = ctx
		// Ready once, so the start counts; the loops find no agent and stay idle.
		planner, worker := new(agent.Planner), new(agent.Worker)
		s.engine.SetAuthoritativeAgentResolver(func(task *Task) (*agent.Planner, *agent.Worker) {
			if s.engine.Started(task.ID) {
				return nil, nil
			}
			return planner, worker
		})
		s.restoreTaskRuntimes()
		return s, func() {
			cancel()
			for _, task := range m.List() {
				s.engine.StopTask(task.ID)
			}
			wait, done := context.WithTimeout(context.Background(), 10*time.Second)
			defer done()
			if err := s.Wait(wait); err != nil {
				t.Error(err)
			}
		}
	}
}

func resumeTestTask(t *testing.T, m *Manager) (*Task, int64) {
	t.Helper()
	task, err := m.CreateTask("resume after a restart", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _, _ = m.pg.DeleteFindingsByTask(id); _ = m.pg.DeleteTask(id) })
	if _, err := m.pg.Exec(`UPDATE tasks SET status='running' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	insertNode(t, m, id, "goal", "open", "")
	return task, id
}

func insertNode(t *testing.T, m *Manager, taskID int64, kind, state, completed string) (id int64) {
	t.Helper()
	if completed == "" {
		completed = "NULL"
	}
	if err := m.pg.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,state,completed_at)
SELECT exploration_id,$2,'{"summary":"x"}'::jsonb,$3,`+completed+` FROM tasks WHERE id=$1 RETURNING id`, taskID, kind, state).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func waitStarted(s *Server, id string, d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if s.engine.Started(id) {
			return true
		}
	}
	return false
}

func TestRestartResumesRunningTasks(t *testing.T) {
	m, boot := autoarResumeServer(t)
	running, runningID := resumeTestTask(t, m)
	paused, _ := resumeTestTask(t, m)
	pausedInWait, _ := resumeTestTask(t, m)
	if err := m.ApplyTaskPause(paused.ID); err != nil {
		t.Fatal(err)
	}
	intent := insertNode(t, m, runningID, "intent", "running", "")
	timedOut, timedOutID := resumeTestTask(t, m)
	timedOutIntent := insertNode(t, m, timedOutID, "intent", "running", "")

	// Claimed a moment before the crash: the claim itself has not expired.
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET last_heartbeat_at=now(), unclaim_token='dead' WHERE id IN ($1,$2)`, intent, timedOutIntent); err != nil {
		t.Fatal(err)
	}

	s, stop := boot()
	defer stop()
	if s.engine.Started(running.ID) {
		t.Fatal("the task started before the delay")
	}
	task, _ := m.Task(pausedInWait.ID)
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	ended, _ := m.Task(timedOut.ID) // its deadline passed while the server was down
	ended.updateLifecycle(func(state *taskLifecycleState) { state.Status = "timeout" })
	if !waitStarted(s, running.ID, 5*time.Second) {
		t.Fatal("the running task did not resume")
	}
	var state string
	if err := m.pg.QueryRow(`SELECT state FROM exploration_nodes WHERE id=$1`, intent).Scan(&state); err != nil || state != "open" {
		t.Fatalf("intent of the dead process is %q (%v), want open", state, err)
	}
	s.resumeWG.Wait()
	if err := m.pg.QueryRow(`SELECT state FROM exploration_nodes WHERE id=$1`, timedOutIntent).Scan(&state); err != nil || state != "open" || s.engine.Started(timedOut.ID) {
		t.Fatalf("finished task: intent is %q (%v), started %v; want open and not started", state, err, s.engine.Started(timedOut.ID))
	}
	for name, id := range map[string]string{"paused before the restart": paused.ID, "paused while it waited": pausedInWait.ID} {
		got, _ := m.Task(id)
		if state := got.lifecycleSnapshot(); !state.Paused || state.PauseReason != "" || !s.engine.IsPaused(id) {
			t.Errorf("%s: %+v", name, state)
		}
	}
}

// The server stopped while a hunt was being made: rules or hosts of it are missing, and
// AutoAR was told that it did not start.
func TestRestartRemovesAHalfMadeTask(t *testing.T) {
	m, boot := autoarResumeServer(t)
	made := func(change string) (string, int64) {
		t.Helper()
		task, id := resumeTestTask(t, m)
		if _, err := m.pg.Exec(`UPDATE tasks SET status='created'`+change+` WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		return task.ID, id
	}
	half, halfID := made("")
	if _, err := m.pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1)`, halfID); err != nil {
		t.Fatal(err)
	}
	host := fmt.Sprintf("a.half%d.test", halfID)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE domain=$1`, host) })
	if got, err := m.Assets().AddKnownHosts(halfID, []db.KnownHost{{Host: host, SeenAt: time.Now()}}); err != nil || got.Added != 1 {
		t.Fatal(got, err)
	}
	queued, _ := made(", queued=true, queued_at=now(), queue_mode='bootstrap'")
	paused, _ := made(", paused=true")
	old, _ := made("") // it has a goal: from a version that left the status of a running task alone

	s, stop := boot()
	defer stop()
	s.resumeWG.Wait()
	if _, there := m.Task(half); there || s.engine.Started(half) {
		t.Errorf("the half-made hunt is there: %v, runs: %v", there, s.engine.Started(half))
	}
	if row, err := m.pg.GetTask(halfID); err != nil || row != nil {
		t.Errorf("its row: %+v %v", row, err)
	}
	var kept int
	if err := m.pg.QueryRow(`SELECT count(*) FROM assets WHERE domain=$1`, host).Scan(&kept); err != nil || kept != 1 {
		t.Errorf("%d of its host left (%v)", kept, err)
	}
	for name, id := range map[string]string{"queued": queued, "paused": paused, "old": old} {
		if _, there := m.Task(id); !there {
			t.Errorf("the %s hunt is gone", name)
		}
	}
	if !s.engine.Started(old) {
		t.Error("the old hunt did not resume")
	}
}

// AutoAR was told that this hunt is there, so a restart must not take it away.
func TestAHuntThatCouldNotStartStays(t *testing.T) {
	m, boot := autoarResumeServer(t)
	s, stop := boot()
	s.scopeGuardProblem = "the scope guard is not ready."
	task, id := resumeTestTask(t, m)
	if _, err := m.pg.Exec(`UPDATE tasks SET status='created' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1)`, id); err != nil {
		t.Fatal(err)
	}
	s.launchTask(task, "goal", false, false)
	want := "Paused: the hunt did not start (cannot start task: the scope guard is not ready). Resume it to try again."
	if l := task.lifecycleSnapshot(); !l.Paused || l.PauseReason != want {
		t.Errorf("paused %v: %q", l.Paused, l.PauseReason)
	}
	stop()
	s, stop = boot()
	defer stop()
	s.resumeWG.Wait()
	if again, there := m.Task(task.ID); !there || !again.lifecycleSnapshot().Paused {
		t.Fatalf("after a restart: there %v", there)
	}
}

func TestRestartLoopPausesTheTask(t *testing.T) {
	m, boot := autoarResumeServer(t)
	task, id := resumeTestTask(t, m)
	restart := func() taskLifecycleState {
		t.Helper()
		s, stop := boot()
		defer stop()
		s.resumeWG.Wait()
		got, _ := m.Task(task.ID)
		state := got.lifecycleSnapshot()
		if s.engine.IsPaused(task.ID) != state.Paused || (!state.Paused && !s.engine.Started(task.ID)) {
			t.Fatalf("started=%v enginePaused=%v paused=%v", s.engine.Started(task.ID), s.engine.IsPaused(task.ID), state.Paused)
		}
		return state
	}
	for i := range 3 {
		if state := restart(); state.Paused {
			t.Fatalf("restart %d paused the task", i+1)
		}
	}
	// Each kind of progress starts the count again.
	for _, progress := range []func(){
		func() { insertNode(t, m, id, "fact", "confirmed", "") },
		func() { insertNode(t, m, id, "intent", "done", "now()") },
		func() {
			if _, err := m.pg.AddFinding(id, 0, "resume", "x", "low", "s", "p", "worker", nil); err != nil {
				t.Fatal(err)
			}
		},
	} {
		progress()
		for i := range 3 {
			if state := restart(); state.Paused {
				t.Fatalf("restart %d after progress paused the task", i+1)
			}
		}
	}
	// The dead server's worker does not stay listed as at work.
	intent := insertNode(t, m, id, "intent", "running", "")
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET last_heartbeat_at=now(), unclaim_token='dead' WHERE id=$1`, intent); err != nil {
		t.Fatal(err)
	}
	state := restart()
	var intentState string
	if err := m.pg.QueryRow(`SELECT state FROM exploration_nodes WHERE id=$1`, intent).Scan(&intentState); err != nil || intentState != "open" {
		t.Fatalf("intent of the paused task is %q (%v), want open", intentState, err)
	}
	if !state.Paused || !strings.Contains(state.PauseReason, "restarted 3 times") {
		t.Fatalf("fourth restart without progress: %+v", state)
	}
	if state = restart(); !state.Paused || state.PauseReason == "" {
		t.Fatalf("the reason is gone after another restart: %+v", state)
	}
	got, _ := m.Task(task.ID)
	if dto := taskDTO(got, "paused"); dto.PauseReason != state.PauseReason {
		t.Fatalf("task JSON has reason %q", dto.PauseReason)
	}

	// A person resumes it: the reason goes away and the count starts again.
	s, stop := boot()
	got, _ = m.Task(task.ID)
	if _, err := s.applyTaskControl(got, "resume"); err != nil {
		t.Fatal(err)
	}
	if state := got.lifecycleSnapshot(); state.Paused || state.PauseReason != "" {
		t.Fatalf("after the resume: %+v", state)
	}
	stop()
	if state := restart(); state.Paused {
		t.Fatal("paused again right after a person resumed it")
	}

	// Old restarts do not count.
	if _, err := m.pg.Exec(`UPDATE tasks SET auto_resumes=ARRAY(SELECT now()-interval '7 hours' FROM generate_series(1,5)) WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if state := restart(); state.Paused {
		t.Fatal("restarts older than 6 hours count")
	}
}

func TestResumeStartsATaskOnce(t *testing.T) {
	m, boot := autoarResumeServer(t)
	task, id := resumeTestTask(t, m)
	s, stop := boot()
	defer stop()
	got, _ := m.Task(task.ID)
	s.concMu.Lock()
	s.startAdmittedTask(got, "resume") // the queue or a rerun was faster
	s.concMu.Unlock()
	s.resumeWG.Wait()
	var n int
	if err := m.pg.QueryRow(`SELECT cardinality(auto_resumes) FROM tasks WHERE id=$1`, id).Scan(&n); err != nil || n != 0 {
		t.Fatalf("counted %d automatic resumes (%v), want 0", n, err)
	}
}

func TestStartedByIsStored(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTaskWithOptions("who", "goal", db.TaskCreateOptions{StartedBy: "alice", StartedByRole: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	if dto := taskDTO(task, "running"); dto.StartedBy != "alice" || dto.StartedByRole != "admin" {
		t.Fatalf("task JSON %+v", dto)
	}
	row, err := m.pg.GetTask(id)
	if err != nil || row.StartedBy != "alice" || row.StartedByRole != "admin" {
		t.Fatalf("row %+v %v", row, err)
	}
	m.mu.Lock()
	m.tasks = map[string]*Task{}
	m.mu.Unlock()
	m.LoadExisting()
	if loaded, _ := m.Task(task.ID); loaded == nil || loaded.StartedBy != "alice" || loaded.StartedByRole != "admin" {
		t.Fatalf("after a restart: %+v", loaded)
	}
}

// The Dreamer runs on the profile AutoAR keeps for it, else on the task's.
func TestDreamerUsesAutoARsProfile(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	add := func(name string) (id int64) {
		t.Helper()
		if err := m.pg.QueryRow(`INSERT INTO llm_profiles(name,format,model) VALUES ($1,'openai','m') RETURNING id`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
		return id
	}
	own := add("dreamer-test")
	task, err := m.CreateTaskWithOptions("dreamer", "goal", db.TaskCreateOptions{LLMProfileIDs: []int64{own}})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	if _, err := m.pg.Exec(`UPDATE tasks SET status='running' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	profile := func() int64 {
		t.Helper()
		got, _, err := m.pg.DreamerModel(context.Background(), id)
		if err != nil || got == nil {
			t.Fatalf("no profile: %v", err)
		}
		return got.ID
	}
	if got := profile(); got != own {
		t.Fatalf("without AutoAR's: profile %d, want the task's %d", got, own)
	}
	if kept := add(db.DreamerProfile); profile() != kept {
		t.Fatalf("profile %d, want AutoAR's %d", profile(), kept)
	}
}

// A task paused while its goals were worked out has none after a restart, which
// must not read as "all goals met" once a person resumes it.
func TestResumeAfterARestartWaitsForTheGoals(t *testing.T) {
	m, boot := autoarResumeServer(t)
	asked, release := make(chan struct{}, 16), make(chan struct{})
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		asked <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer model.Close()
	defer close(release)
	var profile int64
	if err := m.pg.QueryRow(`INSERT INTO llm_profiles(name,format,model,base_url,api_key) VALUES ('goals-test','openai','m',$1,'k') RETURNING id`, model.URL).Scan(&profile); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profile) })
	task, err := m.CreateTaskWithOptions("paused before its goals", "goal", db.TaskCreateOptions{LLMProfileIDs: []int64{profile}})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	s, stop := boot()
	defer stop()
	s.autoar = testAutoARMode(model.URL)
	s.taskAgents, s.provByProfile = map[string]*taskAgentBundle{}, map[int64]*provEntry{}
	planner, worker := new(agent.Planner), new(agent.Worker)
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, worker })

	got, _ := m.Task(task.ID)
	if _, err := s.applyTaskControl(got, "resume"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("the goals were not asked for")
	}
	time.Sleep(s.engine.debounce + time.Second)
	if status := m.TaskStatus(task.ID); status != "running" {
		t.Fatalf("status %q while the goals are worked out, want running", status)
	}
}

// A task the queue starts is running like one that never waited: the
// brainstormer leaves out a created one.
func TestQueuedTaskStartsAsRunning(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	t.Cleanup(restoreConcurrencySetting(t, m))
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	s := newAdmissionTestServer(m, nil)
	var tasks []*Task
	for range 2 {
		task, err := m.CreateTask("queue", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
		tasks = append(tasks, task)
	}
	if queued, err := s.admitTask(tasks[1], "resume"); err != nil || !queued {
		t.Fatalf("queued %v (%v), want it to wait", queued, err)
	}
	if err := m.SetTaskStatus(tasks[0].ID, "done"); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	if state := tasks[1].lifecycleSnapshot(); state.Queued || state.Status != "running" {
		t.Fatalf("after the queue started it: queued %v, status %q", state.Queued, state.Status)
	}
}
