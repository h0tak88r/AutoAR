package server

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
)

func TestNothingRunsWithoutTrafficCapture(t *testing.T) {
	g := newGateServer(t)
	g.s.autoar, g.s.scopeGuard = testAutoARMode(""), &scopeguard.Guard{}
	g.s.engine.guardProblem = g.s.guardProblem
	g.s.chatAgent = agent.NewChatAgent(newScopeProbeProvider(), "test-model", g.m.dir, nil, 10000)
	was := g.m.TrafficEnabled()
	t.Cleanup(func() { _, _ = g.m.SetTrafficEnabled(was) })
	if _, err := g.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) (int, string) {
		t.Helper()
		req := signAs(httptest.NewRequest(method, path, strings.NewReader(body)), "root", "admin", time.Now())
		rec := httptest.NewRecorder()
		g.s.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	running, queued, done := g.newTask(t, db.TaskCreateOptions{}), g.newTask(t, db.TaskCreateOptions{}), g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.ApplyTaskAdmission(running.ID, "created", "running", false, "resume", false, false, false); err != nil {
		t.Fatal(err)
	}
	if err := g.m.EnqueueTask(queued.ID, "bootstrap"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.SetTaskStatusGuarded(done.ID, "done", ""); err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.ParseInt(running.ID, 10, 64)
	owner := scopeguard.Owner{TaskID: n}
	if _, err := g.s.scopePolicy(owner, nil); err != nil {
		t.Fatalf("while capture is on: %v", err)
	}
	if problem := g.s.guardProblem(); problem != "" {
		t.Fatalf("while capture is on: %s", problem)
	}
	chat, stop := context.WithCancelCause(context.Background())
	defer stop(nil)
	g.s.chatCancel["conv-1"] = stop
	defer delete(g.s.chatCancel, "conv-1")

	if code, body := do("PUT", "/api/settings", `{"traffic_capture":false}`); code != http.StatusOK {
		t.Fatalf("switch capture off: %d %s", code, body)
	}
	for _, task := range []*Task{running, queued} {
		if l := task.lifecycleSnapshot(); !l.Paused || l.Queued || !strings.Contains(l.PauseReason, "System Settings → Traffic capture") {
			t.Errorf("hunt %s goes on: %+v", task.ID, l)
		}
	}
	if l := done.lifecycleSnapshot(); l.Paused || l.Status != "done" {
		t.Errorf("a finished hunt changed: %+v", l)
	}
	if context.Cause(chat) != abortCaptureOff {
		t.Errorf("a running chat goes on: %v", context.Cause(chat))
	}
	if _, err := g.s.scopePolicy(owner, nil); err == nil || !strings.Contains(err.Error(), "traffic capture is off") {
		t.Errorf("the network of a run that is left: %v", err)
	}

	refused := func(what, got string) {
		t.Helper()
		if !strings.Contains(got, "System Settings → Traffic capture") {
			t.Errorf("%s: %q does not say where to switch capture on", what, got)
		}
	}
	code, body := do("POST", "/api/tasks", `{"description":"x","goal":"`+gateTestGoal+`"}`)
	refused("new hunt", body)
	if code != http.StatusServiceUnavailable {
		t.Errorf("new hunt: status %d", code)
	}
	code, body = do("POST", "/api/tasks/"+running.ID+"/control", `{"action":"resume"}`)
	refused("resume", body)
	if code != http.StatusConflict || !running.lifecycleSnapshot().Paused {
		t.Errorf("resume: status %d", code)
	}
	if _, err := g.s.admitTask(done, "resume"); err == nil {
		t.Error("a finished hunt was revived")
	}
	if g.s.resolveChatAgent(&db.Conversation{AgentKey: db.FindingRetestAgentKey}) != nil {
		t.Error("a retest got an agent")
	}
	refused("chat", g.s.chatUnavailableReason())
	if _, _, err := g.s.startTaskChat(running, taskChatTurn{Message: "hi"}); err == nil {
		t.Error("the hunt's own agent took a message")
	} else {
		refused("hunt chat", err.Error())
	}
	g.s.engine.Run(context.Background(), running)
	if g.s.engine.Started(running.ID) {
		t.Error("the engine started a hunt")
	}

	// A hunt that ran without capture before the update.
	old := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.ApplyTaskAdmission(old.ID, "created", "running", false, "resume", false, false, false); err != nil {
		t.Fatal(err)
	}
	g.s.reconcileConcurrency()
	if l := old.lifecycleSnapshot(); !l.Paused || l.PauseReason == "" {
		t.Errorf("a hunt from before goes on: %+v", l)
	}

	byHand := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.ApplyTaskAdmission(byHand.ID, "created", "running", false, "resume", false, false, false); err != nil {
		t.Fatal(err)
	}
	if err := g.m.applyTaskPause(byHand.ID, "paused by an admin"); err != nil {
		t.Fatal(err)
	}
	if code, body := do("PUT", "/api/settings", `{"traffic_capture":true}`); code != http.StatusOK {
		t.Fatalf("switch capture on: %d %s", code, body)
	}
	for _, task := range []*Task{running, queued, old} {
		if l := task.lifecycleSnapshot(); l.Paused && !l.Queued {
			t.Errorf("hunt %s stays paused although capture is on again: %+v", task.ID, l)
		}
	}
	if !byHand.lifecycleSnapshot().Paused || done.lifecycleSnapshot().Status != "done" {
		t.Error("only the hunts that were paused for the capture go on")
	}
}

// Outside AutoAR, and without the guard, capture stays a choice.
func TestCaptureStaysAChoiceElsewhere(t *testing.T) {
	for name, s := range map[string]*Server{
		"stand-alone": {m: &Manager{}, scopeGuard: &scopeguard.Guard{}},
		"no guard":    {m: &Manager{}, autoar: testAutoARMode("")},
	} {
		if p := s.guardProblem(); p != "" {
			t.Errorf("%s: %s", name, p)
		}
	}
}

// The agents built while capture was off have no proxy. The hunts go on with new ones
// only, and stay as they are when the request changes nothing.
func TestHuntsResumeWithRebuiltAgents(t *testing.T) {
	g := newGateServer(t)
	g.s.autoar, g.s.scopeGuard = testAutoARMode(""), &scopeguard.Guard{}
	g.s.engine.guardProblem = g.s.guardProblem
	was := g.m.TrafficEnabled()
	t.Cleanup(func() { _, _ = g.m.SetTrafficEnabled(was) })
	if _, err := g.m.SetTrafficEnabled(false); err != nil {
		t.Fatal(err)
	}
	put := func(body string) int {
		req := signAs(httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body)), "root", "admin", time.Now())
		rec := httptest.NewRecorder()
		g.s.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	for _, model := range []bool{true, false} {
		g.s.cfgMu.Lock()
		g.s.llmOn, g.s.llmCfg = model, agent.ConfigFrom("openai", "m", "http://127.0.0.1:9", "not-a-key", "")
		g.s.cfgMu.Unlock()
		if _, err := g.m.SetTrafficEnabled(false); err != nil {
			t.Fatal(err)
		}
		task := g.newTask(t, db.TaskCreateOptions{})
		if err := g.m.ApplyTaskAdmission(task.ID, "created", "running", false, "resume", false, false, false); err != nil {
			t.Fatal(err)
		}
		g.s.stopUnrecorded()
		if code := put(`{"traffic_capture":true,"global_proxy":"gopher://x"}`); code != http.StatusBadRequest || g.m.TrafficEnabled() {
			t.Errorf("model %v: a refused request: status %d, capture %v", model, code, g.m.TrafficEnabled())
		}
		old := g.s.agentsForTask(task)
		g.s.taskAgentMu.Lock() // the old agents cannot be dropped while it is held
		done := make(chan int, 1)
		go func() { done <- put(`{"traffic_capture":true}`) }()
		time.Sleep(500 * time.Millisecond)
		early := !task.lifecycleSnapshot().Paused
		g.s.taskAgentMu.Unlock()
		if code := <-done; code != http.StatusOK || early || task.lifecycleSnapshot().Paused || g.s.agentsForTask(task) == old {
			t.Errorf("model %v: status %d, resumed too early %v, still paused %v, old agents %v",
				model, code, early, task.lifecycleSnapshot().Paused, g.s.agentsForTask(task) == old)
		}
	}
}

// What a person pauses while the switch goes back on stays paused, a hunt whose
// processes did not end at the first try goes on with the others, and nothing is paused
// by a switch that is back on before its turn comes.
func TestCaptureSwitchWaitsItsTurn(t *testing.T) {
	g := newGateServer(t)
	g.s.autoar, g.s.scopeGuard = testAutoARMode(""), &scopeguard.Guard{}
	g.s.engine.guardProblem = g.s.guardProblem
	was := g.m.TrafficEnabled()
	t.Cleanup(func() { _, _ = g.m.SetTrafficEnabled(was) })
	set := func(on bool) {
		t.Helper()
		if _, err := g.m.SetTrafficEnabled(on); err != nil {
			t.Fatal(err)
		}
	}
	var hunts []*Task
	for range 3 {
		task := g.newTask(t, db.TaskCreateOptions{})
		if err := g.m.ApplyTaskAdmission(task.ID, "created", "running", false, "resume", false, false, false); err != nil {
			t.Fatal(err)
		}
		hunts = append(hunts, task)
	}
	stays := func(task *Task) bool { l := task.lifecycleSnapshot(); return l.Paused && !l.Queued }
	// meanwhile runs change while the switch waits behind someone who controls the hunts.
	meanwhile := func(flip func(), change func()) {
		g.s.concMu.Lock()
		done := make(chan struct{})
		go func() { defer close(done); flip() }()
		time.Sleep(200 * time.Millisecond)
		change()
		g.s.concMu.Unlock()
		<-done
	}

	set(false)
	g.s.stopUnrecorded()
	hunts[1].localPauseIncomplete = true
	set(true)
	meanwhile(g.s.resumeRecorded, func() {
		if err := g.m.keepTaskPaused(hunts[0].ID); err != nil {
			t.Error(err)
		}
	})
	for i, want := range []bool{true, false, false} {
		if stays(hunts[i]) != want {
			t.Errorf("capture on again: hunt %d is paused: %v, want %v", i, !want, want)
		}
	}

	set(false)
	meanwhile(g.s.stopUnrecorded, func() { set(true) })
	if stays(hunts[1]) || stays(hunts[2]) {
		t.Error("paused although capture is on")
	}
}

// The capture switch is no one's decision about a hunt: after it every hunt is where
// it was, with the same check and the same place in the queue, also when the engine
// restarted in between. What a person pauses meanwhile stays paused.
func TestCaptureSwitchKeepsChecksQueueAndHand(t *testing.T) {
	if !taskExecutionPaused(abortCaptureOff) {
		t.Error("a check the switch cuts off is not open again")
	}
	// The restarts below bring back every hunt of the database: hunts that other tests
	// left running would take the two places.
	isolateTimeoutTestDB(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	first, was := m, m.TrafficEnabled()
	t.Cleanup(func() { first.Close() })
	t.Cleanup(restoreConcurrencySetting(t, first))
	t.Cleanup(func() { _, _ = first.SetTrafficEnabled(was) })
	_, err = m.SetTrafficEnabled(true)
	if err := errors.Join(err, m.SetConcurrency(true, 2)); err != nil {
		t.Fatal(err)
	}
	server := func(m *Manager) *Server {
		s := newAdmissionTestServer(m, nil)
		s.autoar, s.scopeGuard = testAutoARMode(""), &scopeguard.Guard{}
		s.engine.guardProblem = s.guardProblem
		return s
	}
	s, pg := server(m), m.pg // m changes with the restarts below
	var ids []string
	for range 6 {
		task, err := m.CreateTask("switch", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		t.Cleanup(func() { _ = pg.DeleteTask(id) })
		ids = append(ids, task.ID)
	}
	// Number 4 waits longer than number 2 and 3; 0 and 1 run; a person pauses number 5 later.
	for _, i := range []int{0, 1} {
		if err := m.ApplyTaskAdmission(ids[i], "created", "running", false, "resume", false, false, false); err != nil {
			t.Fatal(err)
		}
		s.engine.started.Store(ids[i], true)
	}
	for _, i := range []int{4, 2, 3, 5} {
		if err := m.EnqueueTask(ids[i], "resume"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	where := func(m *Manager) (run, wait []string) {
		type place struct {
			i  string
			at int64
		}
		var q []place
		for i, id := range ids {
			task, _ := m.Task(id)
			switch l := task.lifecycleSnapshot(); {
			case l.Queued:
				q = append(q, place{strconv.Itoa(i), l.QueuedAt})
			case !l.Paused:
				run = append(run, strconv.Itoa(i))
			}
		}
		slices.SortFunc(q, func(a, b place) int { return cmp.Compare(a.at, b.at) })
		for _, p := range q {
			wait = append(wait, p.i)
		}
		return run, wait
	}
	for round, restart := range []string{"", "while it is off", "before they went on"} {
		if _, err := m.SetTrafficEnabled(false); err != nil {
			t.Fatal(err)
		}
		s.stopUnrecorded()
		if run, wait := where(m); len(run)+len(wait) != 0 {
			t.Fatalf("round %d, capture off: %v run and %v wait", round, run, wait)
		}
		if round == 0 {
			byHand, _ := m.Task(ids[5])
			if _, err := s.applyTaskControl(byHand, "pause"); err != nil {
				t.Errorf("a person pauses what the switch paused: %v", err)
			}
		}
		if restart == "before they went on" {
			if _, err := m.SetTrafficEnabled(true); err != nil {
				t.Fatal(err)
			}
		}
		if restart != "" {
			if m, err = NewManager(t.TempDir(), ""); err != nil {
				t.Fatal(err)
			}
			next := m
			t.Cleanup(func() { next.Close() })
			s = server(m)
			s.restoreTaskRuntimes()
			s.resumeWG.Wait()
		}
		if restart != "before they went on" {
			if _, err := m.SetTrafficEnabled(true); err != nil {
				t.Fatal(err)
			}
			s.resumeRecorded()
		}
		run, wait := where(m)
		if got := strings.Join(run, " ") + " | " + strings.Join(wait, " "); got != "0 1 | 4 2 3" {
			t.Errorf("round %d: running and waiting are %q, want 0 1 | 4 2 3", round, got)
		}
		if byHand, _ := m.Task(ids[5]); !byHand.lifecycleSnapshot().Paused {
			t.Errorf("round %d: the hunt a person paused goes on", round)
		}
	}
}
