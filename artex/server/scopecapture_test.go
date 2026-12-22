package server

import (
	"context"
	"net/http"
	"net/http/httptest"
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
	if err := g.m.ApplyTaskAdmission(running.ID, "created", "running", false, "resume", false); err != nil {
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
	if err := g.m.ApplyTaskAdmission(old.ID, "created", "running", false, "resume", false); err != nil {
		t.Fatal(err)
	}
	g.s.reconcileConcurrency()
	if l := old.lifecycleSnapshot(); !l.Paused || l.PauseReason == "" {
		t.Errorf("a hunt from before goes on: %+v", l)
	}

	byHand := g.newTask(t, db.TaskCreateOptions{})
	if err := g.m.ApplyTaskAdmission(byHand.ID, "created", "running", false, "resume", false); err != nil {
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
		if err := g.m.ApplyTaskAdmission(task.ID, "created", "running", false, "resume", false); err != nil {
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
