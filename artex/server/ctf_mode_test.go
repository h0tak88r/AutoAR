package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

// The tests here run each heuristic on a goal task and on a ctf task: the first
// must behave as before, the second must be spared.

func TestCTFTaskHasNoStatefulGuard(t *testing.T) {
	t.Setenv(intercept.StatefulGuardEnv, "on")
	for mode, want := range map[string]bool{"": true, db.TaskModeGoal: true, db.TaskModeCoverage: true, db.TaskModeCTF: false} {
		e, task := &Engine{}, &Task{ID: "77", TaskMode: mode}
		ctx := e.plannerGateContext(context.Background(), task, 0)
		if got := intercept.StatefulGuardFromContext(ctx) != nil; got != want {
			t.Errorf("mode %q: guard %v, want %v", mode, got, want)
		}
		// The approval scope of the target gate is there in every mode.
		task.targetGate.Store(true)
		if scope, ok := intercept.TargetScopeFromContext(ctx); !ok || scope.TaskID != "77" || !scope.Enabled() {
			t.Errorf("mode %q: target scope %+v %v", mode, scope, ok)
		}
	}
}

func TestCTFTaskHasNoStagnationWarning(t *testing.T) {
	t.Parallel()
	for mode, want := range map[string]string{db.TaskModeGoal: "tier 25", db.TaskModeCTF: ""} {
		m := &Manager{tasks: map[string]*Task{"7": {ID: "7", TaskMode: mode}}}
		f := newStagnationFixture(t, m, "7")
		f.start(41)
		f.send(41, 60)
		f.expect(mode, 41, "Bash", want)
	}
}

func TestCTFTaskIsNotHeldByABan(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "g")
	f.ban(banApp, 600)

	f = newBanFixture(t, "g")
	f.task.TaskMode = db.TaskModeCTF
	for _, status := range []int{200, 429, 429, 403, 403, 403} {
		for _, path := range []string{"/", "/login", "/help"} {
			f.get(banApp+path, status, map[string][]string{"Retry-After": {"600"}})
		}
	}
	f.l.wait()
	if bans, _ := f.l.health.Bans("7"); len(bans) != 0 {
		t.Fatalf("a ctf task has the bans %+v", bans)
	}
}

func TestCTFTaskStartsNoReporter(t *testing.T) {
	g := newGateServer(t)
	g.s.cfgMu.Lock()
	g.s.chatAgent = agent.NewChatAgent(newScopeProbeProvider(), "test-model", g.m.dir, nil, 10000)
	g.s.cfgMu.Unlock()
	goal, ctf := g.newTask(t, db.TaskCreateOptions{}), g.newTask(t, db.TaskCreateOptions{TaskMode: db.TaskModeCTF})
	queued := func(agentKey string, task *Task) int {
		g.s.StartTriggeredRun(agentKey, "t", "m", taskRef(t, task).TaskID, true, "", "")
		g.s.queueMu.Lock()
		defer g.s.queueMu.Unlock()
		n := len(g.s.triggerQ[agentKey])
		delete(g.s.triggerQ, agentKey)
		return n
	}
	if n := queued("reporter", ctf); n != 0 {
		t.Fatalf("a ctf task queued %d reports", n)
	}
	if n := queued("reporter", goal); n != 1 {
		t.Fatalf("a goal task queued %d reports, want 1", n)
	}
	if n := queued("other", ctf); n != 1 {
		t.Fatalf("another agent of a ctf task queued %d runs, want 1", n)
	}
}

// skip_goal_decomposition follows the mode unless the request sets it. A skipped
// goal is one node below the origin fact, and no model is asked for it.
func TestCreateTaskCTFAndSkippedDecomposition(t *testing.T) {
	g := newGateServer(t)
	for _, tc := range []struct {
		fields                string
		mode                  string
		skipped, coverage, qt bool
	}{
		{``, "goal", false, true, true},
		{`,"skip_goal_decomposition":true`, "goal", true, true, true},
		{`,"task_mode":"ctf"`, "ctf", true, false, false},
		{`,"task_mode":"ctf","skip_goal_decomposition":false,"coverage_enabled":true,"plan_quiet_mode":true,"target_gate":true`, "ctf", false, true, true},
	} {
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"ctf create","goal":"`+gateTestGoal+`"`+tc.fields+`}`)
		id, _ := body["id"].(string)
		if code != 201 || id == "" {
			t.Fatalf("create %q: %d %v", tc.fields, code, body)
		}
		g.cleanupTask(t, id)
		if body["task_mode"] != tc.mode || body["coverage_enabled"] != tc.coverage || body["plan_quiet_mode"] != tc.qt {
			t.Errorf("create %q: mode %v, coverage %v, quiet %v", tc.fields, body["task_mode"], body["coverage_enabled"], body["plan_quiet_mode"])
		}
		task, _ := g.m.Task(id)
		if want := strings.Contains(tc.fields, "target_gate"); task.targetScope(0).Enabled() != want {
			t.Errorf("create %q: target gate %v, want %v", tc.fields, !want, want)
		}
		goals, err := skippedGoals(task)
		if err != nil || (len(goals) == 1) != tc.skipped {
			t.Fatalf("create %q: seeded goals %+v, %v", tc.fields, goals, err)
		}
		if !tc.skipped {
			continue
		}
		// The context is cancelled: a model call would fail.
		steps := 0
		again, err := g.s.createGoals(g.s.ctx, task, func(db.Activity) { steps++ })
		if err != nil || len(again) != 1 || again[0].Text != gateTestGoal || steps != 0 {
			t.Fatalf("create %q: goals %+v, %v after %d steps", tc.fields, again, err, steps)
		}
		nodes, err := task.Store.ListByKind(db.KindGoal, 10)
		if err != nil || len(nodes) != 1 || nodes[0].State != "open" {
			t.Fatalf("create %q: goal nodes %+v, %v", tc.fields, nodes, err)
		}
		if origin, _ := task.Store.OriginFactID(); origin > 0 {
			edges, err := task.Store.Edges(100)
			if err != nil || !strings.Contains(fmt.Sprintf("%+v", edges), fmt.Sprintf("From:%d", origin)) {
				t.Fatalf("create %q: the goal hangs below nothing: %+v %v", tc.fields, edges, err)
			}
		}
	}
	if code, body := g.do(t, "POST", "/api/tasks", `{"description":"d","goal":"`+gateTestGoal+`","task_mode":"lab"}`); code != 400 || !strings.Contains(fmt.Sprint(body["error"]), "ctf") {
		t.Fatalf("an unknown mode gives %d %v", code, body)
	}
}

// An unmarked goal, as a decomposition leaves it, is not taken for a skipped one.
func TestSkippedGoalsReadsTheMark(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if _, err := seedRawGoal(task, nil); err != nil {
		t.Fatal(err)
	}
	if goals, err := skippedGoals(task); err != nil || len(goals) != 0 {
		t.Fatalf("goals = %+v, %v", goals, err)
	}
}

// A ctf task asks for the approval of its target and hides its credentials like any
// other task.
func TestCTFTaskKeepsTheTargetGateAndSecrets(t *testing.T) {
	g := newGateServer(t)
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(target.Close)
	for _, mode := range []string{"goal", "ctf"} {
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"ctf boundaries","goal":"`+strings.ReplaceAll(gateTestGoal, "127.0.0.1", "192.0.2.10")+`","task_mode":"`+mode+`","target_gate":true,"turbo":false,
			"credentials":[{"domain":"app.example.test","username":"u","password":"s3cret-ctf"}]}`)
		id, _ := body["id"].(string)
		if code != 201 || id == "" {
			t.Fatalf("%s: create %d %v", mode, code, body)
		}
		g.cleanupTask(t, id)
		task, _ := g.m.Task(id)
		tool := g.s.buildCustomTool(&db.Tool{Key: "ctf_probe", Kind: "http", Exec: execJSON(t, map[string]any{"url": target.URL})})
		if out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil); !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") {
			t.Errorf("%s: an unapproved target is answered %s", mode, out)
		}
		req := httptest.NewRequest("GET", "/api/tasks/"+id+"/credentials", nil)
		req.Header.Set("Authorization", "Bearer "+g.token)
		rec := httptest.NewRecorder()
		g.s.Handler().ServeHTTP(rec, req)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "__masked__") || strings.Contains(rec.Body.String(), "s3cret-ctf") {
			t.Errorf("%s: credentials are listed as %d %s", mode, rec.Code, rec.Body)
		}
		noAuth := httptest.NewRecorder()
		g.s.Handler().ServeHTTP(noAuth, httptest.NewRequest("GET", "/api/tasks/"+id, nil))
		if noAuth.Code != 401 {
			t.Errorf("%s: without a session the task is answered %d", mode, noAuth.Code)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests reached a target nobody approved", hits.Load())
	}
}

// The manager tells the recording proxy which tasks are ctf ones: the same loop is
// stopped for a goal task only.
func TestCTFTaskBashLoopThroughTheProxy(t *testing.T) {
	t.Setenv(traffic.BashPreemptRepeatEnv, "3")
	addr := recordingProxyTestAddr(t)
	g := newGateServerWithProxy(t, addr)
	t.Cleanup(g.m.Enrich().Close)
	if _, err := g.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "recording proxy", func() bool {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("same")) }))
	t.Cleanup(target.Close)
	tr := g.m.Traffic()
	for mode, want := range map[string]bool{db.TaskModeGoal: true, db.TaskModeCTF: false} {
		task := g.newTask(t, db.TaskCreateOptions{TaskMode: mode})
		var stopped atomic.Bool
		call := tr.BashLoopGuard().BeginBashCallForIntent(task.ID, 1, func() { stopped.Store(true) })
		proxy, err := url.Parse(tr.BashCallProxyURL("http://"+addr, task.ID, call.Token()))
		if err != nil {
			t.Fatal(err)
		}
		c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 10 * time.Second}
		for range 6 {
			resp, err := c.Get(target.URL + "/loop")
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
		}
		call.Finish()
		if stopped.Load() != want {
			t.Errorf("mode %s: loop stopped %v, want %v", mode, stopped.Load(), want)
		}
	}
}

// Quiet mode plans when a worker finished and left a slot without work or a new
// result, and still skips the round otherwise.
func TestQuietModePlansAfterAFinishedWorker(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	e, s := g.s.engine, task.Store
	add := func(kind, state string) int64 {
		t.Helper()
		id, err := s.AddNode(kind, map[string]any{"summary": kind}, 0, state, "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	add(db.KindGoal, "open")
	done := add(db.KindIntent, "done")
	for range g.m.Workers() - 1 {
		add(db.KindIntent, "running")
	}
	fp, err := s.OpenGoalFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	last, err := s.LastNodeID()
	if err != nil {
		t.Fatal(err)
	}
	e.goalFP.Store(task.ID, fp)
	e.planSeen.Store(task.ID, last)
	expect := func(when string, skipped bool) {
		t.Helper()
		if got := e.quietSkips(task); got != skipped {
			t.Fatalf("%s: skipped %v, want %v", when, got, skipped)
		}
		if left := len(task.pendingDone()); (left == 0) != skipped && when != "no worker finished" {
			t.Fatalf("%s: %d triggers left", when, left)
		}
		task.drainTriggers()
	}
	if g.m.Workers() > 1 {
		expect("no worker finished", true)
		task.NotifyDone(done)
		expect("a free slot and no intent for it", false)
	}
	open := add(db.KindIntent, "open")
	e.planSeen.Store(task.ID, open)
	task.NotifyDone(done)
	expect("an intent waits for the free slot", true)
	fact := add(db.KindFact, "confirmed")
	if err := s.Link(done, db.RelYields, fact); err != nil {
		t.Fatal(err)
	}
	task.NotifyDone(done)
	expect("a new fact", false)
	e.planSeen.Store(task.ID, fact)
	task.NotifyDone(done)
	expect("a fact the last round saw", true)

	// A worker that finishes after the check is not dropped unseen.
	task.NotifyDone(done)
	task.NotifyDone(open)
	if task.drainTriggersIfNoOOB(1) || len(task.pendingDone()) != 2 {
		t.Fatal("a finished worker was dropped without a look at it")
	}
}

func TestSkipGoalDecompositionNeedsAGoal(t *testing.T) {
	t.Parallel()
	(&Server{}).skipGoalDecomposition(&Task{ID: "1", Goal: "  "}) // no store: it must not reach it
	var req createTaskReq
	if err := json.Unmarshal([]byte(`{"goal":"g"}`), &req); err != nil || req.SkipGoalDecomposition != nil {
		t.Fatalf("unset decodes to %v, %v", req.SkipGoalDecomposition, err)
	}
}
