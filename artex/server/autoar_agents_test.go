package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// blockingModel answers as model once release is closed.
type blockingModel struct {
	model            string
	entered, release chan struct{}
}

func (p blockingModel) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return nil
}

func (p blockingModel) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	body := llmrec.NoteModel(ctx, 200, io.NopCloser(strings.NewReader(`{"model":"`+p.model+`"}`)))
	if p.entered != nil {
		close(p.entered)
		<-p.release
	}
	_, _ = io.Copy(io.Discard, body)
	return llm.Message{}, "stop", llm.Usage{InputTokens: 1, OutputTokens: 1}, nil
}

func TestWorkingAgents(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, engine: NewEngine(m), autoar: testAutoARMode("")}
	task, id := resumeTestTask(t, m)
	if _, err := m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.example", Username: "alice", Password: "hunter2-secret"}); err != nil {
		t.Fatal(err)
	}
	insertNode(t, m, id, "intent", "done", "now()")
	intent := insertNode(t, m, id, "intent", "running", "")
	worker := fmt.Sprintf("exp%d-worker-i%d", task.Store.ID(), intent)
	call := func(p llm.Provider, session string) {
		r := llmrec.Wrap(p, m.pg, "configured", "", "", "", func() bool { return false })
		ctx := llmrec.WithTaskID(transcript.WithSessionID(context.Background(), session), task.ID)
		_, _, _, _ = r.Complete(ctx, llm.CompletionRequest{})
	}
	type reply struct {
		Agents       []workingAgent
		Status       string
		Questions    []workerQuestion
		ModelRetryAt *time.Time `json:"model_retry_at"`
	}
	get := func(role, path string, out any) int {
		t.Helper()
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, signAs(httptest.NewRequest("GET", path, nil), "alice", role, time.Now()))
		if out != nil && w.Code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code
	}
	agents := func(role string) []workingAgent {
		t.Helper()
		var out reply
		if code := get(role, "/api/exploration/agents?task="+task.ID, &out); code != 200 {
			t.Fatalf("status %d", code)
		}
		return out.Agents
	}

	// The worker of the running intent, before it asked any model.
	if got := agents("member"); len(got) != 1 || got[0].Role != "worker" || got[0].Key != "intent:"+strconv.FormatInt(intent, 10) ||
		got[0].NodeID != strconv.FormatInt(intent, 10) || got[0].Title != "x" || got[0].Model != "" || got[0].Thinking {
		t.Fatalf("idle worker = %+v", got)
	}

	// Its model answered, it runs a tool, and the planner waits for its model.
	call(blockingModel{model: "answering-model"}, worker)
	if _, err := task.Store.AppendActivity(db.Activity{NodeID: &intent, Worker: "work#1", Kind: "tool_use", Tool: "Bash", Summary: "Bash curl -u alice:hunter2-secret"}); err != nil {
		t.Fatal(err)
	}
	plan := blockingModel{model: "plan-model", entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() { defer close(done); call(plan, fmt.Sprintf("exp%d-planner", task.Store.ID())) }()
	<-plan.entered
	got := agents("admin")
	if len(got) != 2 || got[0].Role != "planner" || got[0].Key != "plan" || !got[0].Thinking || got[0].Model != "configured" || got[0].Answered {
		t.Fatalf("planner = %+v", got)
	}
	if w := got[1]; w.Model != "answering-model" || !w.Answered || w.Thinking || w.Tool != "Bash" || !strings.Contains(w.Doing, "hunter2-secret") {
		t.Fatalf("worker = %+v", w)
	}
	if w := agents("member")[1]; strings.Contains(w.Doing, "hunter2") || !strings.Contains(w.Doing, secretMask) {
		t.Fatalf("a member sees the password of a test account: %q", w.Doing)
	}
	// Of several calls at once the one that still runs is shown, not the one that came back last.
	for _, a := range []db.Activity{
		{Kind: "tool_result", Tool: "Bash", Summary: "ok"},
		{Kind: "tool_use", Tool: "wait_for_lease", ToolUseID: "c1", Summary: "wait_for_lease {}"},
		{Kind: "tool_use", Tool: "traffic_get", ToolUseID: "c2", Summary: "traffic_get {}"},
		{Kind: "tool_result", Tool: "traffic_get", ToolUseID: "c2", Summary: "HTTP/1.1 200 OK"},
	} {
		a.NodeID, a.Worker = &intent, "work#1"
		if _, err := task.Store.AppendActivity(a); err != nil {
			t.Fatal(err)
		}
	}
	if w := agents("admin")[1]; w.Tool != "wait_for_lease" || w.Doing != "wait_for_lease {}" {
		t.Fatalf("worker with one of two calls open = %+v", w)
	}
	// A call that needs a person's approval marks its agent, and only that one.
	approve, err := m.pg.CreateInterceptPending(0, 0, task.ID, "work#1 · #"+strconv.FormatInt(intent, 10), "Bash", nil, "asks")
	if err != nil {
		t.Fatal(err)
	}
	if got := agents("member"); got[0].Approval || !got[1].Approval {
		t.Fatalf("waiting for an approval = %+v", got)
	}
	if err := m.pg.DecideInterceptPending(approve, "allowed"); err != nil {
		t.Fatal(err)
	}
	if got := agents("member"); got[1].Approval {
		t.Fatalf("after the approval = %+v", got)
	}
	if _, err := task.Store.AppendActivity(db.Activity{NodeID: &intent, Worker: "work#1", Kind: "tool_result", Tool: "wait_for_lease", ToolUseID: "c1", Summary: "granted"}); err != nil {
		t.Fatal(err)
	}
	if w := agents("admin")[1]; w.Tool != "wait_for_lease" || w.Doing != "granted" {
		t.Fatalf("worker after its calls = %+v", w)
	}
	// A call that a crash cut off is not running once a later turn is over.
	for _, a := range []db.Activity{
		{Kind: "tool_use", Tool: "Bash", ToolUseID: "c3", Summary: "Bash cut off"},
		{Kind: "tool_use", Tool: "Bash", ToolUseID: "c4", Summary: "Bash again"},
		{Kind: "tool_result", Tool: "Bash", ToolUseID: "c4", Summary: "done"},
		{Kind: "usage"},
	} {
		a.NodeID, a.Worker = &intent, "work#1"
		if _, err := task.Store.AppendActivity(a); err != nil {
			t.Fatal(err)
		}
	}
	if w := agents("admin")[1]; w.Doing != "done" {
		t.Fatalf("worker after a crash = %+v", w)
	}
	close(plan.release)
	<-done
	if got := agents("admin"); len(got) != 2 || got[0].Model != "plan-model" || !got[0].Answered || got[0].Thinking {
		t.Fatalf("planner between two calls = %+v", got)
	}
	// Its round is over.
	if _, err := task.Store.AppendActivity(db.Activity{Worker: "planner", Kind: "result", Summary: "planned"}); err != nil {
		t.Fatal(err)
	}
	if got := agents("admin"); len(got) != 1 || got[0].Role != "worker" {
		t.Fatalf("after the planner's round = %+v", got)
	}

	// A judge that checks the worker's command runs under the worker's context. It is
	// an agent of its own, and its model is not the worker's.
	judge := blockingModel{model: "judge-model", entered: make(chan struct{}), release: make(chan struct{})}
	done = make(chan struct{})
	go func() {
		defer close(done)
		r := llmrec.Wrap(judge, m.pg, "configured", "", "", "", func() bool { return false })
		scope := intercept.WithTargetScope(transcript.WithSessionID(context.Background(), worker), intercept.TargetScope{TaskID: task.ID})
		_, _, _, _ = r.Complete(s.judgeCaller(scope), llm.CompletionRequest{})
	}()
	<-judge.entered
	got = agents("admin")
	if len(got) != 2 || got[0].Role != "worker" || got[0].Thinking || got[0].Model != "answering-model" ||
		got[1].Role != "judge" || got[1].Key != "judge" || !got[1].Thinking {
		t.Fatalf("while a judge checks a command = %+v", got)
	}
	close(judge.release)
	<-done
	if got := agents("admin"); got[0].Model != "answering-model" || got[1].Model != "judge-model" {
		t.Fatalf("after the judge = %+v", got)
	}
	if models, err := m.pg.LastModels(task.Store.ID()); err != nil || models[worker] != "answering-model" {
		t.Fatalf("last models = %v %v", models, err)
	}

	// The status is the one the task pages show, and a pause ends the round of a
	// planner that was in the middle of a tool.
	call(blockingModel{model: "plan-model"}, fmt.Sprintf("exp%d-planner", task.Store.ID()))
	if _, err := task.Store.AppendActivity(db.Activity{Worker: "planner", Kind: "tool_use", Tool: "graph_overview", Summary: "graph_overview {}"}); err != nil {
		t.Fatal(err)
	}
	if got := agents("admin"); got[0].Role != "planner" || got[0].Tool != "graph_overview" {
		t.Fatalf("planner in a tool = %+v", got)
	}
	// Right after a restart nobody works on the intent of the stopped server yet.
	s.pendingResume.Store(task.ID, true)
	for _, a := range agents("member") {
		if a.Role == "worker" {
			t.Fatalf("a worker of the stopped server is at work: %+v", a)
		}
	}
	s.pendingResume.Delete(task.ID)

	// While no model answers, the page is told when the hunt tries again.
	var out reply
	if get("member", "/api/exploration/agents?task="+task.ID, &out); out.ModelRetryAt != nil {
		t.Fatalf("a hunt whose model answers tries again at %v", out.ModelRetryAt)
	}
	s.engine.modelFailed(task.ID, intent, time.Now())
	if get("member", "/api/exploration/agents?task="+task.ID, &out); out.ModelRetryAt == nil || time.Until(*out.ModelRetryAt) > time.Minute {
		t.Fatalf("a hunt without a model tries again at %v", out.ModelRetryAt)
	}
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	out = reply{}
	if get("member", "/api/exploration/agents?task="+task.ID, &out); out.Status != "paused" || out.ModelRetryAt != nil {
		t.Fatalf("status of a paused task = %q", out.Status)
	}
	for _, a := range out.Agents {
		if a.Role != "worker" {
			t.Fatalf("%s at work in a paused task", a.Role)
		}
	}

	// A question of a worker that paused for the answer.
	asked := userActivityWithAttachments("worker", operatorQuestionLead+"Does hunter2-secret still work? (this intent is pausing; reply here to resume it with your answer)", nil)
	asked.NodeID = &intent
	if _, err := task.Store.AppendActivity(asked); err != nil {
		t.Fatal(err)
	}
	for state, want := range map[string][]workerQuestion{"paused": {{Key: "intent:" + strconv.FormatInt(intent, 10), Text: "Does " + secretMask + " still work?"}}, "open": {}} {
		if _, err := m.pg.Exec(`UPDATE exploration_nodes SET state=$2 WHERE id=$1`, intent, state); err != nil {
			t.Fatal(err)
		}
		out = reply{}
		if get("member", "/api/exploration/agents?task="+task.ID, &out); !slices.Equal(out.Questions, want) || out.Questions == nil {
			t.Fatalf("questions of a worker that is %s = %+v", state, out.Questions)
		}
	}

	// The model of one session, kept in the database.
	var model struct{ Model string }
	if code := get("member", "/api/llm/answered?task="+task.ID+"&session=worker-i"+strconv.FormatInt(intent, 10), &model); code != 200 || model.Model != "answering-model" {
		t.Fatalf("answered model = %d %+v", code, model)
	}
	if code := get("member", "/api/llm/answered?session="+worker, &model); code != 200 || model.Model != "answering-model" {
		t.Fatalf("answered model by session = %d %+v", code, model)
	}
	model.Model = "unset"
	if code := get("member", "/api/llm/answered?session=conv-0", &model); code != 200 || model.Model != "" {
		t.Fatalf("unknown session = %d %+v", code, model)
	}
	if code := get("member", "/api/llm/answered", nil); code != 400 {
		t.Fatalf("no session = %d", code)
	}
	if code := get("member", "/api/exploration/agents?task=0", nil); code != 404 {
		t.Fatalf("unknown task = %d", code)
	}
}

// Session ids carry the exploration's id. A judge's call must count for its own
// task, not for the task whose id equals that number.
func TestJudgeCallsBelongToTheirTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, autoar: testAutoARMode("")}
	if _, err := m.pg.Exec(`SELECT nextval(pg_get_serial_sequence('explorations','id'))`); err != nil {
		t.Fatal(err)
	}
	task, _ := resumeTestTask(t, m)
	session := fmt.Sprintf("exp%d-worker-i1", task.Store.ID())
	ctx := intercept.WithTargetScope(transcript.WithSessionID(context.Background(), session), intercept.TargetScope{TaskID: task.ID})
	ctx = llmrec.WithWorker(s.toolModelCaller(ctx, judgeWorkerLane), judgeWorkerLane)
	_, _, _, _ = llmrec.Wrap(blockingModel{model: "judge-model"}, m.pg, "configured", "", "", "", func() bool { return false }).Complete(ctx, llm.CompletionRequest{})
	var got string
	if err := m.pg.QueryRow(`SELECT task_id FROM llm_usage WHERE session_id=$1`, session).Scan(&got); err != nil || got != task.ID {
		t.Fatalf("usage counted for task %q (%v), want %s", got, err, task.ID)
	}
	if live := llmrec.LiveCalls(task.ID); len(live) != 1 || live[0].Worker != judgeWorkerLane {
		t.Fatalf("live calls = %+v", live)
	}
}

func TestWorkingAgentsOrder(t *testing.T) {
	want := []workingAgent{
		{Role: "mainagent", Key: "main:0"}, {Role: "planner", Key: "plan"},
		{Role: "worker", Key: "intent:9"}, {Role: "worker", Key: "intent:10"}, {Role: "worker", Key: "intent:11"},
		{Role: "judge", Key: "judge"},
	}
	for i := range want {
		for j := range want {
			if agentBefore(want[i], want[j]) != (i < j) {
				t.Errorf("%s before %s = %v", want[i].Key, want[j].Key, i >= j)
			}
		}
	}
}

// A hunt can ask for its own number of workers; without one the setting counts.
func TestCreateTaskWorkers(t *testing.T) {
	g := newGateServer(t)
	before := g.m.Workers()
	if err := g.m.SetWorkers(4); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.SetWorkers(before) })
	for field, want := range map[string]int{`,"workers":1`: 1, ``: 4} {
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"workers","goal":"`+gateTestGoal+`"`+field+`}`)
		id, _ := body["id"].(string)
		if code != 201 || id == "" {
			t.Fatalf("create %q: %d %v", field, code, body)
		}
		g.cleanupTask(t, id)
		n, _ := strconv.ParseInt(id, 10, 64)
		stored, err := g.m.pg.GetTask(n) // as after a restart
		if err != nil {
			t.Fatal(err)
		}
		if got := g.m.taskWorkers(g.m.taskFromPG(stored)); got != want {
			t.Errorf("create %q: %d workers, want %d", field, got, want)
		}
	}
	if code, _ := g.do(t, "POST", "/api/tasks", `{"description":"workers","goal":"`+gateTestGoal+`","workers":21}`); code != 400 {
		t.Errorf("21 workers = %d, want 400", code)
	}
}

// The planner of a hunt follows up after every step. In ARTEX it waits while one runs.
func TestHuntsPlanAfterEveryStep(t *testing.T) {
	g := newGateServer(t)
	for _, c := range []struct {
		autoar bool
		field  string
		quiet  bool
	}{{false, "", true}, {true, "", false}, {true, `,"plan_quiet_mode":true`, true}} {
		g.s.autoar = nil
		if c.autoar {
			g.s.autoar = testAutoARMode("")
		}
		req := httptest.NewRequest("POST", "/api/tasks", strings.NewReader(`{"description":"plan","goal":"`+gateTestGoal+`"`+c.field+`}`))
		req.Header.Set("Authorization", "Bearer "+g.token)
		rec, body := httptest.NewRecorder(), map[string]any{}
		g.s.Handler().ServeHTTP(rec, signAs(req, "owner", "admin", time.Now()))
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		id, _ := body["id"].(string)
		if rec.Code != 201 || id == "" {
			t.Fatalf("%+v: %d %s", c, rec.Code, rec.Body)
		}
		g.cleanupTask(t, id)
		n, _ := strconv.ParseInt(id, 10, 64)
		if stored, err := g.m.pg.GetTask(n); err != nil || stored.PlanQuietMode != c.quiet {
			t.Errorf("%+v: quiet mode %v (%v)", c, stored.PlanQuietMode, err)
		}
	}
}

// A task has its scope, rules and test accounts before its first agent starts,
// and a refused entry leaves no task behind.
func TestCreateTaskWithScope(t *testing.T) {
	g := newGateServer(t)
	body := `{"description":"scope","goal":"` + gateTestGoal + `","target_gate":true,"scope":[{"kind":"subdomain","value":"shop.acme.test","reason":"program"}],
"constraints":[{"kind":"deny","text":"No load tests."}],"credentials":[{"domain":"shop.acme.test","username":"alice","password":"pw-1"}]`
	code, made := g.do(t, "POST", "/api/tasks", body+`}`)
	id, _ := made["id"].(string)
	if code != 201 || id == "" {
		t.Fatalf("create: %d %v", code, made)
	}
	g.cleanupTask(t, id)
	n, _ := strconv.ParseInt(id, 10, 64)
	rows, err := g.m.Assets().ListTaskScopeWithSources(n)
	if err != nil || len(rows) != 1 || rows[0].Domain != "shop.acme.test" {
		t.Errorf("scope = %+v, %v", rows, err)
	}
	if creds, err := g.m.pg.TaskCredentials(n); err != nil || len(creds) != 1 || creds[0].Password != "pw-1" {
		t.Errorf("credentials = %+v, %v", creds, err)
	}
	if _, list := g.do(t, "GET", "/api/tasks/"+id+"/constraints", ""); !strings.Contains(fmt.Sprint(list), "No load tests.") {
		t.Errorf("constraints = %v", list)
	}

	// A program can have no entry that opens a host by itself. The goal opens none then.
	// Its targets are in the goal, so the first asset does not come from the description.
	goal := "Audit https://elsewhere.test/login for authentication flaws and record verified reproduction evidence of each one."
	for scope, want := range map[string]struct {
		opened int
		asset  string
	}{`,"scope":[]`: {0, "elsewhere.test"}, ``: {1, "reports.test"}} {
		_, made := g.do(t, "POST", "/api/tasks", `{"description":"As in https://reports.test/7","goal":"`+goal+`","target_gate":true`+scope+`}`)
		id, _ := made["id"].(string)
		g.cleanupTask(t, id)
		n, _ := strconv.ParseInt(id, 10, 64)
		if grants, err := g.m.pg.TaskEgressGrants(n); err != nil || len(grants) != want.opened {
			t.Errorf("sent %q: hosts opened %+v, %v, want %d", scope, grants, err, want.opened)
		}
		var asset string
		if err := g.m.pg.QueryRow(`SELECT a.domain FROM task_asset_links l JOIN assets a ON a.id=l.asset_id WHERE l.task_id=$1 AND l.source='task'`, n).Scan(&asset); err != nil || asset != want.asset {
			t.Errorf("sent %q: first asset %q, %v, want %s", scope, asset, err, want.asset)
		}
	}

	count := func() (n int) {
		t.Helper()
		if err := g.m.pg.QueryRow(`SELECT count(*) FROM tasks`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	for name, bad := range map[string]string{
		"scope":      `{"description":"x","goal":"` + gateTestGoal + `","scope":[{"kind":"planet","value":"mars"}]}`,
		"constraint": `{"description":"x","goal":"` + gateTestGoal + `","constraints":[{"kind":"maybe","text":"x"}]}`,
		"credential": `{"description":"x","goal":"` + gateTestGoal + `","credentials":[{"domain":"","username":"","password":"p"}]}`,
	} {
		if code, out := g.do(t, "POST", "/api/tasks", bad); code != 400 || count() != before {
			t.Errorf("bad %s: %d %v, %d tasks, want %d", name, code, out, count(), before)
		}
	}
}
