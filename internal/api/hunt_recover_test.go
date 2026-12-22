package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/aiagent"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/hunt"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// huntStub is planner, worker and validator in one: it notes the order runs
// start in, and plans nothing, so a run ends at once unless hold is set.
type huntStub struct {
	started chan string
	hold    chan struct{}
}

func (s huntStub) Plan(ctx context.Context, runID string) (int, error) {
	s.started <- runID
	if s.hold != nil {
		select {
		case <-s.hold:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	return 0, nil
}
func (huntStub) Execute(context.Context, string, *db.HuntNode) (int, error) { return 1, nil }
func (huntStub) Verify(context.Context, string, *db.HuntNode) error         { return nil }

func useHuntStub(t *testing.T, s huntStub) {
	t.Helper()
	oldSvc, oldDelay, oldPoll := huntSvc, huntResumeDelay, huntResumePoll
	huntSvc = hunt.NewServiceWith(2, func(string) *hunt.Engine {
		return &hunt.Engine{Planner: s, Worker: s, Validator: s}
	})
	huntResumeDelay, huntResumePoll = 10*time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() {
		huntResumes.Wait() // it must not go on in the next test's database
		huntSvc, huntResumeDelay, huntResumePoll = oldSvc, oldDelay, oldPoll
	})
}

func deadHuntRun(t *testing.T) *db.HuntRun {
	t.Helper()
	run, err := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetRunStatus(run.ID, db.RunRunning); err != nil {
		t.Fatal(err)
	}
	return run
}

func waitHuntStatus(t *testing.T, id, want string) *db.HuntRun {
	t.Helper()
	var run *db.HuntRun
	for range 400 {
		if run, _ = db.GetRun(id); run != nil && run.Status == want && !huntSvc.IsRunning(id) {
			return run
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("run = %+v, want %s", run, want)
	return nil
}

func TestStopHuntRunNobodyExecutes(t *testing.T) {
	env := newMemberPagesEnv(t)
	useHuntStub(t, huntStub{started: make(chan string, 9)})
	r := huntBoardRouter()
	run := deadHuntRun(t)
	stop := func() string {
		w := req(t, r, http.MethodPost, "/api/hunt/runs/"+run.ID+"/stop", env.member, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("stop = %d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	if body := stop(); !strings.Contains(body, `"paused"`) {
		t.Errorf("stop on a dead run = %s", body)
	}
	if got, _ := db.GetRun(run.ID); got.Status != db.RunPaused {
		t.Errorf("status = %s, want paused", got.Status)
	}
	if body := stop(); !strings.Contains(body, "not running") {
		t.Errorf("second stop = %s", body)
	}
}

// Start on a paused run runs it, and a person's start ends the wait for an
// automatic one.
func TestStartHuntRunByHand(t *testing.T) {
	env := newMemberPagesEnv(t)
	s := huntStub{started: make(chan string, 9), hold: make(chan struct{})}
	useHuntStub(t, s)
	r := huntBoardRouter()
	run := deadHuntRun(t)
	if _, _, err := db.RecoverInterruptedRuns(true); err != nil {
		t.Fatal(err)
	}
	path := "/api/hunt/runs/" + run.ID + "/start"
	if w := req(t, r, http.MethodPost, path, env.member, nil); w.Code != http.StatusOK {
		t.Fatalf("start = %d %s", w.Code, w.Body.String())
	}
	<-s.started
	if w := req(t, r, http.MethodPost, path, env.member, nil); w.Code != http.StatusConflict {
		t.Errorf("second start = %d, want 409", w.Code)
	}
	resumeHuntRuns([]*db.HuntRun{run}) // must not start it again
	close(s.hold)
	if got := waitHuntStatus(t, run.ID, db.RunDone); got.StatusReason != "" {
		t.Errorf("reason left behind: %q", got.StatusReason)
	}
	if len(s.started) != 0 {
		t.Error("the run was started twice")
	}
	if out := mcpJSON(mcpHuntRuns(mcpRoleMember, "u", "", map[string]any{"action": "start", "id": run.ID})); !strings.Contains(out, run.ID) {
		t.Errorf("mcp start = %s", out)
	}
	<-s.started
	waitHuntStatus(t, run.ID, db.RunDone)
}

func TestHuntRunsResumeOneAtATime(t *testing.T) {
	newMemberPagesEnv(t)
	t.Setenv(huntengine.URLEnv, "")
	s := huntStub{started: make(chan string, 9), hold: make(chan struct{})}
	useHuntStub(t, s)
	first, second, stopped := deadHuntRun(t), deadHuntRun(t), deadHuntRun(t)
	RecoverInterruptedHuntRuns()
	if got, _ := db.GetRun(second.ID); got.Status != db.RunPaused || got.StatusReason != db.RunReasonRestartResumes {
		t.Fatalf("right after boot = %+v", got)
	}
	began := <-s.started
	select {
	case id := <-s.started:
		t.Fatalf("%s started while %s was running", id, began)
	case <-time.After(100 * time.Millisecond):
	}
	if status, err := stopHuntRun(stopped.ID); status != "paused" || err != nil {
		t.Fatalf("stop on a waiting run = %q %v", status, err)
	}
	close(s.hold)
	waitHuntStatus(t, first.ID, db.RunDone)
	waitHuntStatus(t, second.ID, db.RunDone)
	if got, _ := db.GetRun(stopped.ID); got.Status != db.RunPaused || got.StatusReason != "" {
		t.Errorf("a stopped run went on: %+v", got)
	}
}

func TestHuntRunsDoNotResumeWithTheNewEngine(t *testing.T) {
	newMemberPagesEnv(t)
	t.Setenv(huntengine.URLEnv, "http://127.0.0.1:1")
	t.Setenv(huntengine.SecretEnv, strings.Repeat("s", 40))
	s := huntStub{started: make(chan string, 9)}
	useHuntStub(t, s)
	run := deadHuntRun(t)
	RecoverInterruptedHuntRuns()
	time.Sleep(100 * time.Millisecond)
	if got, _ := db.GetRun(run.ID); got.Status != db.RunPaused || got.StatusReason != db.RunReasonRestart {
		t.Errorf("run = %+v", got)
	}
	if len(s.started) != 0 {
		t.Error("the run went on by itself")
	}
}

func TestHuntRunSecretsAreHidden(t *testing.T) {
	env := newMemberPagesEnv(t)
	useHuntStub(t, huntStub{started: make(chan string, 9)})
	r := huntBoardRouter()
	const secret = "Zx81kQ92vbT7pLmN40aa"
	w := req(t, r, http.MethodPost, "/api/hunt/runs", env.member, map[string]any{
		"target": "app.example.com", "instructions": "Test IDOR. Authorization: Bearer " + secret,
		"goals": []string{"use token=" + secret},
	})
	var made struct {
		Run     db.HuntRun `json:"run"`
		Warning string     `json:"warning"`
	}
	decodeJSON(t, w.Body.Bytes(), &made)
	if made.Warning == "" || strings.Contains(w.Body.String(), secret) {
		t.Errorf("create: warning %q, body %s", made.Warning, w.Body.String())
	}
	id := made.Run.ID
	if run, _ := db.GetRun(id); !strings.Contains(run.Instructions, secret) {
		t.Fatal("the engine lost the original text")
	}
	for _, c := range []struct {
		path, token string
		shown       bool
	}{
		{"/api/hunt/runs", env.member, false},
		{"/api/hunt/runs", env.admin, false}, // a list, for everyone
		{"/api/hunt/runs/" + id, env.member, false},
		{"/api/hunt/runs/" + id, env.admin, true},
		{"/api/hunt/runs/" + id + "/graph", env.member, false},
		{"/api/hunt/runs/" + id + "/graph", env.admin, true},
	} {
		w := req(t, r, http.MethodGet, c.path, c.token, nil)
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), secret) != c.shown {
			t.Errorf("%s (shown should be %v) = %d %s", c.path, c.shown, w.Code, w.Body.String())
		}
	}
	for _, c := range []struct {
		role, tool string
		args       map[string]any
		shown      bool
	}{
		{mcpRoleMember, "hunt_runs", map[string]any{"action": "status", "id": id}, false},
		{mcpRoleAdmin, "hunt_runs", map[string]any{"action": "status", "id": id}, true},
		{mcpRoleAdmin, "hunt_runs", map[string]any{"action": "list"}, false},
		{mcpRoleMember, "graph", map[string]any{"action": "run_graph", "id": id}, false},
		{mcpRoleMember, "graph", map[string]any{"action": "list_nodes", "run_id": id}, false},
	} {
		out := mcpJSON(mcpRoleTools[c.tool](c.role, "u", "", c.args))
		if !strings.Contains(out, id) || strings.Contains(out, secret) != c.shown {
			t.Errorf("%s %s %v (shown should be %v): %s", c.role, c.tool, c.args, c.shown, out)
		}
	}

	if err := db.SetSetting(connectorSettingPrefix+"x", `{"id":"x","kind":"sms","auth_token":"`+secret+`"}`); err != nil {
		t.Fatal(err)
	}
	w = req(t, r, http.MethodGet, "/api/hunt/connectors", env.admin, nil) // members are refused
	if !strings.Contains(w.Body.String(), `"auth_token":"[hidden]"`) || strings.Contains(w.Body.String(), secret) {
		t.Errorf("connectors = %s", w.Body.String())
	}
}

// The checks a run's worker records through the real platform tool are the
// run's own, and a finding cell leads to its finding or candidate.
func TestHuntRunChecksAreItsOwnAndLinked(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := huntBoardRouter()
	run, _ := db.CreateRun(db.HuntRun{Target: "example.com"})
	other, _ := db.CreateRun(db.HuntRun{Target: "example.com"})
	intent, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeIntent, Title: "check", Host: "api.example.com"})
	args := map[string]any{"action": "record", "rows": []any{
		map[string]any{"host": "api.example.com", "area": "/v1/pay", "class": "IDOR", "result": "finding", "detail": "proof"},
		map[string]any{"host": "api.example.com", "area": "/v1/me", "class": "idor", "result": "finding"},
		map[string]any{"host": "api.example.com", "area": "/login", "class": "sqli", "result": "clean"},
	}}
	w := hunt.NewAgentWorkerWith(func(ctx context.Context, _, _, _ string, _ int, _ string, _ aiagent.Caller) (string, []aiagent.LogEntry, error) {
		res := mcpCallToolRole(mcpRoleMember, "coverage", args)
		aiagent.NotePlatformCall(ctx, "coverage", args, res["content"].([]map[string]any)[0]["text"].(string))
		return `{"facts":[{"title":"done"}]}`, nil, nil
	})
	if _, err := w.Execute(context.Background(), run.ID, intent); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RecordHuntCoverage(db.HuntCoverage{Host: "www.example.com", Area: "/", Class: "xss", Result: db.CoverageClean, RunID: other.ID}); err != nil {
		t.Fatal(err)
	}
	// One of the two candidates was confirmed.
	fin := &db.Finding{Title: "IDOR on payments", Host: "api.example.com", Severity: "high", Status: "validated"}
	if err := db.CreateFinding(fin); err != nil {
		t.Fatal(err)
	}
	nodes, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFinding})
	for _, n := range nodes {
		if strings.HasSuffix(n.Title, "/v1/pay") {
			if err := db.UpdateNode(n.ID, db.HuntNodeEdit{FindingID: &fin.ID}); err != nil {
				t.Fatal(err)
			}
		}
	}
	get := func(id, view string) map[string]huntCheckRow {
		t.Helper()
		w := req(t, r, http.MethodGet, "/api/hunt/runs/"+id+"/coverage"+view, env.member, nil)
		var res struct {
			Coverage []huntCheckRow `json:"coverage"`
			Total    int            `json:"total"`
		}
		decodeJSON(t, w.Body.Bytes(), &res)
		if res.Total != len(res.Coverage) {
			t.Errorf("total = %d for %d rows", res.Total, len(res.Coverage))
		}
		out := map[string]huntCheckRow{}
		for _, c := range res.Coverage {
			out[c.Area] = c
		}
		return out
	}
	mine := get(run.ID, "")
	if len(mine) != 3 {
		t.Fatalf("own checks = %v", mine)
	}
	if mine["/v1/pay"].FindingID != fin.ID || mine["/v1/pay"].CandidateID != "" {
		t.Errorf("confirmed cell = %+v", mine["/v1/pay"])
	}
	if mine["/v1/me"].FindingID != 0 || mine["/v1/me"].CandidateID == "" {
		t.Errorf("waiting cell = %+v", mine["/v1/me"])
	}
	if mine["/login"].FindingID != 0 || mine["/login"].CandidateID != "" {
		t.Errorf("clean cell = %+v", mine["/login"])
	}
	if theirs := get(other.ID, ""); len(theirs) != 1 {
		t.Errorf("the other run shows %v", theirs)
	}
	all := get(other.ID, "?view=all")
	if len(all) != 4 || all["/v1/me"].CandidateID != "" {
		t.Errorf("everything known = %v; another run's candidate is not on this page", all)
	}
	if _, err := db.DeleteFindings([]int64{fin.ID}); err != nil {
		t.Fatal(err)
	}
	if c := get(run.ID, "")["/v1/pay"]; c.FindingID != 0 {
		t.Errorf("linked to a deleted finding: %+v", c)
	}
}
