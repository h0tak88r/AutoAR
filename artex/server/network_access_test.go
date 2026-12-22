package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func TestNetworkAccessOperatorApprovalAndRevocation(t *testing.T) {
	f := newCompanyEgressFixture(t)
	task, err := f.m.CreateTask("network intent", "owned fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = f.pg.DeleteTask(tid) })
	prev := agent.CurrentSandboxExecutor()
	runner := &stubSandboxClient{}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	ctx := agent.WithSandboxRunInfo(t.Context(), taskSandboxRunInfo(f.pg, t.TempDir(), task.ID))
	ts := agent.NewToolSet(nil, "worker")
	ts.SetTaskID(tid)
	ts.SetAssetStore(f.as, f.pg.Companies())
	var tool actool.CoreTool
	for _, candidate := range ts.WorkerTools() {
		if candidate.Name() == "network_access" {
			tool = candidate
		}
	}
	if tool == nil {
		t.Fatal("network_access not bound to worker")
	}
	call := func(want string) {
		t.Helper()
		res, err := tool.Call(ctx, json.RawMessage(`{"host":"198.51.100.7","reason":"owned fixture"}`), nil)
		if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"status":"`+want+`"`) {
			t.Fatalf("%v %s", err, res.Flatten())
		}
	}
	// A policy constructed before approval must also see updates on later dials.
	panelPolicy := agent.SandboxEgressPolicy(ctx)
	call("approval_pending")
	call("approval_pending")
	rows, err := f.as.ListTaskScope(tid)
	if err != nil || len(rows) != 1 || rows[0].ApprovedByOperator {
		t.Fatalf("request grants/duplicates: %+v %v", rows, err)
	}
	if _, err := panelPolicy.ResolveAndCheck(ctx, "198.51.100.7"); err == nil {
		t.Fatalf("unapproved dial: %v", err)
	}
	// Exercise the same operator-only API used by the overview approval button.
	r := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/scope", strings.NewReader(`{"kind":"ip","value":"198.51.100.7","reason":"operator approval"}`))
	r.SetPathValue("id", task.ID)
	w := httptest.NewRecorder()
	f.s.taskScopeAdd(w, r)
	if w.Code != 200 {
		t.Fatalf("approval API: %d %s", w.Code, w.Body)
	}
	call("in_scope")
	if err := panelPolicy.CheckURL(t.Context(), "http://198.51.100.7/fixture"); err != nil {
		t.Fatal("stale URL precheck after approval", err)
	}
	if _, err := panelPolicy.ResolveAndCheck(ctx, "198.51.100.7"); err != nil {
		t.Fatal("stale panel policy", err)
	}
	if _, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	if len(runner.execs) != 1 || len(runner.execs[0].ScopeCIDRs) != 1 {
		t.Fatalf("stale runner policy: %+v", runner.execs)
	}
	// Revocation must reach the next call on the SAME context, not only a new run.
	rows, err = f.as.ListTaskScope(tid)
	if err != nil || len(rows) != 1 || !rows[0].ApprovedByOperator {
		t.Fatalf("approved row: %+v %v", rows, err)
	}
	r = httptest.NewRequest(http.MethodDelete, "/api/tasks/"+task.ID+"/scope/1", nil)
	r.SetPathValue("id", task.ID)
	r.SetPathValue("sid", strconv.FormatInt(rows[0].ID, 10))
	w = httptest.NewRecorder()
	f.s.taskScopeDelete(w, r)
	if w.Code != 200 {
		t.Fatalf("revoke API: %d %s", w.Code, w.Body)
	}
	if _, err := panelPolicy.ResolveAndCheck(ctx, "198.51.100.7"); err == nil {
		t.Fatalf("revoked dial: %v", err)
	}
	if err := panelPolicy.CheckURL(t.Context(), "http://198.51.100.7/fixture"); err == nil {
		t.Fatal("stale URL precheck after revocation", err)
	}
	if _, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	if len(runner.execs[1].ScopeCIDRs) != 0 {
		t.Fatal("revoked grant sent to runner")
	}
	call("approval_pending")
	// Enabling an explicit block rule wins over an approved task scope.
	if _, err := f.pg.Exec(`UPDATE tasks SET target_gate=true WHERE id=$1`, tid); err != nil {
		t.Fatal(err)
	}
	if _, err := f.as.AddOperatorScope(tid, "ip", "198.51.100.7", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.as.CreateTaskInterceptRule(tid, "block", "exact_ip", "198.51.100.7", "fixture", true); err != nil {
		t.Fatal(err)
	}
	call("denied")
	// Declarations still respect explicit blocks when runtime target gating is off.
	if _, err := f.pg.Exec(`UPDATE tasks SET target_gate=false WHERE id=$1`, tid); err != nil {
		t.Fatal(err)
	}
	call("denied")
}

func TestNetworkScopeReadFailureNeverExecutesWithStaleGrant(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	runner := &stubSandboxClient{}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"stale.invalid"}, RefreshScope: func(context.Context) ([]string, []string, error) { return nil, nil, errors.New("store unavailable") }})
	if _, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err == nil || !strings.Contains(err.Error(), "NETWORK_POLICY_UNAVAILABLE") {
		t.Fatalf("missing failure: %v", err)
	}
	if len(runner.execs) != 0 {
		t.Fatal("executed with stale grant")
	}
}
