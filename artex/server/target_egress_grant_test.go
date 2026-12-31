package server

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Approving a target can also write the task scope the egress proxy reads.
// Without the flag the approval still only pins the target, which is why a
// worker was blocked until the operator approved the same host a second time.
func TestTargetApprovalAllowEgressMatchesRunner(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	scope := taskRef(t, task)
	id := openTargetRow(t, g.m.pg, scope, "app.example.com", "203.0.113.7")

	code, body := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id),
		`{"decision":"allowed","allow_egress":true,"host":"evil.example"}`)
	if code != 200 {
		t.Fatalf("decide: %d %v", code, body)
	}
	if body["egress_error"] != nil {
		t.Fatalf("egress_error = %v", body["egress_error"])
	}
	granted := stringList(t, body["egress_granted"])
	for _, want := range []string{"app.example.com", "203.0.113.7"} {
		if !scopeHas(granted, want) {
			t.Fatalf("response granted %v, want %s", granted, want)
		}
	}
	if scopeHas(granted, "evil.example") || scopeHas(granted, "example.com") {
		t.Fatalf("response granted %v includes a host the operator did not approve", granted)
	}

	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	if !scopeHas(info.ScopeDomains, "=app.example.com") {
		t.Fatalf("runner domains = %v, want =app.example.com", info.ScopeDomains)
	}
	if scopeHas(info.ScopeDomains, "app.example.com") || scopeHas(info.ScopeDomains, "example.com") || scopeHas(info.ScopeDomains, "evil.example") {
		t.Fatalf("runner domains = %v widened past the approved host", info.ScopeDomains)
	}
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !pol.HostInScope("app.example.com") {
		t.Fatal("exact host denied")
	}
	for _, host := range []string{"example.com", "www.app.example.com", "evil.example"} {
		if pol.HostInScope(host) {
			t.Fatalf("approving app.example.com allowed %s", host)
		}
	}
	if !scopeHas(info.ScopeCIDRs, "203.0.113.7/32") {
		t.Fatalf("runner cidrs = %v, want 203.0.113.7/32", info.ScopeCIDRs)
	}
}

// Behind the scope guard the grant is the name alone: the target's DNS chooses the
// addresses, and a scope row for one opens it even when it is private.
func TestEgressGrantBehindTheGuardOpensNoAddress(t *testing.T) {
	g := newGateServer(t)
	agent.SetNetworkGuard(&agent.NetworkGuard{})
	t.Cleanup(func() { agent.SetNetworkGuard(nil) })
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	id := openTargetRow(t, g.m.pg, taskRef(t, task), "app.example.com", "10.0.0.7")

	code, body := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id),
		`{"decision":"allowed","allow_egress":true}`)
	if code != 200 || body["egress_error"] != nil {
		t.Fatalf("decide: %d %v", code, body)
	}
	if granted := stringList(t, body["egress_granted"]); len(granted) != 1 || granted[0] != "app.example.com" {
		t.Errorf("granted %v, want app.example.com alone", granted)
	}
	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	p, err := buildScopePolicy(task.ID, info, taskRules{}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckName(t.Context(), "app.example.com", 8443); err != nil {
		t.Errorf("the granted name: %v", err)
	}
	if p.CheckName(t.Context(), "10.0.0.7", 80) == nil {
		t.Error("an address from the target's DNS is open to every command")
	}
}

func TestTargetApprovalWithoutFlagLeavesEgressEmpty(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	scope := taskRef(t, task)
	id := openTargetRow(t, g.m.pg, scope, "app.example.com", "203.0.113.7")

	code, body := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id), `{"decision":"allowed"}`)
	if code != 200 {
		t.Fatalf("decide: %d %v", code, body)
	}
	if _, ok := body["egress_granted"]; ok {
		t.Fatalf("plain approval returned egress_granted: %v", body["egress_granted"])
	}
	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	if len(info.ScopeDomains) != 0 || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("runner scope = domains %v cidrs %v, want empty", info.ScopeDomains, info.ScopeCIDRs)
	}
}

func TestTargetApprovalDenyDoesNotGrantEgress(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	scope := taskRef(t, task)
	id := openTargetRow(t, g.m.pg, scope, "app.example.com", "203.0.113.7")

	code, body := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id),
		`{"decision":"denied","allow_egress":true}`)
	if code != 200 {
		t.Fatalf("decide: %d %v", code, body)
	}
	if _, ok := body["egress_granted"]; ok {
		t.Fatalf("denial returned egress_granted: %v", body["egress_granted"])
	}
	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	if len(info.ScopeDomains) != 0 || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("runner scope = domains %v cidrs %v, want empty", info.ScopeDomains, info.ScopeCIDRs)
	}
}

func TestAllowEgressOnNonTargetWritesNothing(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	id, err := g.m.pg.CreateInterceptPending(0, 0, task.ID, "worker", "Bash", []byte(`{"command":"ls"}`), "ask")
	if err != nil {
		t.Fatal(err)
	}

	code, body := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id),
		`{"decision":"allowed","allow_egress":true,"host":"evil.example"}`)
	if code != 200 {
		t.Fatalf("decide: %d %v", code, body)
	}
	if body["egress_error"] != nil {
		t.Fatalf("egress_error = %v", body["egress_error"])
	}
	if granted := stringList(t, body["egress_granted"]); len(granted) != 0 {
		t.Fatalf("non-target grant = %v", granted)
	}
	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	if len(info.ScopeDomains) != 0 || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("runner scope = domains %v cidrs %v, want empty", info.ScopeDomains, info.ScopeCIDRs)
	}
}

func TestBatchAllowEgressKeepsConversationApproval(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	taskReq := openTargetRow(t, g.m.pg, taskRef(t, task), "app.example.com", "203.0.113.7")
	conv, err := g.m.pg.CreateConversation("auto", "conversation target", nil)
	if err != nil {
		t.Fatal(err)
	}
	convReq := openTargetRow(t, g.m.pg, db.TargetScopeRef{ConversationID: conv.ID}, "chat.example.com", "203.0.113.8")

	code, body := g.do(t, "POST", "/api/intercept/pending/batch-decide",
		fmt.Sprintf(`{"ids":[%d,%d],"decision":"allowed","allow_egress":true}`, taskReq, convReq))
	if code != 200 {
		t.Fatalf("batch decide: %d %v", code, body)
	}
	taskResult := batchResult(t, body, taskReq)
	if taskResult["ok"] != true || taskResult["error"] != nil {
		t.Fatalf("task result = %v", taskResult)
	}
	if granted := stringList(t, taskResult["egress_granted"]); !scopeHas(granted, "app.example.com") {
		t.Fatalf("task grant = %v", granted)
	}
	convResult := batchResult(t, body, convReq)
	if convResult["ok"] != true || convResult["error"] != nil || convResult["egress_granted"] != nil {
		t.Fatalf("conversation result = %v", convResult)
	}
	detail, err := g.m.pg.GetInterceptDetail(convReq)
	if err != nil || detail == nil || detail.Status != "allowed" {
		t.Fatalf("conversation approval = %+v %v", detail, err)
	}
	if _, err := g.m.Assets().AddOperatorScope(taskID, "subdomain", "=a.example.test", "marker"); err == nil {
		t.Fatal("a suffix scope accepted an exact-host marker")
	}
}

func batchResult(t *testing.T, body map[string]any, id int64) map[string]any {
	t.Helper()
	raw, ok := body["results"].([]any)
	if !ok {
		t.Fatalf("results = %T %v", body["results"], body["results"])
	}
	for _, item := range raw {
		row, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("result = %T %v", item, item)
		}
		got, ok := row["id"].(float64)
		if ok && int64(got) == id {
			return row
		}
	}
	t.Fatalf("no result for %d in %v", id, body)
	return nil
}

func stringList(t *testing.T, v any) []string {
	t.Helper()
	raw, ok := v.([]any)
	if !ok {
		t.Fatalf("list = %T %v", v, v)
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("item = %T %v", item, item)
		}
		out = append(out, s)
	}
	return out
}

func TestEgressScopeFromTargetSkipsUnpinned(t *testing.T) {
	t.Parallel()
	got := egressScopeFromTarget(db.InterceptTarget{Host: "app.example.com", Outcome: "requested", ResolvedIPs: []string{"203.0.113.7"}})
	if len(got) != 0 {
		t.Fatalf("unpinned target granted %v", got)
	}
	got = egressScopeFromTarget(db.InterceptTarget{
		Host: "App.Example.com", Outcome: "pinned", PinnedIPs: []string{"203.0.113.7"},
	})
	if len(got) != 2 || got[0].kind != "exact_host" || got[0].value != "App.Example.com" || got[1].kind != "ip" || got[1].value != "203.0.113.7" {
		t.Fatalf("pinned target = %+v", got)
	}
	got = egressScopeFromTarget(db.InterceptTarget{Host: "app.example.com", Outcome: "pinned"})
	if len(got) != 1 || got[0].kind != "exact_host" || got[0].value != "app.example.com" {
		t.Fatalf("unconfirmed pin granted %v", got)
	}
	got = egressScopeFromTarget(db.InterceptTarget{
		Host: "198.51.100.10/24", Outcome: "pinned", PinnedIPs: []string{"198.51.100.10/24"},
	})
	if len(got) != 1 || got[0].kind != "cidr" || got[0].value != "198.51.100.0/24" {
		t.Fatalf("cidr target = %+v", got)
	}
}
