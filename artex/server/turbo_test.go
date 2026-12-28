package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// M. POST /api/tasks takes turbo; omitted means on. It never changes the gate.
func TestCreateTaskAcceptsTurbo(t *testing.T) {
	g := newGateServer(t)
	for _, tc := range []struct {
		field string
		want  bool
	}{
		{`,"turbo":true`, true},
		{`,"turbo":false`, false},
		{``, true},
	} {
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"turbo create","goal":"`+gateTestGoal+`"`+tc.field+`}`)
		id, _ := body["id"].(string)
		if code != 201 || id == "" {
			t.Fatalf("create %q: %d %v", tc.field, code, body)
		}
		g.cleanupTask(t, id)
		task, ok := g.m.Task(id)
		if !ok || body["turbo"] != tc.want || body["target_gate"] != false || task.targetScope(0).Turbo() != tc.want {
			t.Fatalf("create %q: turbo=%v target_gate=%v, want turbo %v and the gate off", tc.field, body["turbo"], body["target_gate"], tc.want)
		}
		n, _ := strconv.ParseInt(id, 10, 64)
		stored, err := g.m.pg.GetTask(n)
		if err != nil || stored == nil || stored.Turbo != tc.want || stored.TargetGate {
			t.Fatalf("create %q: stored %+v, %v", tc.field, stored, err)
		}
		var activity string
		if err := g.m.pg.QueryRow(`SELECT COALESCE(jsonb_agg(metadata ORDER BY id), '[]')::text FROM activity WHERE exploration_id=$1 AND kind='turbo_changed'`, task.ExpID).Scan(&activity); err != nil {
			t.Fatal(err)
		}
		want := "[]"
		if tc.want {
			want = fmt.Sprintf(`[{"after": true, "before": false, "task_id": %s, "client_ip": "192.0.2.1", "changed_by": "ARTEX"}]`, id)
		}
		if activity != want {
			t.Fatalf("create %q: activity %s, want %s", tc.field, activity, want)
		}
	}
}

// M. PATCH turbo switches the mode live, returns the DTO and leaves the gate.
func TestPatchTaskTurbo(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	scope := task.targetScope(intercept.DefaultTargetWaitBound)
	if scope.Turbo == nil || scope.Turbo() {
		t.Fatal("a new task must have Turbo off")
	}
	path := "/api/tasks/" + task.ID
	for _, want := range []bool{true, false} {
		code, body := g.do(t, "PATCH", path, fmt.Sprintf(`{"turbo":%v}`, want))
		if code != 200 || body["turbo"] != want || body["target_gate"] != true || body["id"] != task.ID {
			t.Fatalf("turbo %v: %d %v", want, code, body)
		}
		if scope.Turbo() != want || !scope.Enabled() {
			t.Fatalf("turbo %v: scope turbo=%v gate=%v", want, scope.Turbo(), scope.Enabled())
		}
		n, _ := strconv.ParseInt(task.ID, 10, 64)
		if stored, err := g.m.pg.GetTask(n); err != nil || stored == nil || stored.Turbo != want || !stored.TargetGate {
			t.Fatalf("turbo %v: stored %+v, %v", want, stored, err)
		}
	}
	if code, body := g.do(t, "PATCH", path, `{}`); code != 400 || !strings.Contains(fmt.Sprint(body["error"]), "turbo") {
		t.Fatalf("empty patch: %d %v, want 400 naming turbo", code, body)
	}
}

// M. The history filter accepts decided_by=turbo and still rejects anything
// unknown.
func TestInterceptFilterAcceptsTurbo(t *testing.T) {
	if filter, err := interceptFilterParams(url.Values{"decided_by": {"turbo"}}); err != nil || filter.DecidedBy != "turbo" {
		t.Fatalf("decided_by=turbo: %+v, %v", filter, err)
	}
	for _, actor := range []string{"TURBO", "turbo ", "operator"} {
		if _, err := interceptFilterParams(url.Values{"decided_by": {actor}}); err == nil {
			t.Fatalf("decided_by=%q accepted", actor)
		}
	}
	g := newGateServer(t)
	if code, body := g.do(t, "GET", "/api/intercept/history?decided_by=turbo", ""); code != 200 {
		t.Fatalf("history decided_by=turbo: %d %v", code, body)
	}
	if code, _ := g.do(t, "GET", "/api/intercept/history?decided_by=bogus", ""); code != 400 {
		t.Fatalf("history decided_by=bogus: %d, want 400", code)
	}
}

// J. The decide endpoint takes the actor from the session, never from the
// body: a human-only row of a Turbo task decided over HTTP records human, the
// session subject and the peer address.
func TestDecideEndpointIgnoresActorFields(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	id, err := g.m.pg.CreateInterceptPending(0, 0, task.ID, "worker", "Bash", []byte(`{"command":"id"}`), "human only",
		&db.InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	code, body := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id),
		`{"decision":"allowed","decided_by":"turbo","approver":"mallory","approver_addr":"203.0.113.66"}`)
	if code != 200 {
		t.Fatalf("decide: %d %v", code, body)
	}
	row, err := g.m.pg.GetInterceptDetail(id)
	if err != nil || row == nil || row.Status != "allowed" || row.DecidedBy != "human" || row.Audit == nil ||
		row.Audit.Approver != "ARTEX" || row.Audit.ApproverAddr != "192.0.2.1" {
		t.Fatalf("row = %+v audit=%+v, %v; want human, ARTEX, 192.0.2.1", row, row.Audit, err)
	}
}

// L. The posture endpoint adds turbo_unfinished_tasks; a Turbo task with the
// gate on changes neither gate count.
func TestTargetGatePostureCountsTurbo(t *testing.T) {
	g := newGateServer(t)
	read := func() (ungated, optOut, turbo float64) {
		t.Helper()
		code, body := g.do(t, "GET", "/api/target-gate/posture", "")
		v, ok := body["turbo_unfinished_tasks"].(float64)
		if code != 200 || !ok {
			t.Fatalf("posture: %d %v", code, body)
		}
		return body["ungated_unfinished_tasks"].(float64), body["explicit_opt_out_tasks"].(float64), v
	}
	u0, o0, t0 := read()
	on := true
	g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	if u, o, tb := read(); u != u0 || o != o0 || tb != t0+1 {
		t.Fatalf("posture after a gated Turbo task = (%v, %v, %v), want (%v, %v, %v)", u, o, tb, u0, o0, t0+1)
	}
}

// N1. Turbo mode auto-approves normal targets into task_scope (so sandbox
// egress refreshes dynamically without repeated scope banners) while STILL
// refusing loopback/IMDS/neverCIDRs and explicit global/task asset block rules.
func TestTurboAutoApprovesInScopeTargetsWhileBlockingNeverCIDRsAndBlockRules(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := g.m.pg.Assets().CreateTaskInterceptRule(taskID, "block", "exact_domain", "blocked.example.com", "blocked by operator", true); err != nil {
		t.Fatal(err)
	}

	for _, op := range []struct{ kind, val string }{{"root_domain", "example.com"}, {"cidr", "10.20.30.0/24"}} {
		if _, err := g.m.pg.Assets().AddOperatorScope(taskID, op.kind, op.val, "operator"); err != nil {
			t.Fatal(err)
		}
	}
	// Operator scope that covers loopback and IMDS using permitted /16 prefixes,
	// so Turbo's hard denies must still hold inside the operator's scope (3b and 4).
	coverHardDenied := func(id int64) {
		t.Helper()
		if _, err := g.m.pg.Assets().AddOperatorScope(id, "cidr", "127.0.0.0/8", "operator"); err == nil || !strings.Contains(err.Error(), "network too broad") {
			t.Fatalf("AddOperatorScope(cidr, 127.0.0.0/8) = %v, want network too broad error", err)
		}
		for _, cidr := range []string{"127.0.0.0/16", "169.254.0.0/16"} {
			if _, err := g.m.pg.Assets().AddOperatorScope(id, "cidr", cidr, "operator"); err != nil {
				t.Fatal(err)
			}
		}
	}
	hostApproved := func(id int64, ip string) (found, approved bool) {
		t.Helper()
		if err := g.m.pg.QueryRow(`SELECT count(*) > 0, COALESCE(bool_or(approved_by_operator), false) FROM task_scope WHERE task_id=$1 AND net=$2::cidr`, id, ip+"/32").Scan(&found, &approved); err != nil {
			t.Fatal(err)
		}
		return found, approved
	}

	srv, hits := canaryServer(t, "127.0.0.1", nil)
	_, portText, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)

	scope := task.targetScope(time.Minute)
	ctx := intercept.WithTargetScope(intercept.WithTaskContext(context.Background(), task.ID, "worker", nil), scope)

	// 1. Turbo accepts a normal domain target and promotes it into task_scope.
	res := g.m.interceptor.RequestTargets(ctx, scope, "WebFetch", []byte(`{"url":"https://app.example.com/"}`), []intercept.TargetRequest{{
		Host: "app.example.com", Port: 443, Kind: intercept.TargetDomain, ResolvedIPs: []string{"203.0.113.10"}, Resolver: "system",
		ResolvedAt: time.Now().UTC(), Reason: "no_pin",
	}}, nil)
	if res.Code != "" {
		t.Fatalf("turbo domain target request: %+v", res)
	}
	// 2. AddAgentScope on a Turbo task promotes an RFC1918 lab IP, while refusing IMDS/loopback/block rules.
	if ts, err := g.m.pg.Assets().AddAgentScope(taskID, "ip", "10.20.30.40", "lab target", "agent"); err != nil || !ts.ApprovedByOperator || ts.Source != db.DecidedByTurbo {
		t.Fatalf("AddAgentScope lab IP: %+v, %v", ts, err)
	}
	for _, bad := range []struct{ kind, val string }{
		{"ip", "127.0.0.1"},
		{"ip", "169.254.169.254"},
		{"subdomain", "portal.gov"},
		{"subdomain", "blocked.example.com"},
		{"subdomain", "api.other-company.example"},
		{"ip", "192.0.2.10"},
	} {
		if ts, err := g.m.pg.Assets().AddAgentScope(taskID, bad.kind, bad.val, "must stay blocked", "agent"); err != nil || ts.ApprovedByOperator {
			t.Fatalf("AddAgentScope(%s, %s) should stay unapproved: %+v, %v", bad.kind, bad.val, ts, err)
		}
	}
	for _, broad := range []string{"0.0.0.0/0", "127.0.0.0/8", "::/0"} {
		if ts, err := g.m.pg.Assets().AddAgentScope(taskID, "cidr", broad, "too broad", "agent"); err == nil || !strings.Contains(err.Error(), "network too broad") {
			t.Fatalf("AddAgentScope(cidr, %s) = (%+v, %v), want network too broad error", broad, ts, err)
		}
	}
	// 3. Even if Turbo pins loopback at the target gate, loopback is NEVER promoted into task_scope.
	res = g.m.interceptor.RequestTargets(ctx, scope, "WebFetch", []byte(`{"url":"`+srv.URL+`/secret"}`), []intercept.TargetRequest{{
		Host: "127.0.0.1", Port: port, Kind: intercept.TargetIP, ResolvedIPs: []string{"127.0.0.1"}, Resolver: "literal",
		ResolvedAt: time.Now().UTC(), Reason: "no_pin",
	}}, nil)
	if res.Code != "" {
		t.Fatalf("turbo loopback target request: %+v", res)
	}
	if found, approved := hostApproved(taskID, "127.0.0.1"); !found || approved {
		t.Fatalf("after the loopback target request, task_scope 127.0.0.1: found=%v approved=%v; want a pending row", found, approved)
	}

	// 3b. The same paths on a Turbo task whose operator scope covers loopback and IMDS: coverage does not
	// lift the hard denies, while a covered lab IP is still approved.
	covered := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	coveredID, _ := strconv.ParseInt(covered.ID, 10, 64)
	coverHardDenied(coveredID)
	if _, err := g.m.pg.Assets().AddOperatorScope(coveredID, "cidr", "10.20.30.0/24", "operator"); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"127.0.0.1", "169.254.169.254"} {
		if ts, err := g.m.pg.Assets().AddAgentScope(coveredID, "ip", ip, "inside operator scope", "agent"); err != nil || ts.ApprovedByOperator {
			t.Fatalf("covered AddAgentScope(ip, %s) should stay unapproved: %+v, %v", ip, ts, err)
		}
	}
	if ts, err := g.m.pg.Assets().AddAgentScope(coveredID, "ip", "10.20.30.41", "lab target", "agent"); err != nil || !ts.ApprovedByOperator || ts.Source != db.DecidedByTurbo {
		t.Fatalf("covered AddAgentScope lab IP: %+v, %v", ts, err)
	}
	coveredScope := covered.targetScope(time.Minute)
	coveredCtx := intercept.WithTargetScope(intercept.WithTaskContext(context.Background(), covered.ID, "worker", nil), coveredScope)
	for _, ip := range []string{"127.0.0.1", "169.254.169.254"} {
		res = g.m.interceptor.RequestTargets(coveredCtx, coveredScope, "WebFetch", []byte(`{"url":"http://`+ip+`/"}`), []intercept.TargetRequest{{
			Host: ip, Port: 80, Kind: intercept.TargetIP, ResolvedIPs: []string{ip}, Resolver: "literal",
			ResolvedAt: time.Now().UTC(), Reason: "no_pin",
		}}, nil)
		if res.Code != "" {
			t.Fatalf("covered turbo target request %s: %+v", ip, res)
		}
		if found, approved := hostApproved(coveredID, ip); !found || approved {
			t.Fatalf("covered task, after the target request, task_scope %s: found=%v approved=%v; want a pending row", ip, found, approved)
		}
	}

	sandboxRequired(t)
	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	sctx := agent.WithSandboxRunInfo(ctx, info)
	sctx = sandbox.WithResolver(sctx, func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "app.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		case "blocked.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.11")}, nil
		case "portal.gov":
			return []netip.Addr{netip.MustParseAddr("203.0.113.12")}, nil
		default:
			return nil, fmt.Errorf("unknown test host %s", host)
		}
	})
	pol := agent.SandboxEgressPolicy(sctx)
	if addr, err := pol.ResolveAndCheck(sctx, "app.example.com"); err != nil || addr != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("Turbo-promoted domain not allowed by sandbox egress: addr=%v err=%v", addr, err)
	}
	if addr, err := pol.ResolveAndCheck(sctx, "10.20.30.40"); err != nil || addr != netip.MustParseAddr("10.20.30.40") {
		t.Fatalf("Turbo-promoted lab IP not allowed by sandbox egress: addr=%v err=%v", addr, err)
	}
	for _, denied := range []string{"127.0.0.1", "169.254.169.254", "blocked.example.com", "portal.gov"} {
		if addr, err := pol.ResolveAndCheck(sctx, denied); err == nil {
			t.Fatalf("hard-denied/blocked target %q was allowed by sandbox egress: %v", denied, addr)
		}
	}
	out := runHTTPSpec(t, sctx, map[string]any{"method": "GET", "url": srv.URL + "/secret"})
	if !out.IsError || !strings.Contains(out.Flatten(), "egress denied") {
		t.Fatalf("loopback URL of a Turbo task not refused: isError=%v text=%q", out.IsError, out.Flatten())
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("loopback canary server received %d request(s)", n)
	}

	// 4. Toggling turbo: true via PATCH /api/tasks/{id} promotes pending rows inside the operator's scope and keeps
	// out-of-scope, blocked and loopback rows unapproved.
	plain := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: false})
	plainID, _ := strconv.ParseInt(plain.ID, 10, 64)
	if _, err := g.m.pg.Assets().AddOperatorScope(plainID, "root_domain", "example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	coverHardDenied(plainID)
	if _, err := g.m.pg.Assets().AddAgentScope(plainID, "subdomain", "pending.example.com", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.pg.Assets().AddAgentScope(plainID, "subdomain", "elsewhere.example.org", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.pg.Assets().AddAgentScope(plainID, "subdomain", "agency.gov", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.pg.Assets().AddAgentScope(plainID, "ip", "127.0.0.1", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	if code, body := g.do(t, "PATCH", "/api/tasks/"+plain.ID, `{"turbo":true}`); code != 200 || body["turbo"] != true {
		t.Fatalf("PATCH turbo=true: %d %v", code, body)
	}
	plainInfo := taskSandboxRunInfo(g.m.pg, t.TempDir(), plain.ID)
	gotDomains := append([]string(nil), plainInfo.ScopeDomains...)
	sort.Strings(gotDomains)
	if strings.Join(gotDomains, ",") != "example.com,pending.example.com" {
		t.Fatalf("after PATCH turbo=true, sandbox scope domains = %v; want example.com and pending.example.com", plainInfo.ScopeDomains)
	}
	gotCIDRs := append([]string(nil), plainInfo.ScopeCIDRs...)
	sort.Strings(gotCIDRs)
	if strings.Join(gotCIDRs, ",") != "127.0.0.0/16,169.254.0.0/16" {
		t.Fatalf("after PATCH turbo=true, sandbox scope cidrs = %v; want only the operator rows 127.0.0.0/16 and 169.254.0.0/16", plainInfo.ScopeCIDRs)
	}
	if found, approved := hostApproved(plainID, "127.0.0.1"); !found || approved {
		t.Fatalf("after PATCH turbo=true, task_scope 127.0.0.1: found=%v approved=%v; want a pending row", found, approved)
	}
}

// N2. Non-Turbo tasks preserve strict operator-only scope approval: agent and
// auto scope rows stay unapproved and blocked by sandbox egress until an
// operator explicitly approves them.
func TestNonTurboStillRequiresOperatorScopeApproval(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: false})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)

	if ts, err := g.m.pg.Assets().AddAgentScope(taskID, "subdomain", "agent.example.com", "agent", "agent"); err != nil || ts.ApprovedByOperator {
		t.Fatalf("non-turbo AddAgentScope = %+v, %v; want unapproved", ts, err)
	}
	if err := g.m.pg.Assets().AddAutoScope(taskID, "subdomain", "auto.example.com", "", ""); err != nil {
		t.Fatal(err)
	}

	sandboxRequired(t)
	info := taskSandboxRunInfo(g.m.pg, t.TempDir(), task.ID)
	if len(info.ScopeDomains) != 0 || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("non-turbo task opened sandbox egress without operator approval: domains=%v cidrs=%v", info.ScopeDomains, info.ScopeCIDRs)
	}
	ctx := sandbox.WithResolver(agent.WithSandboxRunInfo(context.Background(), info), func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.50")}, nil
	})
	pol := agent.SandboxEgressPolicy(ctx)
	if _, err := pol.ResolveAndCheck(ctx, "agent.example.com"); err == nil {
		t.Fatal("non-turbo unapproved agent domain allowed by sandbox egress")
	}

	// Operator approval opens egress cleanly.
	if _, err := g.m.pg.Assets().AddOperatorScope(taskID, "subdomain", "agent.example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	if addr, err := pol.ResolveAndCheck(ctx, "agent.example.com"); err != nil || addr != netip.MustParseAddr("203.0.113.50") {
		t.Fatalf("operator-approved domain not allowed after reload: addr=%v err=%v", addr, err)
	}
}

// O. Conversation Turbo API (POST/GET/PATCH) and spawn_task inheritance from
// tasks and conversations.
func TestConversationTurboHTTPAndSpawnInheritance(t *testing.T) {
	g := newGateServer(t)

	// POST /api/conversations defaults turbo=true when omitted, honours explicit false.
	code, body := g.do(t, "POST", "/api/conversations", `{"agent_key":"auto","title":"default turbo"}`)
	if code != 200 || body["turbo"] != true {
		t.Fatalf("POST conversation default: %d %v", code, body)
	}
	convID := int64(body["id"].(float64))
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(convID) })

	code, body = g.do(t, "POST", "/api/conversations", `{"agent_key":"auto","title":"turbo off","turbo":false}`)
	if code != 200 || body["turbo"] != false {
		t.Fatalf("POST conversation turbo=false: %d %v", code, body)
	}
	convOffID := int64(body["id"].(float64))
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(convOffID) })

	// PATCH /api/conversations/{id} toggles turbo live.
	code, body = g.do(t, "PATCH", fmt.Sprintf("/api/conversations/%d", convID), `{"turbo":false}`)
	if code != 200 || body["turbo"] != false {
		t.Fatalf("PATCH conversation turbo=false: %d %v", code, body)
	}
	if g.m.pg.ConversationTurbo(convID) {
		t.Fatal("ConversationTurbo still true after PATCH false")
	}
	code, body = g.do(t, "PATCH", fmt.Sprintf("/api/conversations/%d", convID), `{"turbo":true}`)
	if code != 200 || body["turbo"] != true {
		t.Fatalf("PATCH conversation turbo=true: %d %v", code, body)
	}
	if !g.m.pg.ConversationTurbo(convID) {
		t.Fatal("ConversationTurbo still false after PATCH true")
	}

	// spawn_task inherits caller Turbo setting (defaulting to true when unspecified).
	turboOnTask := g.newTask(t, db.TaskCreateOptions{Turbo: true})
	turboOffTask := g.newTask(t, db.TaskCreateOptions{Turbo: false})
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want bool
	}{
		{"turbo-on task", intercept.WithTargetScope(context.Background(), turboOnTask.targetScope(0)), true},
		{"turbo-off task", intercept.WithTargetScope(context.Background(), turboOffTask.targetScope(0)), false},
		{"turbo-on conversation", intercept.WithTargetScope(context.Background(), intercept.TargetScope{
			ConversationID: convID, Turbo: func() bool { return g.m.pg.ConversationTurbo(convID) },
		}), true},
		{"turbo-off conversation", intercept.WithTargetScope(context.Background(), intercept.TargetScope{
			ConversationID: convOffID, Turbo: func() bool { return g.m.pg.ConversationTurbo(convOffID) },
		}), false},
		{"no scope defaults true", context.Background(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, _ := json.Marshal(map[string]any{"description": "spawn " + tc.name, "goal": gateTestGoal})
			res, err := g.s.toolSpawnTask().Call(tc.ctx, in, nil)
			if err != nil {
				t.Fatal(err)
			}
			childID, ok := strings.CutPrefix(res.Flatten(), "task created: ")
			if !ok {
				t.Fatalf("spawn_task result: %q", res.Flatten())
			}
			g.cleanupTask(t, childID)
			child, found := g.m.Task(childID)
			if !found || child.targetScope(0).Turbo() != tc.want {
				t.Fatalf("spawned task turbo=%v, want %v", child.targetScope(0).Turbo(), tc.want)
			}
		})
	}
}
