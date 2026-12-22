package server

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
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

// N. Sandbox egress is unchanged by Turbo: a task in Turbo mode whose target
// Turbo accepted at the gate (pinned, decided by turbo) is still refused by
// the required sandbox for an address outside its scope, and nothing leaves.
func TestTurboDoesNotOpenSandboxEgress(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	_, portText, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)

	scope := task.targetScope(time.Minute)
	ctx := intercept.WithTargetScope(intercept.WithTaskContext(context.Background(), task.ID, "worker", nil), scope)
	res := g.m.interceptor.RequestTargets(ctx, scope, "WebFetch", []byte(`{"url":"`+srv.URL+`/secret"}`), []intercept.TargetRequest{{
		Host: "127.0.0.1", Port: port, Kind: intercept.TargetIP, ResolvedIPs: []string{"127.0.0.1"}, Resolver: "literal",
		ResolvedAt: time.Now().UTC(), Reason: "no_pin",
	}}, nil)
	if res.Code != "" {
		t.Fatalf("turbo target request: %+v", res)
	}
	pins, err := g.m.pg.ListTargetPins(taskRef(t, task))
	if err != nil || len(pins) != 1 || pins[0].DecidedBy != db.DecidedByTurbo || pins[0].Port != port {
		t.Fatalf("pins = %+v, %v; want the target pinned by turbo", pins, err)
	}

	sandboxRequired(t)
	sctx := agent.WithSandboxRunInfo(ctx, agent.SandboxRunInfo{TaskID: task.ID, ScopeDomains: []string{"allowed.example"}})
	out := runHTTPSpec(t, sctx, map[string]any{"method": "GET", "url": srv.URL + "/secret"})
	if !out.IsError || !strings.Contains(out.Flatten(), "egress denied") {
		t.Fatalf("out-of-scope URL of a Turbo task not refused: isError=%v text=%q", out.IsError, out.Flatten())
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("out-of-scope server received %d request(s)", n)
	}
}
