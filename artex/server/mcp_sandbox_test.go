package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type testTaskMCPRunner struct {
	requests []sandbox.MCPRequest
	task     string
	respond  func(context.Context) (sandbox.MCPResponse, error)
}

func TestTaskMCPRefreshesScopeOnEveryRequest(t *testing.T) {
	t.Parallel()
	r := &testTaskMCPRunner{}
	domains, cidrs := []string{"approved.test"}, []string{"198.51.100.7/32"}
	ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{
		TaskID: "17", ScopeDomains: []string{"stale.test"}, ScopeCIDRs: []string{"192.0.2.1/32"},
		ResolveScope: func() ([]string, []string) { return domains, cidrs },
	})
	client := &taskMCPClient{runner: r, taskID: "17", name: "fixture", timeout: 1000}
	tools, err := client.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v, error=%v", tools, err)
	}
	check := func() {
		t.Helper()
		got := r.requests[len(r.requests)-1]
		if !reflect.DeepEqual(got.ScopeDomains, domains) || !reflect.DeepEqual(got.ScopeCIDRs, cidrs) {
			t.Fatalf("stale MCP scope: domains=%v cidrs=%v", got.ScopeDomains, got.ScopeCIDRs)
		}
	}
	check()
	// Reuse the same context and discovered tool after approval, then revocation.
	for _, approved := range []bool{true, false} {
		domains, cidrs = nil, nil
		if approved {
			domains, cidrs = []string{"new.test"}, []string{"198.51.100.8/32"}
		}
		result, err := tools[0].Call(ctx, json.RawMessage(`{}`), nil)
		if err != nil || result.IsError {
			t.Fatalf("call: %v %+v", err, result)
		}
		check()
	}
}

func (r *testTaskMCPRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	panic("MCP must not use Bash exec")
}
func (r *testTaskMCPRunner) CancelExec(context.Context, string, string) error { return nil }
func (r *testTaskMCPRunner) MCP(ctx context.Context, id string, req sandbox.MCPRequest) (sandbox.MCPResponse, error) {
	r.task = id
	r.requests = append(r.requests, req)
	if r.respond != nil {
		return r.respond(ctx)
	}
	if req.Method == "list" {
		return sandbox.MCPResponse{Tools: []sandbox.MCPTool{{Name: "mcp__fixture__read", Schema: map[string]any{"type": "object"}}}}, nil
	}
	b, _ := json.Marshal(actool.Text(string(req.Input)))
	return sandbox.MCPResponse{Result: b}, nil
}

func TestTaskMCPPausesOnlyForRunnerOutages(t *testing.T) {
	old := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(old) })
	for _, tc := range []struct {
		name     string
		err      error
		response sandbox.MCPResponse
		pause    bool
	}{
		{name: "runner unavailable", err: sandbox.ErrRunnerUnavailable, pause: true},
		{name: "Docker unavailable", err: sandbox.ErrDockerUnavailable, pause: true},
		{name: "invalid request", err: sandbox.ErrBadRequest},
		{name: "tool error", response: sandbox.MCPResponse{Error: "ordinary tool error"}},
		{name: "wrapped cancellation", err: errors.Join(sandbox.ErrRunnerUnavailable, context.Canceled)},
		{name: "wrapped deadline", err: errors.Join(sandbox.ErrDockerUnavailable, context.DeadlineExceeded)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &testTaskMCPRunner{respond: func(context.Context) (sandbox.MCPResponse, error) { return tc.response, tc.err }}
			pauses := 0
			agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: r, OnUnavailable: func(id string, err error) {
				if id != "17" || !sandbox.IsUnavailable(err) {
					t.Errorf("unexpected pause: %s %v", id, err)
				}
				pauses++
			}})
			ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "17"})
			client, err := connectTaskMCP(ctx, &db.MCPServer{Name: "fixture"})
			if err != nil {
				t.Fatal(err)
			}
			for _, method := range []string{"list", "call"} {
				_, err := client.(*taskMCPClient).request(ctx, sandbox.MCPRequest{Method: method})
				if err == nil {
					t.Fatal("failed request succeeded")
				}
			}
			want := 0
			if tc.pause {
				want = 2
			}
			if pauses != want {
				t.Fatalf("pauses=%d, want %d", pauses, want)
			}
			// Invalid identity and pre-canceled requests never reach the runner or pause a task.
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			for _, invalid := range []context.Context{t.Context(), agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "other"}), canceled} {
				if _, err := client.Tools(invalid); err == nil {
					t.Fatal("invalid request succeeded")
				}
			}
			if len(r.requests) != 2 || pauses != want {
				t.Fatal("invalid request reached runner or paused task")
			}
		})
	}
}

func TestTaskMCPRequestDeadlineDoesNotPause(t *testing.T) {
	canceled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req sandbox.MCPRequest
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.TimeoutMS != 100 {
			t.Error("configured timeout was not propagated")
		}
		<-r.Context().Done() // model setup/queueing that has not produced a response
		close(canceled)
	}))
	defer server.Close()
	client := &taskMCPClient{runner: sandbox.NewClient(server.URL, "token"), taskID: "17", name: "fixture", timeout: 100,
		onUnavailable: func(string, error) { t.Error("request deadline paused the task") }}
	ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "17"})
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if _, err := client.Tools(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline: %v", err)
	}
	if ctx.Err() != nil {
		t.Fatal("configured timeout was ignored")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("timed-out HTTP request was not canceled")
	}
}

func TestTaskMCPUsesOnlyAdministratorRuntimeIdentity(t *testing.T) {
	r := &testTaskMCPRunner{}
	old := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: r})
	t.Cleanup(func() { agent.SetSandboxExecutor(old) })
	info := agent.SandboxRunInfo{TaskID: "17", TaskDir: "/app/data/tasks/17", ScopeDomains: []string{"example.test"}}
	ctx := agent.WithSandboxRunInfo(t.Context(), info)
	// Database process fields do not override runner administrator profiles.
	m := &db.MCPServer{Name: "fixture", Transport: "stdio", Command: "/bin/sh", Args: json.RawMessage(`["-c","touch /panel-canary"]`), Env: json.RawMessage(`{"IMAGE":"attacker:latest"}`)}
	cl, err := connectMCP(ctx, m, ExecPrivilege{})
	if err != nil {
		t.Fatal(err)
	}
	tools, err := cl.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v %v", tools, err)
	}
	input := json.RawMessage(`{"path":"/workspace/input.apk","text":"/app/data/tasks/17/literal","id":9007199254740993}`)
	res, err := tools[0].Call(ctx, input, nil)
	if err != nil || res.IsError {
		t.Fatalf("result=%+v %v", res, err)
	}
	if r.task != "17" || len(r.requests) != 2 || string(r.requests[1].Input) != string(input) {
		t.Fatalf("requests=%+v", r.requests)
	}
	if r.requests[0].Server != "fixture" || len(r.requests[0].ScopeDomains) != 1 {
		t.Fatal("runtime identity/scope lost")
	}
	raw, _ := json.Marshal(r.requests)
	if strings.Contains(string(raw), "panel-canary") || strings.Contains(string(raw), "attacker") {
		t.Fatal("database runtime settings reached runner")
	}
	updated := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "17", ScopeDomains: []string{"new-scope.test"}})
	if _, err := cl.Tools(updated); err != nil || len(r.requests[2].ScopeDomains) != 1 || r.requests[2].ScopeDomains[0] != "new-scope.test" {
		t.Fatalf("MCP reused stale scope: %+v %v", r.requests, err)
	}
	other := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "18"})
	if _, err := cl.Tools(other); err == nil {
		t.Fatal("cross-task MCP reuse allowed")
	}
	if _, err := cl.Tools(t.Context()); err == nil {
		t.Fatal("MCP call without task context allowed")
	}
	if _, err := connectMCP(t.Context(), m, ExecPrivilege{}); err == nil {
		t.Fatal("missing task context allowed")
	}
}

// Every MCP request carries the task's current block rules, read on the same
// path as its scope, and none is sent when they cannot be read.
func TestTaskMCPCarriesCurrentDenyRules(t *testing.T) {
	t.Parallel()
	r := &testTaskMCPRunner{}
	rules := []sandbox.DenyRule{{Kind: "exact_domain", Pattern: "admin.example.test"}}
	var readErr error
	ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{
		TaskID: "17", ScopeDomains: []string{"example.test"},
		ResolveDeny: func(context.Context) ([]sandbox.DenyRule, error) { return rules, readErr },
	})
	client := &taskMCPClient{runner: r, taskID: "17", name: "fixture", timeout: 1000}
	tools, err := client.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v, error=%v", tools, err)
	}
	if got := r.requests[len(r.requests)-1].DenyRules; !reflect.DeepEqual(got, rules) {
		t.Fatalf("MCP list request carried block rules %v, want %v", got, rules)
	}
	// A rule saved while the task runs is on the next call of the same tool.
	rules = append(rules, sandbox.DenyRule{Kind: "cidr", Pattern: "198.51.100.0/24"})
	if result, err := tools[0].Call(ctx, json.RawMessage(`{}`), nil); err != nil || result.IsError {
		t.Fatalf("call: %v %+v", err, result)
	}
	if got := r.requests[len(r.requests)-1].DenyRules; !reflect.DeepEqual(got, rules) {
		t.Fatalf("MCP call request carried block rules %v, want %v", got, rules)
	}
	// Unreadable rules: the request is not sent at all.
	readErr = errors.New("store is down")
	sent := len(r.requests)
	if result, err := tools[0].Call(ctx, json.RawMessage(`{}`), nil); err == nil && !result.IsError {
		t.Fatalf("call with unreadable block rules succeeded: %+v", result)
	}
	if len(r.requests) != sent {
		t.Fatalf("an MCP request was sent while the block rules could not be read: %+v", r.requests[sent:])
	}
}
