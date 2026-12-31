package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
)

// specialisedTools are the tools that the option defers: those named here and every
// ghidra_* tool.
func specialisedTools() []string {
	names := []string{
		"AuthMatrix",
		"batch_probe",
		"cve_lookup", "diff_identity",
		"code_symbols", "code_callgraph", "code_taint_slice", "code_auth_matrix", "git_diff_surface",
		"ingest_android_surface", "ingest_bbot", "ingest_scan_output", "ingest_source_surface",
		"ingest_binary_surface",
		"knowledge_lookup", "param_mine", "probe_body_contract", "traffic_ai_surface", "traffic_blind_diff", "traffic_object_flow", "traffic_state_twin",
		"ingest_cloud_surface", "cloud_attack_paths",
		"ingest_openapi_surface",
		"ingest_ad_surface", "ad_attack_paths",
		"register_pivot", "list_pivots", "remove_pivot",
		"verify_graphql", "verify_jwt_oidc", "verify_sqli", "verify_timing",
	}
	for _, tool := range agent.NewToolSet(nil, "").WorkerTools() {
		if strings.HasPrefix(tool.Name(), "ghidra_") {
			names = append(names, tool.Name())
		}
	}
	slices.Sort(names)
	return names
}

// Package intercept takes exactly these tools as deferrable. No-target tools
// (including ghidra_*) stay in noTargetTools, while target-bearing verifiers
// must never be in noTargetTools. Each works through ExecuteExtraTool.
func TestDeferrableBuiltinNames(t *testing.T) {
	t.Parallel()
	ts := agent.NewToolSet(nil, "")
	all := slices.Concat(ts.WorkerTools(), ts.WorkerWireTools(), traffic.SeedToolMetas())
	var got []string
	for _, tool := range all {
		name := tool.Name()
		if !intercept.DeferrableBuiltin(name) {
			continue
		}
		got = append(got, name)
		// The wrapper checks the schema, so it would refuse the calls such a tool repairs.
		if r, ok := tool.(interface{ AcceptsRawInput() bool }); ok && r.AcceptsRawInput() {
			t.Errorf("%s takes raw input and cannot be deferred", name)
		}
	}
	slices.Sort(got)
	if want := specialisedTools(); !slices.Equal(got, want) {
		t.Errorf("deferrable tools = %v\nwant %v", got, want)
	}
}

// requestLog keeps the requests of a scripted run.
type requestLog struct {
	*toolScript
	mu   sync.Mutex
	reqs []llm.CompletionRequest
}

func (p *requestLog) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.reqs = append(p.reqs, req)
	p.mu.Unlock()
	return p.toolScript.Stream(ctx, req)
}

// Real workers of one task, with the catalog, the hooks and the engine of the
// server.
func TestDeferredBuiltinToolsInWorkerRuns(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	tr, err := traffic.Open(filepath.Join(g.m.dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	g.m.traffic = tr // the traffic and wire tools need the capture
	// Configured, so that the ghidra_* tools are in every list.
	t.Setenv("ARTEX_GHIDRA_URL", "http://127.0.0.1:9")
	t.Setenv("ARTEX_TOOL_RAG", "")
	wireTools(g.m.pg, g.s.buildDomainReg(), g.m.TrafficEnabled)

	type run struct {
		names  []string
		tools  string // the tool list of the request, as sent
		system string
		out    []string
	}
	work := func(option, summary string, calls ...scriptedCall) run {
		t.Helper()
		t.Setenv("ARTEX_DEFERRED_BUILTIN_TOOLS", option)
		p := &requestLog{toolScript: &toolScript{calls: calls, results: make(chan string, len(calls)+1)}}
		if _, err := task.Store.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner"); err != nil {
			t.Fatal(err)
		}
		intent, token, claimedAt := g.s.engine.claimNext(task, "work#1")
		if intent == nil {
			t.Fatal("no intent claimed")
		}
		w := agent.NewWorker(p, "test-model", g.m.dir, nil, 0, 8)
		w.SetProxy(g.m.ProxyAddr(), g.m.ProxyCACert())
		w.SetWireRuntime(liveWireRuntime{s: g.s})
		g.s.engine.runIntent(context.Background(), task, "work#1", w, intent, token, claimedAt, "", "")
		var r run
		for range calls {
			r.out = append(r.out, p.next(t))
		}
		if len(p.reqs) == 0 {
			t.Fatal("the worker sent no request")
		}
		raw, err := json.Marshal(p.reqs[0].Tools)
		if err != nil {
			t.Fatal(err)
		}
		r.tools, r.system = string(raw), strings.Join(p.reqs[0].System, "\n\n")
		for _, tool := range p.reqs[0].Tools {
			r.names = append(r.names, tool.Name)
		}
		for _, req := range p.reqs {
			if again, _ := json.Marshal(req.Tools); string(again) != r.tools {
				t.Fatal("the tool list changed between two turns")
			}
		}
		return r
	}

	off := work("off", "find SQL injection in the login form")
	// AutoAR: without a sandbox the tools that record a tunnel are not offered (deadTool).
	offered := slices.DeleteFunc(specialisedTools(), func(name string) bool { return strings.HasSuffix(name, "_pivot") || name == "list_pivots" })
	if other := work("0", "decompile the native library of the app"); other.tools != off.tools {
		t.Error("option off: the lists of two workers differ")
	}
	for _, name := range offered {
		if !slices.Contains(off.names, name) {
			t.Errorf("option off: %s is not in the list", name)
		}
	}
	if slices.Contains(off.names, "SearchExtraTools") || strings.Contains(off.system, "Specialised built-in tools") {
		t.Error("option off: the access tools or the note are there")
	}

	const params = `{"source":"cwe","query":"CWE-639"}`
	defaultOn := work("", "find SQL injection in the login form")
	on := work("on", "find SQL injection in the login form",
		scriptedCall{tool: "SearchExtraTools", input: `{"query":"select:knowledge_lookup,traffic_object_flow"}`},
		scriptedCall{tool: "ExecuteExtraTool", input: `{"tool_name":"knowledge_lookup","params":` + params + `}`},
		scriptedCall{tool: "knowledge_lookup", input: params})
	if defaultOn.tools != on.tools || !strings.Contains(defaultOn.system, "Specialised built-in tools") {
		t.Error("default (empty env) does not match option on")
	}
	t.Logf("tool list of a request: %d tools, %d bytes (off); %d tools, %d bytes (on)",
		len(off.names), len(off.tools), len(on.names), len(on.tools))
	want := slices.DeleteFunc(slices.Clone(off.names), func(n string) bool { return slices.Contains(specialisedTools(), n) })
	if want = append(want, "SearchExtraTools", "ExecuteExtraTool"); !slices.Equal(on.names, want) {
		t.Errorf("option on: tools = %v\nwant %v", on.names, want)
	}
	if other := work("", "decompile the native library of the app"); other.tools != on.tools {
		t.Error("default option: the lists of two workers differ")
	}
	t.Setenv("ARTEX_TOOL_RAG", "on")
	if ragDefault := work("", "find SQL injection in the login form"); slices.Contains(ragDefault.names, "SearchExtraTools") || strings.Contains(ragDefault.system, "Specialised built-in tools") {
		t.Error("default option did not yield to explicit ARTEX_TOOL_RAG=on")
	}
	if other := work("on", "decompile the native library of the app"); other.tools != on.tools {
		t.Error("option on with tool RAG: the list depends on the intent")
	}
	for _, name := range offered {
		if !strings.Contains(on.system, "\n"+name+"\n") {
			t.Errorf("option on: the prompt does not name %s", name)
		}
	}
	if !strings.Contains(on.system, "Specialised built-in tools") {
		t.Error("option on: the note is missing")
	}

	if !strings.Contains(on.out[0], "## knowledge_lookup") || !strings.Contains(on.out[0], "## traffic_object_flow") {
		t.Errorf("SearchExtraTools: %s", on.out[0])
	}
	for i, how := range []string{"through ExecuteExtraTool", "called by its name"} {
		if !strings.Contains(on.out[i+1], "Authorization Bypass Through User-Controlled Key") {
			t.Errorf("knowledge_lookup %s: %s", how, on.out[i+1])
		}
	}
	events, err := g.m.pg.NewToolCallsSince(0)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, e := range events {
		if e.TaskID == taskID {
			seen = append(seen, e.Tool)
		}
	}
	if !slices.Equal(seen, []string{"SearchExtraTools", "ExecuteExtraTool", "knowledge_lookup"}) {
		t.Errorf("recorded calls = %v", seen)
	}

	// The catalog decides first: a disabled tool is not named at all, and a custom
	// tool stays in the list, also under the name of a built-in one.
	t.Cleanup(func() {
		_, _ = g.m.pg.Exec(`UPDATE tools SET enabled=true, system=true WHERE key IN ('ingest_bbot','ghidra_status')`)
	})
	if _, err := g.m.pg.Exec(`UPDATE tools SET enabled=(key<>'ingest_bbot'), system=(key<>'ghidra_status') WHERE key IN ('ingest_bbot','ghidra_status')`); err != nil {
		t.Fatal(err)
	}
	edited := work("on", "find SQL injection in the login form")
	if strings.Contains(edited.system, "\ningest_bbot\n") || slices.Contains(edited.names, "ingest_bbot") {
		t.Error("option on: a disabled tool is offered")
	}
	if strings.Contains(edited.system, "\nghidra_status\n") || !slices.Contains(edited.names, "ghidra_status") {
		t.Error("option on: a custom tool was moved out of the list")
	}
}

// An operator's trigger on a specialised tool fires for the deferred call too,
// with the input of the tool itself.
func TestToolCallTriggerSeesDeferredBuiltinTool(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	g.s.cfgMu.Lock()
	g.s.chatAgent = agent.NewChatAgent(newScopeProbeProvider(), "test-model", g.m.dir, nil, 10000)
	g.s.cfgMu.Unlock()
	var last int64
	if err := g.m.pg.QueryRow(`SELECT COALESCE(max(id),0) FROM activity`).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if err := g.m.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(last, 10)); err != nil {
		t.Fatal(err)
	}
	for i, inner := range []string{"ingest_scan_output", "verify_graphql", "verify_jwt_oidc", "mcp__srv__scan", "ghidra_acme", "verify_custom"} {
		id := fmt.Sprintf("call-%d", i)
		for _, a := range []db.Activity{
			{Kind: "tool_use", Tool: "ExecuteExtraTool", ToolUseID: id, Detail: `{"tool_name":"` + inner + `","params":{"path":"scan.xml"}}`},
			{Kind: "tool_result", Tool: "ExecuteExtraTool", ToolUseID: id, Detail: "ok"},
		} {
			if _, err := task.Store.AppendActivity(a); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The context of the server is cancelled, so the runs stay in the queue.
	trigger := func(key string, tools ...string) *db.AgentTrigger {
		return &db.AgentTrigger{OnToolCall: true, AgentKey: key, ToolNames: tools, ToolCallMessage: "look"}
	}
	(&Scheduler{pg: g.m.pg, s: g.s}).fireToolCalls([]*db.AgentTrigger{
		trigger("on-ingest", "ingest_scan_output"),
		trigger("on-verifiers", "verify_graphql", "verify_jwt_oidc"),
		trigger("on-others", "mcp__srv__scan", "ghidra_acme", "verify_custom"),
		trigger("on-wrapper", "ExecuteExtraTool"),
	})
	g.s.queueMu.Lock()
	defer g.s.queueMu.Unlock()
	if q := g.s.triggerQ["on-ingest"]; len(q) != 1 || !strings.Contains(q[0].message, "Tool: ingest_scan_output\nInput: {\"path\":\"scan.xml\"}") {
		t.Errorf("trigger on ingest_scan_output: %+v", q)
	}
	if q := g.s.triggerQ["on-verifiers"]; len(q) != 2 || !strings.Contains(q[0].message, "Tool: verify_graphql\n") || !strings.Contains(q[1].message, "Tool: verify_jwt_oidc\n") {
		t.Errorf("trigger on verify_graphql/verify_jwt_oidc: %+v", q)
	}
	// MCP and custom tools keep today's name in a trigger: the wrapper.
	if q := g.s.triggerQ["on-others"]; len(q) != 0 {
		t.Errorf("trigger on an MCP or custom tool fired: %+v", q)
	}
	if q := g.s.triggerQ["on-wrapper"]; len(q) != 3 {
		t.Errorf("trigger on the wrapper fired %d times, want 3", len(q))
	}
}
