package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// roleInnerHooks stands for the hooks of the server: it records the calls that
// reach it and refuses the ones named in block, so no command runs.
type roleInnerHooks struct {
	mu     sync.Mutex
	block  []string
	update []byte
	stop   bool
	calls  []string
	posts  int
}

func (h *roleInnerHooks) PreToolUse(_ context.Context, name string, _ []byte) (bool, string, []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, name)
	if slices.Contains(h.block, name) {
		return true, "refused by the inner hooks", nil
	}
	return false, "", h.update
}

func (h *roleInnerHooks) PostToolUse(context.Context, string, []byte, []byte, bool) { h.posts++ }

func (h *roleInnerHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	if !h.stop {
		return false, nil, ""
	}
	return true, []string{"inner"}, "stop"
}

func workersRan(v bool) func(context.Context) (bool, error) {
	return func(context.Context) (bool, error) { return v, nil }
}

func refusedForRole(t *testing.T, h interface {
	PreToolUse(context.Context, string, []byte) (bool, string, []byte)
}, tool, input string) bool {
	t.Helper()
	block, msg, _ := h.PreToolUse(t.Context(), tool, []byte(input))
	if block && !strings.HasPrefix(msg, plannerRoleRefusal) {
		t.Fatalf("%s was refused by something else: %q", tool, msg)
	}
	if block && !strings.Contains(msg, "add_intent") {
		t.Fatalf("the refusal of %s does not name add_intent: %q", tool, msg)
	}
	return block
}

func TestPlannerRoleColdStartAllowsThreeProbes(t *testing.T) {
	t.Parallel()
	inner := &roleInnerHooks{}
	h := newPlannerRoleHooks(inner, workersRan(false))
	for n, tool := range []string{"Bash", "WebFetch", "Bash"} {
		if refusedForRole(t, h, tool, `{}`) {
			t.Fatalf("probe %d (%s) was refused at the start of the task", n+1, tool)
		}
	}
	for _, tool := range []string{"Bash", "py_exec", "WebFetch", "shell_open", "shell_send"} {
		if !refusedForRole(t, h, tool, `{}`) {
			t.Fatalf("a fourth probe with %s was allowed", tool)
		}
	}
	if !refusedForRole(t, h, "ExecuteExtraTool", `{"tool_name":"Bash","params":{"command":"id"}}`) {
		t.Fatal("a fourth probe was allowed through ExecuteExtraTool")
	}
	if want := []string{"Bash", "WebFetch", "Bash"}; !slices.Equal(inner.calls, want) {
		t.Fatalf("calls that reached the inner hooks = %v, want %v", inner.calls, want)
	}
}

func TestPlannerRoleParallelProbesShareTheLimit(t *testing.T) {
	t.Parallel()
	inner := &roleInnerHooks{}
	h := newPlannerRoleHooks(inner, workersRan(false))
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			h.PreToolUse(t.Context(), "Bash", nil)
			h.PreToolUse(t.Context(), "Read", nil)
		})
	}
	wg.Wait()
	bash := 0
	for _, c := range inner.calls {
		if c == "Bash" {
			bash++
		}
	}
	if bash != 3 || len(inner.calls)-bash != 6 {
		t.Fatalf("%d probes and %d reads passed, want 3 and 6", bash, len(inner.calls)-bash)
	}
}

func TestPlannerRoleLocksProbesOnceWorkersRan(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"Bash", "py_exec", "WebFetch", "shell_open", "shell_send"} {
		inner := &roleInnerHooks{}
		if !refusedForRole(t, newPlannerRoleHooks(inner, workersRan(true)), tool, `{}`) || len(inner.calls) != 0 {
			t.Fatalf("%s was allowed after workers ran (inner calls %v)", tool, inner.calls)
		}
	}
	// A worker that starts during the round ends the probes of that round, and
	// the answer is kept when the store fails later.
	ran, asked := false, 0
	var fail error
	h := newPlannerRoleHooks(nil, func(context.Context) (bool, error) { asked++; return ran, fail })
	if refusedForRole(t, h, "Bash", `{}`) {
		t.Fatal("the first probe was refused")
	}
	ran = true
	if !refusedForRole(t, h, "Bash", `{}`) {
		t.Fatal("a probe was allowed while a worker runs")
	}
	ran, fail = false, errors.New("store down")
	if !refusedForRole(t, h, "Bash", `{}`) || asked != 2 {
		t.Fatalf("the lock was not kept (store asked %d times)", asked)
	}
}

func TestPlannerRoleStoreErrorKeepsTheLimit(t *testing.T) {
	t.Parallel()
	h := newPlannerRoleHooks(nil, func(context.Context) (bool, error) { return true, errors.New("store down") })
	for n := range 3 {
		if refusedForRole(t, h, "Bash", `{}`) {
			t.Fatalf("probe %d was refused", n+1)
		}
	}
	if !refusedForRole(t, h, "Bash", `{}`) {
		t.Fatal("the limit does not apply without an answer of the store")
	}
}

func TestPlannerRoleFiles(t *testing.T) {
	t.Parallel()
	for _, ran := range []bool{false, true} {
		h := newPlannerRoleHooks(nil, workersRan(ran))
		for _, tool := range []string{"Write", "Edit", "MultiEdit"} {
			if !refusedForRole(t, h, tool, `{}`) {
				t.Fatalf("%s was allowed (workers ran: %v)", tool, ran)
			}
			if hasResolvedTool(plannerDefaultTools(t.TempDir()), tool) || !hasResolvedTool(defaultTools(t.TempDir()), tool) {
				t.Fatalf("%s must be offered to workers and not to the planner", tool)
			}
		}
		for n, tool := range []string{"Read", "LS", "Glob", "Grep", "Read", "Read"} {
			if refusedForRole(t, h, tool, `{}`) {
				t.Fatalf("read %d (%s) was refused (workers ran: %v)", n+1, tool, ran)
			}
		}
		for _, tool := range []string{"Read", "LS", "Glob", "Grep"} {
			if !refusedForRole(t, h, tool, `{}`) {
				t.Fatalf("a seventh read with %s was allowed (workers ran: %v)", tool, ran)
			}
		}
	}
}

// Every tool the planner plans with passes, however often, whatever ran.
func TestPlannerRoleNeverRefusesPlanning(t *testing.T) {
	t.Parallel()
	names := []string{"TodoWrite", "Sleep", "web_search", "shell_read", "shell_close", "shell_list", "dnslog",
		"traffic_search", "get_finding_traffic", "mcp__x__y"}
	for _, tl := range NewToolSet(nil, "planner").PlannerTools() {
		names = append(names, tl.Name())
	}
	for _, need := range []string{"add_intent", "steer_work", "kill_work", "prove_goal", "report_finding", "record_capability", "graph_overview", "node_detail"} {
		if !slices.Contains(names, need) {
			t.Fatalf("precondition: %s is not a planner tool", need)
		}
	}
	h := newPlannerRoleHooks(nil, workersRan(true))
	for range 10 {
		for _, name := range names {
			if refusedForRole(t, h, name, `{}`) {
				t.Fatalf("%s was refused", name)
			}
		}
		if refusedForRole(t, h, "ExecuteExtraTool", `{"tool_name":"add_intent","params":{}}`) {
			t.Fatal("add_intent was refused through ExecuteExtraTool")
		}
	}
}

// traceCall makes one call the way the harness does: a result follows a call that no
// hook refused. It reports whether the role refused it.
func traceCall(t *testing.T, h *plannerRoleHooks, tool, input string, isErr bool) bool {
	t.Helper()
	if refusedForRole(t, h, tool, input) {
		return true
	}
	h.PostToolUse(t.Context(), tool, []byte(input), nil, isErr)
	return false
}

func traceOf(intent int) string { return fmt.Sprintf(`{"intent_id":%d}`, intent) }

func TestPlannerRoleRefusesARepeatedTraceRead(t *testing.T) {
	t.Parallel()
	const get, search, extra = "get_worker_trace", "search_all_worker_traces", "ExecuteExtraTool"
	long := `{"intent_id":7,"step_ids":[1,2,3,4,5,6,7,8,9,10,11,12,13]}`
	for _, tc := range []struct {
		name             string
		tool, first      string
		againTool, again string
		wantSame         bool
	}{
		{"same bytes", get, `{"intent_id":7}`, get, `{"intent_id":7}`, true},
		{"key order and spaces", get, `{"intent_id":7,"q":"login","limit":20}`, get, "{ \"limit\": 20,\n \"q\": \"login\", \"intent_id\": 7 }", true},
		{"order of step_ids", get, `{"intent_id":7,"step_ids":[3,1,2]}`, get, `{"step_ids":[1,2,3],"intent_id":7}`, true},
		{"repeated step_ids", get, `{"intent_id":7,"step_ids":[1,2]}`, get, `{"intent_id":7,"step_ids":[2,1,2,1]}`, true},
		{"deferred tool", get, `{"intent_id":7}`, extra, `{"tool_name":"get_worker_trace","params":{ "intent_id": 7 }}`, true},
		{"search", search, `{"q":"token","include_detail":true}`, search, `{"include_detail": true, "q": "token"}`, true},
		{"search default", search, `{"q":"token"}`, search, `{"q":"token","include_detail":false}`, true},
		{"limit over the maximum", search, `{"q":"token","limit":100}`, search, `{"q":"token","limit":500}`, true},
		{"ignored field on get_worker_trace", get, `{"intent_id":7,"include_detail":"ignored"}`, get, `{"intent_id":7}`, true},
		{"ignored field on search_all_worker_traces", search, `{"q":"token","step_ids":5}`, search, `{"q":"token"}`, true},
		{"keyword beside step_ids", get, `{"intent_id":7,"step_ids":[1]}`, get, `{"intent_id":7,"step_ids":[1],"q":"login","limit":5}`, true},
		{"blank keyword", get, `{"intent_id":7}`, get, `{"intent_id":7,"q":" "}`, true},

		{"other intent", get, `{"intent_id":7}`, get, `{"intent_id":8}`, false},
		{"omitted vs explicit search limit", search, `{"q":"token"}`, search, `{"q":"token","limit":100}`, false},
		{"omitted vs explicit trace limit", get, `{"intent_id":7}`, get, `{"intent_id":7,"limit":20}`, false},
		{"keyword", get, `{"intent_id":7}`, get, `{"intent_id":7,"q":"login"}`, false},
		{"other keyword", get, `{"intent_id":7,"q":"login"}`, get, `{"intent_id":7,"q":"Login page"}`, false},
		{"limit", get, `{"intent_id":7,"limit":20}`, get, `{"intent_id":7,"limit":40}`, false},
		{"steps", get, `{"intent_id":7}`, get, `{"intent_id":7,"step_ids":[1]}`, false},
		{"one step alone", get, `{"intent_id":7,"step_ids":[1,2]}`, get, `{"intent_id":7,"step_ids":[2]}`, false},
		// The tool returns the first 12 ids: here step 13 is new.
		{"list over the cap", get, long, get, `{"intent_id":7,"step_ids":[13,12,11,10,9,8,7,6,5,4,3,2,1]}`, false},
		{"search with detail", search, `{"q":"token"}`, search, `{"q":"token","include_detail":true}`, false},
		{"other tool", search, `{"q":"token"}`, get, `{"intent_id":7,"q":"token"}`, false},
	} {
		h := newPlannerRoleHooks(nil, workersRan(true))
		if traceCall(t, h, tc.tool, tc.first, false) {
			t.Fatalf("%s: the first read was refused", tc.name)
		}
		if got := traceCall(t, h, tc.againTool, tc.again, false); got != tc.wantSame {
			t.Errorf("%s: refused = %v, want %v", tc.name, got, tc.wantSame)
		}
	}
	h := newPlannerRoleHooks(nil, workersRan(true))
	traceCall(t, h, get, traceOf(7), false)
	_, msg, _ := h.PreToolUse(t.Context(), get, []byte(traceOf(7)))
	for _, want := range []string{"already in this round's context", "node_detail", "get_worker_output", "add_intent", "steer_work"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal does not say %q: %s", want, msg)
		}
	}
}

// A read that returned nothing can be made again and does not count, whatever stopped it.
func TestPlannerRoleRefundsAFailedTraceRead(t *testing.T) {
	t.Parallel()
	inner := &roleInnerHooks{}
	h := newPlannerRoleHooks(inner, workersRan(true))
	for range 3 * plannerTraceReadLimit {
		if traceCall(t, h, "get_worker_trace", traceOf(1), true) || traceCall(t, h, "search_all_worker_traces", `{"q":"token"}`, true) {
			t.Fatal("the retry of a failed read was refused")
		}
	}
	// A later hook that refuses the call: the harness then sends no result.
	inner.block = []string{"get_worker_trace"}
	for range 3 * plannerTraceReadLimit {
		if _, msg, _ := h.PreToolUse(t.Context(), "get_worker_trace", []byte(traceOf(1))); msg != "refused by the inner hooks" {
			t.Fatalf("refusal = %q", msg)
		}
	}
	inner.block = nil
	// Nor does it for an input that the schema refuses after the hooks. One without an
	// intent reads nothing.
	for range 3 * plannerTraceReadLimit {
		for _, input := range []string{`{}`, `{"intent_id":0}`, `{"intent_id":1,"q":null}`, `{"intent_id":"1"}`, `{"intent_id":1,"step_ids":["2"]}`, `not json`} {
			if refusedForRole(t, h, "get_worker_trace", input) {
				t.Fatalf("%s was refused by the role", input)
			}
		}
	}
	if h.traceReads != 0 || len(h.traces) != 0 {
		t.Fatalf("%d reads count and %d are kept, none returned a result", h.traceReads, len(h.traces))
	}
	if traceCall(t, h, "get_worker_trace", traceOf(1), false) || !traceCall(t, h, "get_worker_trace", traceOf(1), false) {
		t.Fatal("the read must pass once it succeeds, and only once")
	}
	// The failure of another read leaves this one alone.
	traceCall(t, h, "get_worker_trace", traceOf(2), true)
	if !refusedForRole(t, h, "get_worker_trace", traceOf(1)) || h.traceReads != 1 {
		t.Fatalf("the failure of another read gave this one back (%d count)", h.traceReads)
	}
}

func TestPlannerRoleTraceReadLimit(t *testing.T) {
	const search = "search_all_worker_traces"
	// passed makes n different reads and returns how many were not refused.
	passed := func(h *plannerRoleHooks, from, n int) (ok int) {
		for i := range n {
			tool, input := "get_worker_trace", traceOf(from+i)
			if i%2 == 1 {
				tool, input = search, fmt.Sprintf(`{"q":"needle %d"}`, from+i)
			}
			if !traceCall(t, h, tool, input, false) {
				ok++
			}
		}
		return ok
	}
	for _, tc := range []struct {
		env  string
		want int
	}{{"", 12}, {"3", 3}, {"200", 200}, {"0", 250}, {"201", 12}, {"-1", 12}, {"many", 12}} {
		t.Setenv("ARTEX_PLANNER_TRACE_READ_LIMIT", tc.env)
		if got := passed(newPlannerRoleHooks(nil, workersRan(true)), 1, 250); got != tc.want {
			t.Errorf("ARTEX_PLANNER_TRACE_READ_LIMIT=%q: %d reads passed, want %d", tc.env, got, tc.want)
		}
	}

	t.Setenv("ARTEX_PLANNER_TRACE_READ_LIMIT", "")
	h := newPlannerRoleHooks(nil, workersRan(true))
	if got := passed(h, 1, 11); got != 11 {
		t.Fatalf("%d of 11 reads passed", got)
	}
	for range 5 {
		if !traceCall(t, h, "get_worker_trace", traceOf(1), false) {
			t.Fatal("a repeated read passed")
		}
	}
	if got := passed(h, 100, 5); got != 1 {
		t.Fatalf("%d reads passed after 11 and refused repeats, want the twelfth", got)
	}
	_, msg, _ := h.PreToolUse(t.Context(), search, []byte(`{"q":"one more"}`))
	if !strings.HasPrefix(msg, plannerRoleRefusal+search+" was not executed: the 12 trace reads") {
		t.Errorf("refusal = %q", msg)
	}
	// Other reads of the history go on, and the next round starts again.
	if refusedForRole(t, h, "node_detail", `{"id":1}`) || refusedForRole(t, h, "get_worker_output", `{"intent_id":1}`) {
		t.Error("the limit of the traces holds back another read")
	}
	if got := passed(newPlannerRoleHooks(nil, workersRan(true)), 1, 20); got != 12 {
		t.Errorf("%d reads passed in a new round, want 12", got)
	}

	// The retry of a round has an empty context: it may read again what the first
	// attempt read, within what is left of the limit.
	h = newPlannerRoleHooks(nil, workersRan(true))
	passed(h, 1, 10)
	h.newSession()
	if got := passed(h, 1, 10); got != 2 {
		t.Errorf("%d reads passed in the retry, want the 2 that are left", got)
	}
}

func TestPlannerRoleParallelTraceReads(t *testing.T) {
	t.Parallel()
	h := newPlannerRoleHooks(nil, workersRan(true))
	run := func(call func(i int) bool) int32 {
		var wg sync.WaitGroup
		var ok atomic.Int32
		for i := range 60 {
			wg.Go(func() {
				if call(i) {
					ok.Add(1)
				}
			})
		}
		wg.Wait()
		return ok.Load()
	}
	pass := func(input string, isErr bool) bool {
		block, _, _ := h.PreToolUse(t.Context(), "get_worker_trace", []byte(input))
		if !block {
			h.PostToolUse(t.Context(), "get_worker_trace", []byte(input), nil, isErr)
		}
		return !block
	}
	if got := run(func(int) bool { return pass(traceOf(1), false) }); got != 1 {
		t.Errorf("the same read passed %d times in one turn", got)
	}
	run(func(i int) bool { return pass(traceOf(100+i), true) })
	if h.traceReads != 1 || len(h.traces) != 1 {
		t.Errorf("after failed reads %d count and %d are kept, want 1", h.traceReads, len(h.traces))
	}
	if got := run(func(i int) bool { return pass(traceOf(200+i), false) }); got != plannerTraceReadLimit-1 {
		t.Errorf("%d more reads passed, want %d", got, plannerTraceReadLimit-1)
	}
}

func TestPlannerRoleComposesWithOtherHooks(t *testing.T) {
	t.Parallel()
	inner := &roleInnerHooks{block: []string{"Bash"}, update: []byte(`{"updated":true}`), stop: true}
	role := newPlannerRoleHooks(inner, workersRan(false))
	if block, msg, _ := role.PreToolUse(t.Context(), "Bash", nil); !block || msg != "refused by the inner hooks" {
		t.Fatalf("inner refusal = %v %q", block, msg)
	}
	if _, _, updated := role.PreToolUse(t.Context(), "add_intent", nil); string(updated) != `{"updated":true}` {
		t.Fatalf("the input updated by the inner hooks is lost: %q", updated)
	}
	role.PostToolUse(t.Context(), "Bash", nil, nil, false)
	if prevent, msgs, why := role.Stop(t.Context(), nil); inner.posts != 1 || !prevent || len(msgs) != 1 || why != "stop" {
		t.Fatalf("post calls = %d, stop = %v %v %q", inner.posts, prevent, msgs, why)
	}
	// The budget speaks first on a wrap-up round, and its refusals use no probe.
	budget := wrapPlannerBudgetHooks(role, BudgetRound{WrapUp: true})
	for range 5 {
		if block, msg, _ := budget.PreToolUse(t.Context(), "Bash", nil); !block || msg != PlannerBudgetWrapup {
			t.Fatalf("budget refusal = %v %q", block, msg)
		}
	}
	if role.probes != 1 {
		t.Fatalf("probes = %d, want the one before the wrap-up", role.probes)
	}
	if block, _, _ := budget.PreToolUse(t.Context(), "Write", nil); !block {
		t.Fatal("Write was allowed on a wrap-up round")
	}
}

// plannerRoleRun scripts one Plan call and returns the calls the inner hooks
// saw, the role refusals the model read, and the names of the tools it was sent.
func plannerRoleRun(t *testing.T, p *Planner, provider *progressProbeProvider, s *db.ExplorationStore, id int64, script ...llm.Message) (inner []string, refused int, tools []string) {
	t.Helper()
	hooks := &roleInnerHooks{block: []string{"Bash", "WebFetch"}}
	provider.calls = 0
	provider.response = func(call int, req llm.CompletionRequest) (llm.Message, string, error) {
		tools = tools[:0]
		for _, tl := range req.Tools {
			tools = append(tools, tl.Name)
		}
		if call > len(script) {
			return progressText("done"), "end_turn", nil
		}
		msg := script[call-1]
		if msg.Content[0].Type == llm.BlockToolUse {
			return msg, "tool_use", nil
		}
		return msg, "end_turn", nil
	}
	_, _, err := p.Plan(t.Context(), id, nil, s, "Produce the missing comparison", nil, hooks, func(a db.Activity) {
		if a.Kind == "tool_result" && a.IsError && strings.Contains(a.Summary+a.Detail, plannerRoleRefusal) {
			refused++
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return hooks.calls, refused, slices.Clone(tools)
}

// The real planner loop: probes at the start of a task, none once a worker ran,
// with the same tool list both times.
func TestPlannerRoleInPlanningRounds(t *testing.T) {
	bash := progressTool("Bash", map[string]any{"command": "true"})
	add := func(summary string) llm.Message {
		return progressTool("add_intent", map[string]any{"summary": summary})
	}
	provider := &progressProbeProvider{}
	p, s, id := progressFixture(t, provider)
	p.maxTurns = 20
	if _, err := s.AddNode(db.KindFact, map[string]any{"subtype": db.FactSubtypeTargetFingerprint, "summary": "HTTP 200"}, 0, "confirmed", "system", nil); err != nil {
		t.Fatal(err)
	}

	// The first attempt ends without work, so Plan retries inside the same
	// round: the retry has one probe left.
	calls, refused, cold := plannerRoleRun(t, p, provider, s, id,
		bash, bash, progressText("I will handle it later."), bash, bash, add("Compare the two supplied fixture observations"))
	if !slices.Equal(calls, []string{"Bash", "Bash", "Bash", "add_intent"}) || refused != 1 {
		t.Fatalf("cold start: inner calls %v, %d refusals; want three probes, one refusal, then add_intent", calls, refused)
	}

	ready, err := s.ReadyFrontier(10)
	if err != nil || len(ready) != 1 {
		t.Fatalf("ready = %v, %v", ready, err)
	}
	if won, err := s.ClaimIntent(ready[0].ID, "work#1"); err != nil || !won {
		t.Fatalf("claim: %v, %v", won, err)
	}
	if err := s.SetIntentState(ready[0].ID, "exhausted"); err != nil {
		t.Fatal(err)
	}
	calls, refused, warm := plannerRoleRun(t, p, provider, s, id,
		bash, progressTool("WebFetch", map[string]any{"url": "http://app.example.com/"}),
		progressTool("Write", map[string]any{"file_path": "x.py", "content": "print(1)"}),
		add("Read the exhausted comparison and finish its missing fields"))
	if !slices.Equal(calls, []string{"add_intent"}) || refused != 2 {
		t.Fatalf("after a worker ran: inner calls %v, %d refusals; want add_intent only and the refusals of Bash and WebFetch", calls, refused)
	}
	if ready, err := s.ReadyFrontier(10); err != nil || len(ready) != 1 {
		t.Fatalf("the refused planner did not dispatch: %v, %v", ready, err)
	}
	if !slices.Contains(cold, "Bash") || slices.Contains(cold, "Write") || !slices.Equal(cold, warm) {
		raw, _ := json.Marshal([][]string{cold, warm})
		t.Fatalf("the tool list changed between the rounds, or offers Write: %s", raw)
	}
}

// The retry of a round starts without what the first attempt read, so it may read the
// same trace again. Within one attempt it may not.
func TestPlannerRetryReadsATraceAgain(t *testing.T) {
	provider := &progressProbeProvider{}
	p, s, id := progressFixture(t, provider)
	p.maxTurns = 20
	intent, err := s.AddNode(db.KindIntent, map[string]any{"summary": "Read the first fixture observation"}, 0, "exhausted", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	read := progressTool("get_worker_trace", map[string]any{"intent_id": intent})
	calls, refused, _ := plannerRoleRun(t, p, provider, s, id,
		read, read, progressText("I will handle it later."), read,
		progressTool("add_intent", map[string]any{"summary": "Compare the two supplied fixture observations"}))
	if !slices.Equal(calls, []string{"get_worker_trace", "get_worker_trace", "add_intent"}) || refused != 1 {
		t.Fatalf("inner calls %v, %d refusals; want one read in each attempt, one refusal, then add_intent", calls, refused)
	}
}

// Searches that find nothing are answered up to the limit of a round and refused after it.
// One that finds facts always gets them, and the next round starts at zero.
func TestPlannerEmptyFactSearches(t *testing.T) {
	provider := &progressProbeProvider{}
	p, s, id := progressFixture(t, provider)
	p.maxTurns = 40
	if _, err := s.AddNode(db.KindFact, map[string]any{"summary": "the login form sets a session cookie"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		env  string
		want int
	}{{"", 6}, {"2", 2}, {"0", 9}, {"201", 6}, {"-1", 6}, {"few", 6}} {
		t.Setenv("ARTEX_PLANNER_EMPTY_FACTS_LIMIT", tc.env)
		// The first attempt ends without work: the retry of the round shares the count.
		script := []llm.Message{progressTool("list_facts", map[string]any{"q": "session"}), progressTool("list_facts", map[string]any{"q": "nothing 0"}), progressText("Later.")}
		for i := range 8 {
			script = append(script, progressTool("list_facts", map[string]any{"q": fmt.Sprint("nothing ", i+1)}), progressTool("list_facts", map[string]any{"q": "session"}))
		}
		script = append(script, progressTool("list_facts", map[string]any{}), progressTool("add_intent", map[string]any{"summary": fmt.Sprintf("Compare fixture %q", tc.env)}))
		var empty, found, refused int
		provider.calls = 0
		provider.response = func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
			if call > len(script) {
				return progressText("done"), "end_turn", nil
			}
			if script[call-1].Content[0].Type == llm.BlockToolUse {
				return script[call-1], "tool_use", nil
			}
			return script[call-1], "end_turn", nil
		}
		_, _, err := p.Plan(t.Context(), id, nil, s, "Produce the missing comparison", nil, nil, func(a db.Activity) {
			if a.Kind != "tool_result" {
				return
			}
			switch text := a.Summary + a.Detail; {
			case strings.Contains(text, plannerRoleRefusal):
				refused++
				if !a.IsError || !strings.Contains(text, "list_facts without q") || !strings.Contains(text, "add_intent") {
					t.Errorf("refusal %q", text)
				}
			case strings.Contains(text, "session cookie"):
				found++
			case strings.Contains(text, `"total":0`):
				empty++
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if empty != tc.want || refused != 9-tc.want || found != 10 {
			t.Errorf("%q: %d empty pages, %d refusals, %d with facts; want %d, %d and 10", tc.env, empty, refused, found, tc.want, 9-tc.want)
		}
		// Without queued work the first attempt of the next round is retried as well.
		ready, err := s.ReadyFrontier(5)
		if err != nil || len(ready) != 1 {
			t.Fatalf("ready = %v, %v", ready, err)
		}
		if err := s.SetIntentState(ready[0].ID, "exhausted"); err != nil {
			t.Fatal(err)
		}
	}

	// Without the round of a planner there is no limit.
	tsx := NewToolSet(s, "worker")
	for range 20 {
		if res, err := tsx.listFacts().Call(t.Context(), json.RawMessage(`{"q":"nothing"}`), nil); err != nil || res.IsError {
			t.Fatalf("%s, %v", res.Flatten(), err)
		}
	}
}
