package agent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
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
