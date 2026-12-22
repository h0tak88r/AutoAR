package agent

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestFailLoopDetector(t *testing.T) {
	t.Setenv("ARTEX_FAILLOOP_REPEAT", "")
	type step struct {
		id        string
		tool      string
		input     string
		output    string
		isError   bool
		noToolUse bool
		want      bool // onToolResult returns a *FailLoopError on this step
	}
	cases := []struct {
		name  string
		steps []step
	}{
		{
			name: "three_identical_failures_trigger",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "ls: cannot access '/nope': No such file or directory\n\n[exit code 2]", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "ls: cannot access '/nope': No such file or directory\n\n[exit code 2]", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "ls: cannot access '/nope': No such file or directory\n\n[exit code 2]", isError: true, want: true},
			},
		},
		{
			name: "two_failures_do_not_trigger",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
			},
		},
		{
			name: "different_inputs_do_not_accumulate",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "4", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /c"}`, output: "missing", isError: true},
			},
		},
		{
			name: "same_call_failing_three_times_triggers_even_when_interleaved",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "4", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true, want: true},
			},
		},
		{
			name: "different_error_text_does_not_accumulate",
			steps: []step{
				{id: "1", tool: "WebFetch", input: `{"url":"https://x.ctf/api"}`, output: "timeout after 5s", isError: true},
				{id: "2", tool: "WebFetch", input: `{"url":"https://x.ctf/api"}`, output: "connection refused", isError: true},
				{id: "3", tool: "WebFetch", input: `{"url":"https://x.ctf/api"}`, output: "timeout after 5s", isError: true},
			},
		},
		{
			name: "success_on_same_call_resets_count",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "ok 200"},
				{id: "4", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
			},
		},
		{
			name: "interleaved_other_tools_do_not_hide_the_loop",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Read", input: `{"file_path":"/etc/hostname"}`, output: "other error", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "4", tool: "Read", input: `{"file_path":"/etc/hosts"}`, output: "another error", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true, want: true},
			},
		},
		{
			name: "untrusted_fence_nonce_differences_are_ignored",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "<<<UNTRUSTED_OUTPUT aaaa1111>>>>\nmissing\n\n[exit code 2]\n<<<END_UNTRUSTED_OUTPUT aaaa1111>>>>", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "<<<UNTRUSTED_OUTPUT bbbb2222>>>>\nmissing\n\n[exit code 2]\n<<<END_UNTRUSTED_OUTPUT bbbb2222>>>>", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "<<<UNTRUSTED_OUTPUT cccc3333>>>>\nmissing\n\n[exit code 2]\n<<<END_UNTRUSTED_OUTPUT cccc3333>>>>", isError: true, want: true},
			},
		},
		{
			name: "json_formatting_differences_are_the_same_call",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{ "command" : "ls /nope" }`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: "{\"command\":\"ls /nope\"}", output: "missing", isError: true, want: true},
			},
		},
		{
			name: "results_without_a_pending_call_are_ignored",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "x1", output: "orphan result", isError: true, noToolUse: true},
				{id: "x2", output: "orphan result", isError: true, noToolUse: true},
				{id: "x3", output: "orphan result", isError: true, noToolUse: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
			},
		},
		{
			// The budget wrap-up hook refuses every non-write-back call with
			// the same message once the intent's budget is spent: three
			// identical refusals must not pause the intent, and they must not
			// hide or clear the real failures around them.
			name: "budget_wrapup_refusals_are_not_counted",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "Blocked by hook: " + WorkerBudgetWrapup, isError: true},
				{id: "4", tool: "Bash", input: `{"command":"ls /nope"}`, output: "Blocked by hook: " + WorkerBudgetWrapup, isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /nope"}`, output: "Blocked by hook: " + WorkerBudgetWrapup, isError: true},
				{id: "6", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true, want: true},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newFailLoopDetector()
			for i, st := range tc.steps {
				if !st.noToolUse {
					d.onToolUse(st.id, st.tool, st.input)
				}
				got := d.onToolResult(st.id, st.output, st.isError)
				if (got != nil) != st.want {
					t.Fatalf("step %d (%s): got triggered=%v (err=%v), want %v", i, st.tool, got != nil, got, st.want)
				}
			}
		})
	}
}

func TestFailLoopErrorMatchesSentinel(t *testing.T) {
	t.Setenv("ARTEX_FAILLOOP_REPEAT", "")
	d := newFailLoopDetector()
	d.onToolUse("1", "record_coverage", `{"summary":"x"}`)
	d.onToolResult("1", "record_coverage requires a task context", true)
	d.onToolUse("2", "record_coverage", `{"summary":"x"}`)
	d.onToolResult("2", "record_coverage requires a task context", true)
	d.onToolUse("3", "record_coverage", `{"summary":"x"}`)
	err := d.onToolResult("3", "record_coverage requires a task context", true)
	if err == nil {
		t.Fatal("expected the third identical failure to trigger")
	}
	if !errors.Is(err, ErrFailLoopDetected) {
		t.Fatalf("errors.Is(err, ErrFailLoopDetected) = false for %T", err)
	}
	var flErr *FailLoopError
	if !errors.As(err, &flErr) || flErr.Tool != "record_coverage" || flErr.Count != 3 {
		t.Fatalf("errors.As extraction = %+v, want record_coverage x3", flErr)
	}
}

func TestCanonicalToolInput(t *testing.T) {
	if got, want := canonicalToolInput(`{ "command" : "ls /x" , "b":1}`), `{"b":1,"command":"ls /x"}`; got != want {
		t.Fatalf("canonicalToolInput = %q, want %q", got, want)
	}
	if got, want := canonicalToolInput("  ls    /x \n"), "ls /x"; got != want {
		t.Fatalf("non-JSON canonicalToolInput = %q, want %q", got, want)
	}
	if got := canonicalToolInput(`{"id":1}  {"id":2}`); got != `{"id":1} {"id":2}` {
		t.Fatalf("canonicalToolInput dropped trailing data: %q", got)
	}
}

func TestCanonicalFailIdentityExtraTool(t *testing.T) {
	aTool, aIn := canonicalFailIdentity("ExecuteExtraTool", `{"tool_name":"mcp__Camofox__evaluate_js","params":{"expression":"document.title","n":1}}`)
	bTool, bIn := canonicalFailIdentity("ExecuteExtraTool", `{ "params": { "n": 1, "expression": "document.title" }, "tool_name": "MCP__camofox__evaluate_js" }`)
	if aTool != bTool || aIn != bIn {
		t.Fatalf("identity mismatch %q %q vs %q %q", aTool, aIn, bTool, bIn)
	}
	if aTool != "mcp__camofox__evaluate_js" {
		t.Fatalf("tool = %q, want the lower-cased inner name", aTool)
	}
	dTool, dIn := canonicalFailIdentity("mcp__camofox__evaluate_js", `{"n":1,"expression":"document.title"}`)
	if dTool != aTool || dIn != aIn {
		t.Fatalf("direct %q %q != wrapped %q %q", dTool, dIn, aTool, aIn)
	}
	// A different expression is a different call. The wrapper envelope is not
	// part of the fingerprint.
	_, other := canonicalFailIdentity("ExecuteExtraTool", `{"tool_name":"mcp__camofox__evaluate_js","params":{"expression":"location.href","n":1}}`)
	if other == aIn {
		t.Fatal("different expressions fingerprinted the same")
	}

	tool, in := canonicalFailIdentity("Bash", `{ "command" : "ls /x" , "b":1}`)
	if tool != "Bash" || in != `{"b":1,"command":"ls /x"}` {
		t.Fatalf("bash identity = %q %q", tool, in)
	}
	wTool, wIn := canonicalFailIdentity("ExecuteExtraTool", `{"tool_name":"Bash","params":{"b":1,"command":"ls /x"}}`)
	if wTool != tool || wIn != in {
		t.Fatalf("wrapped bash = %q %q, want %q %q", wTool, wIn, tool, in)
	}
	pTool, _ := canonicalFailIdentity("ExecuteExtraTool", `{"tool_name":"record_fact","params":{"summary":"x"}}`)
	if pTool != "record_fact" {
		t.Fatalf("platform tool = %q, want record_fact", pTool)
	}
}

func TestFailLoopExtraTool(t *testing.T) {
	t.Setenv("ARTEX_FAILLOOP_REPEAT", "")
	type step struct {
		id, tool, input, output string
		isError, want           bool
	}
	run := func(t *testing.T, steps []step) {
		t.Helper()
		d := newFailLoopDetector()
		for i, st := range steps {
			d.onToolUse(st.id, st.tool, st.input)
			got := d.onToolResult(st.id, st.output, st.isError)
			if (got != nil) != st.want {
				t.Fatalf("step %d (%s): got triggered=%v (err=%v), want %v", i, st.tool, got != nil, got, st.want)
			}
		}
	}

	evalA := `{"tool_name":"mcp__camofox__evaluate_js","params":{"expression":"document.title"}}`
	evalB := `{ "params" : {"expression":"document.title"} , "tool_name" : "MCP__Camofox__evaluate_js" }`
	other := `{"tool_name":"mcp__camofox__navigate","params":{"url":"https://app.example/sign-in"}}`
	errText := "browser: execution context destroyed"

	t.Run("wrapper_formatting_counts_as_one_call", func(t *testing.T) {
		d := newFailLoopDetector()
		d.onToolUse("1", "ExecuteExtraTool", evalA)
		d.onToolResult("1", errText, true)
		d.onToolUse("2", "mcp__camofox__evaluate_js", `{"expression":"document.title"}`)
		d.onToolResult("2", "<<<UNTRUSTED_OUTPUT aaaa>>>>\n"+errText+"\n<<<END_UNTRUSTED_OUTPUT aaaa>>>>", true)
		d.onToolUse("3", "ExecuteExtraTool", evalB)
		err := d.onToolResult("3", "<<<UNTRUSTED_OUTPUT bbbb>>>>\n"+errText+"\n<<<END_UNTRUSTED_OUTPUT bbbb>>>>", true)
		if err == nil {
			t.Fatal("expected the third identical extra-tool failure to trigger")
		}
		var flErr *FailLoopError
		if !errors.As(err, &flErr) || flErr.Tool != "mcp__camofox__evaluate_js" || flErr.Count != 3 {
			t.Fatalf("errors.As = %+v, want mcp__camofox__evaluate_js x3", flErr)
		}
	})

	t.Run("different_inner_calls_do_not_accumulate", func(t *testing.T) {
		run(t, []step{
			{id: "1", tool: "ExecuteExtraTool", input: evalA, output: errText, isError: true},
			{id: "2", tool: "ExecuteExtraTool", input: evalA, output: errText, isError: true},
			{id: "3", tool: "ExecuteExtraTool", input: other, output: errText, isError: true},
			{id: "4", tool: "ExecuteExtraTool", input: other, output: errText, isError: true},
		})
	})

	t.Run("large_integer_ids_have_separate_failure_counts", func(t *testing.T) {
		t.Setenv("ARTEX_FAILLOOP_REPEAT", "2")
		run(t, []step{
			{id: "1", tool: "mcp__jobs__status", input: `{"id":9007199254740992}`, output: errText, isError: true},
			{id: "2", tool: "ExecuteExtraTool", input: `{"tool_name":"mcp__jobs__status","params":{"id":9007199254740993}}`, output: errText, isError: true},
			{id: "3", tool: "mcp__jobs__status", input: `{"id":9007199254740993}`, output: errText, isError: true, want: true},
		})
	})

	t.Run("success_clears_the_canonical_call", func(t *testing.T) {
		run(t, []step{
			{id: "1", tool: "ExecuteExtraTool", input: evalA, output: errText, isError: true},
			{id: "2", tool: "ExecuteExtraTool", input: evalA, output: errText, isError: true},
			{id: "3", tool: "mcp__camofox__evaluate_js", input: `{"expression":"document.title"}`, output: "Sign in"},
			{id: "4", tool: "ExecuteExtraTool", input: evalB, output: errText, isError: true},
			{id: "5", tool: "ExecuteExtraTool", input: evalA, output: errText, isError: true},
		})
	})

	t.Run("repeat_threshold", func(t *testing.T) {
		t.Setenv("ARTEX_FAILLOOP_REPEAT", "2")
		run(t, []step{
			{id: "1", tool: "ExecuteExtraTool", input: evalA, output: errText, isError: true},
			{id: "2", tool: "ExecuteExtraTool", input: evalB, output: errText, isError: true, want: true},
		})
	})
}

// TestFailLoopGuardContextScoping pins the worker-only scoping: runs that do
// not set WithFailLoopGuard (planner, chat, goals, main agent) share
// captureRunSession but must not get the guard's early return, which would
// skip their KindResult bookkeeping.
func TestFailLoopGuardContextScoping(t *testing.T) {
	if failLoopGuardFromContext(context.Background()) {
		t.Fatal("failure-loop guard must be off by default")
	}
	if !failLoopGuardFromContext(WithFailLoopGuard(context.Background())) {
		t.Fatal("failure-loop guard must be on after WithFailLoopGuard")
	}
}

// Fifty calls in a row that all work but are the same are a loop too; any other
// call in between starts the count again.
func TestSameCallLoop(t *testing.T) {
	d := newFailLoopDetector()
	call := func(input string, i int) *FailLoopError {
		id := fmt.Sprint(input, i)
		d.onToolUse(id, "traffic_surface", input)
		return d.onToolResult(id, fmt.Sprint("answer ", i), false)
	}
	for i := range sameCallLimit - 1 {
		if err := call(`{"host":"a"}`, i); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if err := call(`{"host":"b"}`, 0); err != nil {
		t.Fatal(err)
	}
	for i := range sameCallLimit - 1 {
		if err := call(`{"host":"a"}`, i); err != nil {
			t.Fatalf("after another call, %d: %v", i, err)
		}
	}
	if err := call(`{ "host": "a" }`, 99); err == nil || !err.Same || err.Count != sameCallLimit || !errors.Is(err, ErrFailLoopDetected) {
		t.Fatalf("not stopped: %v", err)
	}
}
