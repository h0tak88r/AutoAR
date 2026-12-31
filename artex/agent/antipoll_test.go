package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func setPollDefaults(t *testing.T) {
	t.Helper()
	t.Setenv("ARTEX_ANTIPOLL_REPEAT", "")
	t.Setenv("ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH", "")
	t.Setenv("ARTEX_ANTIPOLL_EXTRA_TOOLS", "")
	t.Setenv("ARTEX_ANTIPOLL_READ_TOOLS", "")
	t.Setenv("ARTEX_ANTIPOLL_WAIT_TOOLS", "")
	t.Setenv("ARTEX_ANTIPOLL_MUTATE_TOOLS", "")
}

func TestPollLoopDetector(t *testing.T) {
	setPollDefaults(t)
	cases := []struct {
		name  string
		steps []struct {
			id      string
			tool    string
			input   string
			output  string
			isError bool
			want    bool
		}
	}{
		{
			name: "three_identical_webfetch_polls_interleaved_with_sleep_triggers",
			steps: []struct {
				id, tool, input, output string
				isError, want           bool
			}{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`},
				{id: "s1", tool: "Sleep", input: `{"seconds":60}`, output: "slept"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`},
				{id: "s2", tool: "Sleep", input: `{"seconds":60}`, output: "slept"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`, want: true},
			},
		},
		{
			name: "bash_curl_get_and_bash_sleep_triggers_on_third_repeat",
			steps: []struct {
				id, tool, input, output string
				isError, want           bool
			}{
				{id: "1", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned"},
				{id: "s1", tool: "Bash", input: `{"command":"sleep 30"}`, output: ""},
				{id: "2", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned"},
				{id: "s2", tool: "Bash", input: `{"command":"sleep 30"}`, output: ""},
				{id: "3", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned", want: true},
			},
		},
		{
			name: "changing_response_body_resets_streak",
			steps: []struct {
				id, tool, input, output string
				isError, want           bool
			}{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v1"},
				{id: "s1", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v2"},
				{id: "s2", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v2", want: false},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newPollLoopDetector()
			for _, st := range tc.steps {
				d.onToolUse(st.id, st.tool, st.input)
				got := d.onToolResult(st.id, st.output, st.isError)
				if got != st.want {
					t.Fatalf("step %s (%s): got triggered=%v, want %v", st.id, st.tool, got, st.want)
				}
			}
		})
	}
}

type pollStep struct {
	id, tool, input, output string
	isError, want           bool
}

func runPoll(t *testing.T, steps []pollStep) {
	t.Helper()
	d := newPollLoopDetector()
	for _, st := range steps {
		d.onToolUse(st.id, st.tool, st.input)
		got := d.onToolResult(st.id, st.output, st.isError)
		if got != st.want {
			t.Fatalf("step %s (%s): got triggered=%v, want %v", st.id, st.tool, got, st.want)
		}
	}
}

func TestPollLoopPyExec(t *testing.T) {
	setPollDefaults(t)
	const code = `{"code":"r = s.get(URL)\nprint(r.text)\ntime.sleep(5)"}`
	three := func(tool string, inputs [3]string, want bool) []pollStep {
		var steps []pollStep
		for i, in := range inputs {
			steps = append(steps, pollStep{id: string(rune('a' + i)), tool: tool, input: in, output: "pending", want: want && i == 2})
		}
		return steps
	}
	for name, steps := range map[string][]pollStep{
		"time.sleep in the poll":    three("py_exec", [3]string{code, code, code}, true),
		"bare sleep in the poll":    three("py_exec", [3]string{`{"code":"poll(); sleep(5)"}`, `{"code":"poll(); sleep(5)"}`, `{"code":"poll();  sleep(5)"}`}, true),
		"wrapped":                   three("ExecuteExtraTool", [3]string{`{"tool_name":"py_exec","params":` + code + `}`, `{"tool_name":"py_exec","params":` + code + `}`, `{"tool_name":"py_exec","params":` + code + `}`}, true),
		"the default session named": three("py_exec", [3]string{`{"code":"poll(); sleep(5)"}`, `{"code":"poll(); sleep(5)","session":"default"}`, `{"code":"poll(); sleep(5)"}`}, true),
		"no sleep":                  three("py_exec", [3]string{`{"code":"poll()"}`, `{"code":"poll()"}`, `{"code":"poll()"}`}, false),
		"another session":           three("py_exec", [3]string{`{"code":"poll(); sleep(5)","session":"a"}`, `{"code":"poll(); sleep(5)","session":"b"}`, `{"code":"poll(); sleep(5)","session":"a"}`}, false),
		"a reset":                   three("py_exec", [3]string{`{"code":"poll(); sleep(5)"}`, `{"code":"poll(); sleep(5)","reset":true}`, `{"code":"poll(); sleep(5)"}`}, false),
		"a write":                   three("py_exec", [3]string{`{"code":"s.request(method=\"POST\", url=u); sleep(5)"}`, `{"code":"s.request(method=\"POST\", url=u); sleep(5)"}`, `{"code":"s.request(method=\"POST\", url=u); sleep(5)"}`}, false),
		"an answer that changes": {
			{id: "1", tool: "py_exec", input: code, output: "pending"},
			{id: "2", tool: "py_exec", input: code, output: "running"},
			{id: "3", tool: "py_exec", input: code, output: "at 40 percent"},
			{id: "4", tool: "py_exec", input: code, output: "at 80 percent"},
		},
		"a wait of its own between the polls": {
			{id: "1", tool: "Bash", input: `{"command":"curl -s http://t/status"}`, output: "pending"},
			{id: "2", tool: "py_exec", input: `{"code":"import time\ntime.sleep(30)"}`, output: ""},
			{id: "3", tool: "Bash", input: `{"command":"curl -s http://t/status"}`, output: "pending"},
			{id: "4", tool: "py_exec", input: `{"code":"import time; time.sleep(30)"}`, output: ""},
			{id: "5", tool: "Bash", input: `{"command":"curl -s http://t/status"}`, output: "pending", want: true},
		},
		"other code between the polls": {
			{id: "1", tool: "Bash", input: `{"command":"curl -s http://t/status"}`, output: "pending"},
			{id: "2", tool: "py_exec", input: `{"code":"time.sleep(30); scan()"}`, output: "found"},
			{id: "3", tool: "Bash", input: `{"command":"curl -s http://t/status"}`, output: "pending"},
			{id: "4", tool: "py_exec", input: `{"code":"time.sleep(30); scan()"}`, output: "found"},
			{id: "5", tool: "Bash", input: `{"command":"curl -s http://t/status"}`, output: "pending"},
		},
	} {
		t.Run(name, func(t *testing.T) { runPoll(t, steps) })
	}
}

func extraCall(tool string, params any) string {
	b, err := json.Marshal(map[string]any{"tool_name": tool, "params": params})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestPollSignatureCanonicalizesExtraTools(t *testing.T) {
	setPollDefaults(t)
	wrapped := classifyPollCall("ExecuteExtraTool", `{ "params" : { "url" : "https://app.example/sign-in" } , "tool_name" : "MCP__Camofox__navigate" }`)
	reordered := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__camofox__navigate","params":{"url":"https://app.example/sign-in"}}`)
	direct := classifyPollCall("mcp__camofox__navigate", `{"url":"https://app.example/sign-in"}`)
	if wrapped.reset || wrapped.sig == "" || !wrapped.requireHash {
		t.Fatalf("navigate should require a matching response, got %#v", wrapped)
	}
	if wrapped.sig != reordered.sig || wrapped.sig != direct.sig {
		t.Fatalf("signatures differ:\n wrapped %q\n reordered %q\n direct %q", wrapped.sig, reordered.sig, direct.sig)
	}
	if !strings.Contains(wrapped.sig, "mcp__camofox__navigate:") || !strings.Contains(wrapped.sig, "https://app.example/sign-in") {
		t.Fatalf("signature %q missing tool or url", wrapped.sig)
	}

	// The field names match encoding/json's case-insensitive keys, and an
	// omitted params object fingerprints the same as {}.
	altKeys := classifyPollCall("ExecuteExtraTool", `{"Tool_Name":"mcp__camofox__snapshot","Params":{}}`)
	omitted := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__camofox__snapshot"}`)
	nullParams := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__camofox__snapshot","params":null}`)
	if altKeys.sig == "" || altKeys.sig != omitted.sig || altKeys.sig != nullParams.sig {
		t.Fatalf("empty params signatures differ: %q %q %q", altKeys.sig, omitted.sig, nullParams.sig)
	}

	evalA := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__browser__evaluate_js","params":{"expression":"document.title"}}`)
	evalB := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__browser__evaluate_js","params":{"expression":"document.body.innerText"}}`)
	if evalA.sig == "" || evalA.sig == evalB.sig || !evalA.requireHash {
		t.Fatalf("evaluate_js expressions = %#v vs %#v", evalA, evalB)
	}

	click := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__browser__click","params":{"selector":"#go"}}`)
	if !click.reset || click.sig != "" {
		t.Fatalf("click = %#v, want reset", click)
	}
	// The event cannot distinguish jobs/click__status from jobs__click/status.
	for _, name := range []string{"mcp__jobs__click__status", "mcp__jobs___status"} {
		if call := classifyPollCall(name, `{}`); !call.reset {
			t.Errorf("ambiguous name %q = %#v, want reset", name, call)
		}
	}
	post := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__http__request","params":{"url":"https://x","request":{"method":"DELETE"}}}`)
	if !post.reset {
		t.Fatalf("DELETE method = %#v, want reset", post)
	}
	get := classifyPollCall("ExecuteExtraTool", `{"tool_name":"mcp__http__request","params":{"method":"GET","url":"https://x"}}`)
	if get.reset || get.sig == "" || !get.requireHash {
		t.Fatalf("GET request = %#v, want a hash-required read", get)
	}

	// Built-ins keep their historical signatures when wrapped.
	bash := classifyPollCall("Bash", `{"command":"curl  -s   https://a.ctf/status"}`)
	wrappedBash := classifyPollCall("ExecuteExtraTool", `{"tool_name":"Bash","params":{"command":"curl  -s   https://a.ctf/status"}}`)
	if bash.sig != "Bash:curl -s https://a.ctf/status" || bash.sig != wrappedBash.sig || !bash.requireHash {
		t.Fatalf("bash sig = %q wrapped = %q", bash.sig, wrappedBash.sig)
	}
	bashPost := classifyPollCall("ExecuteExtraTool", `{"tool_name":"Bash","params":{"command":"curl -X POST https://a.ctf"}}`)
	if !bashPost.reset {
		t.Fatalf("wrapped bash POST = %#v, want reset", bashPost)
	}
	onlySleep := classifyPollCall("ExecuteExtraTool", `{"tool_name":"Bash","params":{"command":"sleep 5"}}`)
	if !onlySleep.sleep || onlySleep.sig != "" || onlySleep.reset {
		t.Fatalf("wrapped sleep = %#v", onlySleep)
	}
	fetch := classifyPollCall("ExecuteExtraTool", `{"tool_name":"WebFetch","params":{"url":"https://a.ctf/status"}}`)
	if fetch.sig != "WebFetch:https://a.ctf/status" || !fetch.requireHash {
		t.Fatalf("wrapped WebFetch = %#v", fetch)
	}

	if !classifyPollCall("record_fact", `{"summary":"x"}`).reset {
		t.Fatal("a direct platform tool must still reset the streak")
	}
	if !classifyPollCall("SearchExtraTools", `{"query":"navigate"}`).reset {
		t.Fatal("SearchExtraTools is discovery, not a poll")
	}
	if !classifyPollCall("ExecuteExtraTool", `{"tool_name":"record_fact","params":{"summary":"x"}}`).reset {
		t.Fatal("wrapping record_fact must not turn it into a poll")
	}
	if !classifyPollCall("browser_navigate", `{"url":"https://x/sign-in"}`).reset {
		t.Fatal("a direct non-mcp name is not a poll unless configured")
	}
}

func TestPollLoopExtraToolReads(t *testing.T) {
	setPollDefaults(t)
	nav := extraCall("mcp__camofox__navigate", map[string]string{"url": "https://app.example/sign-in"})
	navOther := extraCall("mcp__camofox__navigate", map[string]string{"url": "https://app.example/home"})
	eval := extraCall("mcp__browser__evaluate_js", map[string]string{"expression": "document.title"})
	click := extraCall("mcp__browser__click", map[string]string{"selector": "#go"})
	status := extraCall("mcp__page__status", map[string]string{"job": "1"})

	t.Run("changing_browser_response_resets_streak", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "<html>t=1</html>"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "<html>t=2</html>"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 8"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: nav, output: "<html>t=3</html>"},
		})
	})

	t.Run("direct_mcp_and_wrapper_share_a_streak", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "page-a"},
			{id: "s1", tool: "Sleep", input: `{"seconds":5}`, output: "slept"},
			{id: "2", tool: "mcp__camofox__navigate", input: `{"url":"https://app.example/sign-in"}`, output: "page-a"},
			{id: "s2", tool: "mcp__camofox__sleep", input: `{"ms":5000}`, output: "slept"},
			{id: "3", tool: "MCP__Camofox__Navigate", input: `{"url":"https://app.example/sign-in"}`, output: "page-a", want: true},
		})
	})

	t.Run("server_name_does_not_make_a_read_a_write_or_wait", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_REPEAT", "2")
		for _, name := range []string{"mcp__click__status", "MCP__sleep__status"} {
			runPoll(t, []pollStep{
				{id: "1", tool: "mcp__other__status", input: `{}`, output: "ok"},
				{id: "s1", tool: "Sleep"},
				{id: "2", tool: "ExecuteExtraTool", input: extraCall(name, nil), output: "ok"},
				{id: "s2", tool: "Sleep"},
				{id: "3", tool: name, input: `{}`, output: "ok", want: true},
			})
		}
	})

	t.Run("no_sleep_does_not_trigger", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: eval, output: "Sign in"},
			{id: "2", tool: "ExecuteExtraTool", input: eval, output: "Sign in"},
			{id: "3", tool: "ExecuteExtraTool", input: eval, output: "Sign in"},
			{id: "4", tool: "ExecuteExtraTool", input: eval, output: "Sign in"},
		})
	})

	t.Run("different_url_does_not_accumulate", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: navOther, output: "a"},
			{id: "s3", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "4", tool: "ExecuteExtraTool", input: navOther, output: "a"},
			{id: "s4", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "5", tool: "ExecuteExtraTool", input: navOther, output: "a", want: true},
		})
	})

	t.Run("click_and_platform_tools_reset", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			// The third navigate would trip if the click did not reset.
			{id: "c", tool: "ExecuteExtraTool", input: click, output: "clicked"},
			{id: "3", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s3", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "4", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "r", tool: "record_fact", input: `{"summary":"still on the sign-in page"}`, output: "ok"},
			{id: "5", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s4", tool: "Sleep", input: `{"seconds":5}`, output: "slept"},
			{id: "6", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s5", tool: "SearchExtraTools", input: `{"query":"navigate"}`, output: "list"},
			{id: "7", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s6", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "8", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s7", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "9", tool: "ExecuteExtraTool", input: nav, output: "a", want: true},
		})
	})

	t.Run("errors_do_not_count_as_polls", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: eval, output: "boom", isError: true},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: eval, output: "boom", isError: true},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: eval, output: "boom", isError: true},
		})
	})

	t.Run("page_in_server_name_still_requires_identical_body", func(t *testing.T) {
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: status, output: "queued"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: status, output: "running"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: status, output: "running"},
		})
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: status, output: "running"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: status, output: "<<<UNTRUSTED_OUTPUT aaaa>>>>\nrunning\n<<<END_UNTRUSTED_OUTPUT aaaa>>>>"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: status, output: "<<<UNTRUSTED_OUTPUT bbbb>>>>\nrunning\n<<<END_UNTRUSTED_OUTPUT bbbb>>>>", want: true},
		})
	})

	t.Run("wrapped_webfetch_still_requires_identical_body", func(t *testing.T) {
		in := extraCall("WebFetch", map[string]string{"url": "https://a.ctf/status"})
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: in, output: "v1"},
			{id: "s1", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
			{id: "2", tool: "ExecuteExtraTool", input: in, output: "v2"},
			{id: "s2", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
			{id: "3", tool: "ExecuteExtraTool", input: in, output: "v3"},
		})
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: in, output: "v"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 1"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: in, output: "v"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 1"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: in, output: "v", want: true},
		})
	})
}

func TestPollLoopExtraConfig(t *testing.T) {
	setPollDefaults(t)
	nav := extraCall("mcp__camofox__navigate", map[string]string{"url": "https://app.example/sign-in"})
	status := extraCall("mcp__scan__status", map[string]string{"job": "1"})

	t.Run("require_response_hash_forces_a_body_match", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH", "1")
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "t=1"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "t=2"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: nav, output: "t=3"},
		})
	})

	t.Run("ignore_response_hash_counts_any_extra_read", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH", "off")
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: status, output: "queued"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: status, output: "running"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: status, output: "done", want: true},
		})
	})

	t.Run("configured_reads_and_waits_share_a_streak", func(t *testing.T) {
		// Without the overrides, check_status looks like a write and wait like a read.
		t.Setenv("ARTEX_ANTIPOLL_READ_TOOLS", "mcp__foo__get_status, mcp__foo__check_status")
		t.Setenv("ARTEX_ANTIPOLL_WAIT_TOOLS", "mcp__foo__wait")
		runPoll(t, []pollStep{
			{id: "0", tool: "mcp__foo__check_status", input: `{}`, output: "queued"},
			{id: "w0", tool: "Sleep"},
			{id: "1", tool: "mcp__foo__check_status", input: `{}`, output: "running"},
			{id: "w1", tool: "MCP__Foo__Wait", input: `{}`, output: "OK"},
			{id: "2", tool: "ExecuteExtraTool", input: extraCall("mcp__foo__check_status", nil), output: "running"},
			{id: "w2", tool: "ExecuteExtraTool", input: extraCall("mcp__foo__wait", nil), output: ""},
			{id: "3", tool: "mcp__foo__check_status", input: `{}`, output: "running", want: true},
		})
	})

	t.Run("configured_mutation_breaks_the_streak", func(t *testing.T) {
		const name = "mcp__foo__custom_action"
		t.Setenv("ARTEX_ANTIPOLL_MUTATE_TOOLS", name)
		if !classifyPollCall(name, `{}`).reset || !classifyPollCall("ExecuteExtraTool", extraCall(name, nil)).reset {
			t.Fatal("a configured write must reset both directly and through the wrapper")
		}
	})

	t.Run("overrides_use_full_names_and_mutate_then_wait_then_read", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_READ_TOOLS", "custom_read,mcp__foo__wait,mcp__foo__sleep,record_fact")
		t.Setenv("ARTEX_ANTIPOLL_WAIT_TOOLS", "mcp__foo__wait,mcp__foo__sleep,WebFetch,knowledge_lookup")
		t.Setenv("ARTEX_ANTIPOLL_MUTATE_TOOLS", "mcp__foo__sleep")
		for _, name := range []string{"mcp__bar__wait", "mcp__foo__wait_more", "custom_read"} {
			if c := classifyPollCall(name, `{}`); c.sig == "" || !c.requireHash {
				t.Errorf("%s = %#v, want a read with response matching", name, c)
			}
		}
		if !classifyPollCall("mcp__foo__wait", `{}`).sleep || !classifyPollCall("mcp__foo__sleep", `{}`).reset {
			t.Fatal("conflicting overrides must prefer writes over waits and waits over reads")
		}
		for _, name := range []string{"record_fact", "knowledge_lookup"} {
			if !classifyPollCall(name, `{}`).reset || !classifyPollCall("ExecuteExtraTool", extraCall(name, nil)).reset {
				t.Errorf("overrides must not reclassify %s", name)
			}
		}
		if !classifyPollCall("WebFetch", `{"url":"https://example.org"}`).requireHash {
			t.Fatal("WebFetch must still require a matching response")
		}
	})

	t.Run("configured_prefix_covers_a_direct_tool", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_EXTRA_TOOLS", "browser_*,playwright_navigate")
		in := `{"url":"https://app.example/sign-in"}`
		for _, tool := range []string{"browser_navigate", "playwright_navigate"} {
			runPoll(t, []pollStep{
				{id: "1", tool: tool, input: in, output: "t=1"},
				{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
				{id: "2", tool: tool, input: in, output: "t=1"},
				{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
				{id: "3", tool: tool, input: in, output: "t=1", want: true},
			})
		}
		// An exact name that is not a prefix does not cover a longer tool.
		if !classifyPollCall("playwright_navigate_back", in).reset {
			t.Fatal("exact ARTEX_ANTIPOLL_EXTRA_TOOLS entry must not prefix-match")
		}
	})

	t.Run("repeat_threshold", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_REPEAT", "2")
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "a", want: true},
		})
	})

	t.Run("invalid_repeat_keeps_the_default", func(t *testing.T) {
		t.Setenv("ARTEX_ANTIPOLL_REPEAT", "1")
		runPoll(t, []pollStep{
			{id: "1", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s1", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "2", tool: "ExecuteExtraTool", input: nav, output: "a"},
			{id: "s2", tool: "Bash", input: `{"command":"sleep 5"}`, output: ""},
			{id: "3", tool: "ExecuteExtraTool", input: nav, output: "a", want: true},
		})
		t.Setenv("ARTEX_ANTIPOLL_REPEAT", "nope")
		if pollLoopRepeatThreshold() != pollLoopDefaultRepeat {
			t.Fatalf("threshold = %d, want %d", pollLoopRepeatThreshold(), pollLoopDefaultRepeat)
		}
	})
}

// A specialised built-in tool counts as in a direct call when it is deferred: a
// wait for a Ghidra job is no poll of the target, nor is a specialised verifier.
func TestPollLoopDeferredBuiltinTools(t *testing.T) {
	setPollDefaults(t)
	for _, name := range []string{
		"ghidra_job", "ingest_scan_output", "traffic_object_flow", "cve_lookup",
		"verify_graphql", "verify_jwt_oidc", "AuthMatrix", "verify_sqli", "verify_timing", "batch_probe", "probe_body_contract", "param_mine",
	} {
		direct, wrapped := classifyPollCall(name, `{"job_id":"j1"}`), classifyPollCall("ExecuteExtraTool", extraCall(name, map[string]string{"job_id": "j1"}))
		if !direct.reset || wrapped != direct {
			t.Errorf("%s: wrapped = %#v, direct = %#v, want a reset for both", name, wrapped, direct)
		}
	}
	// Failure-loop identity keeps exact casing for deferred built-ins (including mixed-case AuthMatrix).
	for _, name := range []string{"AuthMatrix", "verify_graphql", "verify_jwt_oidc"} {
		directTool, directIn := canonicalFailIdentity(name, `{"endpoints":["ex-1"]}`)
		wrappedTool, wrappedIn := canonicalFailIdentity("ExecuteExtraTool", `{"tool_name":"`+name+`","params":{"endpoints":["ex-1"]}}`)
		if directTool != name || wrappedTool != name || directIn != wrappedIn {
			t.Errorf("canonicalFailIdentity(%s): direct=(%q,%q) wrapped=(%q,%q)", name, directTool, directIn, wrappedTool, wrappedIn)
		}
	}
	// Custom tools keep their handling, also those that share the prefix of a built-in group.
	for _, name := range []string{"ghidra_acme", "acme_job", "verify_custom"} {
		if call := classifyPollCall("ExecuteExtraTool", extraCall(name, map[string]string{"job_id": "j1"})); call.reset || call.sig == "" {
			t.Errorf("%s: wrapped = %#v, want a poll", name, call)
		}
	}
	t.Setenv("ARTEX_ANTIPOLL_EXTRA_TOOLS", "ghidra_*")
	if call := classifyPollCall("ExecuteExtraTool", extraCall("ghidra_job", map[string]string{"job_id": "j1"})); call.reset {
		t.Error("the operator's list of extra poll tools must keep counting")
	}
}
