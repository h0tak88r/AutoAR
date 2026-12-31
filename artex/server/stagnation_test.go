package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestStagnationWarningIsDrainedInPreToolUse(t *testing.T) {
	t.Parallel()
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	e.WarnTask("7", "Endpoint GET /api repeated the same response structure 25 times (warning tier 25, archived exchange 1700000000-0001).")
	h := steerHooks{warn: func() (string, bool) { return e.drainWarn(42) }}
	blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if !blocked || !strings.HasPrefix(msg, "[Stagnation detector] ") || !strings.Contains(msg, "warning tier 25") {
		t.Fatalf("PreToolUse = blocked=%v msg=%q", blocked, msg)
	}
	if blocked, _, _ := h.PreToolUse(context.Background(), "Bash", nil); blocked {
		t.Fatal("warning drained twice")
	}
	e.detachWork(42)
	e.WarnTask("7", "late")
	if msg, ok := e.drainWarn(42); ok {
		t.Fatalf("warning queued for finished work: %q", msg)
	}
}

func TestTargetHealthWarningIsDrainedInPreToolUse(t *testing.T) {
	t.Parallel()
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	e.WarnTask("7", "[Target health] Target host app.example.test:80 returned 15 consecutive gateway/failure responses.")
	h := steerHooks{warn: func() (string, bool) { return e.drainWarn(42) }}
	blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if !blocked || !strings.HasPrefix(msg, "[Target health] ") || strings.HasPrefix(msg, "[Stagnation detector] ") {
		t.Fatalf("PreToolUse = blocked=%v msg=%q", blocked, msg)
	}
	e.detachWork(42)
}

func TestStagnationObserverWarnsAtTierAndHonorsOracleChange(t *testing.T) {
	t.Parallel()
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	m := &Manager{}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(25))
	t.Cleanup(l.stop)
	obs := traffic.Observed{
		ID: "1700000000-0001", TaskID: "7", Method: "GET",
		URL: "http://app.example.test/api", Host: "app.example.test", Template: "/api", Status: 404,
		RespHeader: http.Header{"Content-Type": []string{"application/json"}},
		RespBody:   []byte(`{"error":"not found"}`),
	}
	for i := 0; i < 25; i++ {
		l.observed(obs)
	}
	l.wait()
	var msg string
	deadline := time.Now().Add(2 * time.Second)
	for {
		if m, ok := e.drainWarn(42); ok {
			msg = m
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stagnation observer emitted no warning at tier 25")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(msg, "warning tier 25") || !strings.Contains(msg, "archived exchange 1700000000-0001") {
		t.Fatalf("warning text = %q", msg)
	}

	// A 200 response whose scalar field changes is an oracle, not stagnation.
	ok := traffic.Observed{
		ID: "1700000000-0002", TaskID: "7", Method: "GET",
		URL: "http://app.example.test/count", Host: "app.example.test", Template: "/count", Status: 200,
		RespHeader: http.Header{"Content-Type": []string{"application/json"}},
	}
	for i := 2; i <= 40; i++ {
		ok.ID = fmt.Sprintf("1700000000-%04d", i)
		ok.RespBody = []byte(fmt.Sprintf(`{"count":%d}`, i))
		l.observed(ok)
	}
	l.wait()
	if msg, ok := e.drainWarn(42); ok {
		t.Fatalf("changing 200 values raised a warning: %q", msg)
	}
}

// Goal-mode tasks have no coverage_frontier rows, so MarkFrontierStalled
// returns updated=0. The stagnation tier warning must still reach the worker.
func TestStagnationObserverWarnsInGoalModeWithoutFrontier(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("open test DB: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("goal-mode stagnation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete task %d: %v", task.ID, err)
		}
	})
	if _, err := d.Exec(`UPDATE tasks SET task_mode='goal', coverage_enabled=true WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	taskID := strconv.FormatInt(task.ID, 10)
	e := NewEngine(nil)
	e.registerWorkForTask(taskID, 42, func(error) {})
	m := &Manager{assets: d.Assets()}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(25))
	t.Cleanup(l.stop)
	obs := traffic.Observed{
		ID: "1700000000-0101", TaskID: taskID, Method: "GET",
		URL: "http://app.example.test/api", Host: "app.example.test", Template: "/api", Status: 404,
		RespHeader: http.Header{"Content-Type": []string{"application/json"}},
		RespBody:   []byte(`{"error":"not found"}`),
	}
	for i := 0; i < 25; i++ {
		l.observed(obs)
	}
	l.wait()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if msg, ok := e.drainWarn(42); ok {
			if !strings.Contains(msg, "warning tier 25") {
				t.Fatalf("warning text = %q", msg)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("goal-mode stagnation warning was silenced by updated=0")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTargetHealthObserverWarnsOnOutageAcrossRoutes(t *testing.T) {
	t.Parallel()
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	m := &Manager{}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(1000))
	t.Cleanup(l.stop)

	sample := traffic.Observed{
		ID: "1700000000-0201", TaskID: "7", Method: "GET",
		URL: "http://app.example.test:8080/login", Host: "app.example.test:8080", Template: "/login", Status: 200,
		RespHeader: http.Header{"Content-Type": []string{"text/html"}},
		RespBody:   []byte("<html>ok</html>"),
	}
	l.observed(sample)
	for i := 0; i < 15; i++ {
		s := sample
		s.ID = fmt.Sprintf("1700000000-%04d", 300+i)
		s.Status = 502
		s.Template = "/login"
		if i%2 == 1 {
			s.Template = "/dashboard"
		}
		l.observed(s)
	}
	l.wait()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if msg, ok := e.drainWarn(42); ok {
			for _, want := range []string{"[Target health]", "app.example.test:8080", "15 consecutive", "2 distinct routes"} {
				if !strings.Contains(msg, want) {
					t.Fatalf("target health warning %q missing %q", msg, want)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("target-health observer emitted no warning after outage")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTargetHealthObserverWarnsOnTransportFailures(t *testing.T) {
	t.Parallel()
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	m := &Manager{}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(1000))
	t.Cleanup(l.stop)

	healthy := traffic.Observed{
		ID: "1700000000-0401", TaskID: "7", Method: "GET",
		URL: "http://app.example.test:8080/login", Host: "app.example.test:8080", Template: "/login", Status: 200,
		RespHeader: http.Header{"Content-Type": []string{"text/html"}},
		RespBody:   []byte("<html>ok</html>"),
	}
	l.observed(healthy)
	for i := 0; i < 5; i++ {
		tr := traffic.Observed{
			ID: fmt.Sprintf("1700000000-%04d", 410+i), TaskID: "7", Method: "GET",
			URL: "http://app.example.test:8080/login", Host: "app.example.test:8080", Template: "/login",
			Status: 502, Transport: true, Source: "proxy",
		}
		l.observedTransport(tr)
	}
	l.wait()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if msg, ok := e.drainWarn(42); ok {
			for _, want := range []string{"[Target health]", "app.example.test:8080", "5 transport failures", "30s", "HTTP 502"} {
				if !strings.Contains(msg, want) {
					t.Fatalf("target health transport warning %q missing %q", msg, want)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("target-health transport observer emitted no warning")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStagnationWarningExemptsStructuredWireAndWritebackTools(t *testing.T) {
	t.Parallel()
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	e.WarnTask("7", "Endpoint POST /login repeated the same response structure 25 times (warning tier 25, archived exchange 1700000000-0001).")
	h := steerHooks{warnFor: func(name string, input []byte) (string, bool) { return e.drainWarnForTool(42, name, input) }}

	// Structured wire compilers, OOB allocation, and write-back tools must NOT be
	// blocked by a stagnation warning accumulated on Bash/curl.
	exempt := []struct {
		name  string
		input string
	}{
		{"RawHTTP", `{"desync_probe":{"carrier":{"url":"http://10.0.0.1/login","method":"POST"}}}`},
		{"RawHTTP", `{"waf_differential":{"benign_baseline":{"url":"http://10.0.0.1/","method":"GET"},"blocked_probe":{"url":"http://10.0.0.1/admin","method":"GET"}}}`},
		{"RaceHTTP", `{"requests":[{"url":"http://10.0.0.1/transfer","method":"POST"}]}`},
		{"oob_probe", `{"label":"ssti"}`},
		{"oob_check", `{}`},
		{"record_fact", `{"facts":[{"summary":"negative"}]}`},
		{"report_finding", `{"vulnclass":"sqli","name":"x","severity":"high","summary":"x"}`},
		{"traffic_search", `{"host":"10.0.0.1"}`},
		{"lease_status", `{}`},
	}
	for _, tc := range exempt {
		if blocked, msg, _ := h.PreToolUse(context.Background(), tc.name, []byte(tc.input)); blocked {
			t.Fatalf("stagnation warning must not block %s (%s), got: %q", tc.name, tc.input, msg)
		}
	}

	// Plain RawHTTP with an empty desync_probe placeholder or Bash still receives
	// the queued warning (it was preserved, not dropped).
	if blocked, msg, _ := h.PreToolUse(context.Background(), "RawHTTP", []byte(`{"desync_probe":{},"raw_wire":{"url":"http://10.0.0.1/login","raw":"GET / HTTP/1.1\r\n\r\n"}}`)); !blocked || !strings.HasPrefix(msg, "[Stagnation detector] ") {
		t.Fatalf("expected plain RawHTTP to receive preserved stagnation warning, got blocked=%v msg=%q", blocked, msg)
	}

	// Target health warnings still block structured wire probes, while allowing
	// write-back and read-only local inspection tools (including oob_check).
	e.WarnTask("7", "[Target health] Target host 10.0.0.1:80 returned 15 consecutive gateway/failure responses.")
	if blocked, msg, _ := h.PreToolUse(context.Background(), "record_fact", []byte(`{"facts":[{"summary":"target down"}]}`)); blocked {
		t.Fatalf("target health warning must not block record_fact, got: %q", msg)
	}
	if blocked, msg, _ := h.PreToolUse(context.Background(), "oob_check", []byte(`{}`)); blocked {
		t.Fatalf("target health warning must not block oob_check, got: %q", msg)
	}
	if blocked, msg, _ := h.PreToolUse(context.Background(), "RawHTTP", []byte(`{"desync_probe":{"carrier":{"url":"http://10.0.0.1/login"}}}`)); !blocked || !strings.HasPrefix(msg, "[Target health] ") {
		t.Fatalf("target health warning must still block RawHTTP desync_probe, got blocked=%v msg=%q", blocked, msg)
	}
	e.detachWork(42)
}

func TestSteerWorkDoesNotCancelWritebackAndTargetHealthEvictsStagnation(t *testing.T) {
	t.Parallel()
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	if err := e.SteerWork(42, "pivot to /admin after recording current findings"); err != nil {
		t.Fatalf("SteerWork: %v", err)
	}
	h := steerHooks{
		drain:   func() (string, bool) { return e.drainSteer(42) },
		warnFor: func(name string, input []byte) (string, bool) { return e.drainWarnForTool(42, name, input) },
	}
	for _, tool := range []string{"report_finding", "record_fact", "update_finding_report", "record_coverage", "insert_assets"} {
		if blocked, msg, _ := h.PreToolUse(context.Background(), tool, nil); blocked {
			t.Fatalf("steer_work must not cancel %s, got: %q", tool, msg)
		}
	}
	// The steer message stays queued and is delivered on the very next probe call.
	if blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", nil); !blocked || !strings.HasPrefix(msg, "[Planner real-time steering] ") {
		t.Fatalf("expected steer_work on Bash after write-back calls, got blocked=%v msg=%q", blocked, msg)
	}

	// Fill warnBox to capacity (8) with stagnation warnings, then queue a target-health warning.
	for i := 0; i < 8; i++ {
		e.WarnTask("7", fmt.Sprintf("Endpoint GET /a repeated %d times", 25+i))
	}
	e.WarnTask("7", "[Target health] Target host 10.0.0.1:80 returned 15 consecutive gateway/failure responses.")
	if blocked, msg, _ := h.PreToolUse(context.Background(), "RaceHTTP", nil); !blocked || !strings.HasPrefix(msg, "[Target health] ") {
		t.Fatalf("target-health warning evicted by full stagnation queue: blocked=%v msg=%q", blocked, msg)
	}
	e.detachWork(42)
}

// A deferred built-in tool runs through ExecuteExtraTool and is still what it
// is: recorded-traffic tools pass both warnings, protocol verifiers exempt
// stagnation (an angle pivot) while keeping target-health warnings, and MCP /
// custom tools are not unwrapped.
func TestWarningsSeeTheDeferredBuiltinTool(t *testing.T) {
	t.Parallel()
	for _, warning := range []string{"Endpoint GET /a repeated 25 times", "[Target health] Target host 10.0.0.1:80 is down."} {
		for _, tool := range []string{
			"traffic_object_flow", "traffic_blind_diff", "ingest_scan_output", "ghidra_job", "diff_identity",
			"verify_graphql", "verify_jwt_oidc", "AuthMatrix", "verify_sqli", "verify_timing", "batch_probe", "probe_body_contract", "param_mine",
		} {
			direct := warningAppliesToTool(warning, tool, []byte(`{}`))
			wrapped := warningAppliesToTool(warning, "ExecuteExtraTool", []byte(`{"tool_name":"`+tool+`","params":{}}`))
			if wrapped != direct {
				t.Errorf("%q on %s: direct %v != wrapped %v", warning, tool, direct, wrapped)
			}
			if strings.HasPrefix(tool, "traffic_") && direct {
				t.Errorf("%q on %s: expected traffic tool to bypass warning", warning, tool)
			}
			if strings.HasPrefix(warning, "[Target health]") && !strings.HasPrefix(tool, "traffic_") && !wrapped {
				t.Errorf("%q on %s: expected target-health warning to apply", warning, tool)
			}
		}
		// Only the built-in tools are looked through, whatever the inner name says.
		for _, tool := range []string{"mcp__srv__traffic_list", "mcp__srv__verify_graphql", "traffic_custom", "verify_custom", "record_fact"} {
			if !warningAppliesToTool(warning, "ExecuteExtraTool", []byte(`{"tool_name":"`+tool+`","params":{}}`)) {
				t.Errorf("%q does not reach a wrapped %s", warning, tool)
			}
		}
	}
}

func TestStagnationAllowlistExcludesNonNetworkAndCoordinationTools(t *testing.T) {
	t.Parallel()
	const warning = "Endpoint GET /api repeated the same status class and response structure 25 times in a row (warning tier 25, archived exchange 1700000000-0001)."

	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	defer e.detachWork(42)
	if err := e.WarnWork(42, warning); err != nil {
		t.Fatalf("WarnWork: %v", err)
	}
	h := steerHooks{warnFor: func(name string, input []byte) (string, bool) { return e.drainWarnForTool(42, name, input) }}

	// Coordination, local, file, write-back, inspection, OOB, and pivot tools must
	// never be blocked by a stagnation warning, nor consume it from the queue.
	neverBlocked := []string{
		"task_brief", "sleep", "ask_operator", "TodoWrite", "knowledge_lookup",
		"cve_lookup", "save_task_credential", "list_task_credentials", "path_access",
		"network_access", "record_fact", "report_finding", "update_finding_report",
		"record_coverage", "insert_assets", "node_detail", "lease_status",
		"wait_for_lease", "SearchExtraTools", "oob_check", "oob_probe", "dnslog",
		"web_search", "Skill", "browser_sessions", "AskUserQuestion", "Compress",
		"TaskOutput", "TaskStop", "TaskList", "shell_read", "shell_list", "shell_close",
		"Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep",
		"traffic_search", "traffic_get", "traffic_object_flow", "diff_identity",
		"list_findings", "list_assets", "get_worker_trace", "search_all_worker_traces",
		"code_symbols", "code_taint_slice", "git_diff_surface",
		"ingest_scan_output", "ingest_openapi_surface", "ghidra_status", "ghidra_job",
		"RaceHTTP", "AuthMatrix", "verify_sqli", "verify_timing", "verify_graphql", "verify_jwt_oidc",
		"future_local_coordination_tool",
	}
	for _, tool := range neverBlocked {
		if blocked, msg, _ := h.PreToolUse(context.Background(), tool, []byte(`{}`)); blocked {
			t.Fatalf("stagnation warning blocked non-probing tool %s: %q", tool, msg)
		}
	}

	// Among all WorkerTools and traffic host tools, only py_exec probes targets.
	for _, tool := range agent.NewToolSet(nil, "").WorkerTools() {
		got := warningAppliesToTool(warning, tool.Name(), []byte(`{}`))
		want := tool.Name() == "py_exec"
		if got != want {
			t.Errorf("warningAppliesToTool(stagnation, %q) = %v, want %v", tool.Name(), got, want)
		}
	}
	for _, tool := range traffic.SeedToolMetas() {
		if warningAppliesToTool(warning, tool.Name(), []byte(`{}`)) {
			t.Errorf("traffic tool %q should not be intercepted by stagnation", tool.Name())
		}
	}

	// The warning stayed queued across every local/coordination call and fires on
	// the next target-probing tool call.
	if blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{"command":"curl http://10.0.0.1/api"}`)); !blocked || !strings.HasPrefix(msg, "[Stagnation detector] ") {
		t.Fatalf("expected Bash to drain preserved stagnation warning, got blocked=%v msg=%q", blocked, msg)
	}

	// Verify the positive allowlist covers all target-probing tools.
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"Bash", `{"command":"curl http://10.0.0.1/api"}`},
		{"WebFetch", `{"url":"http://10.0.0.1/api"}`},
		{"py_exec", `{"code":"print(1)"}`},
		{"RawHTTP", `{"raw_wire":{"url":"http://10.0.0.1/api","raw":"GET / HTTP/1.1\r\n\r\n"}}`},
		{"batch_probe", `{}`},
		{"probe_body_contract", `{}`},
		{"param_mine", `{}`},
		{"shell_open", `{"command":"bash"}`},
		{"shell_send", `{"text":"curl http://10.0.0.1"}`},
		{"Monitor", `{"command":"curl http://10.0.0.1"}`},
		{"mcp__browser__browser_navigate", `{"url":"http://10.0.0.1"}`},
		{"browser_navigate", `{"url":"http://10.0.0.1"}`},
		{"SharedBrowserClick", `{}`},
		{"ExecuteExtraTool", `{"tool_name":"mcp__srv__scan","params":{}}`},
	} {
		if !warningAppliesToTool(warning, tc.name, []byte(tc.input)) {
			t.Errorf("expected stagnation warning to apply to %s (%s)", tc.name, tc.input)
		}
	}
}

func TestStagnationObserverIgnoresStaticAssets(t *testing.T) {
	t.Parallel()
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	defer e.detachWork(42)
	m := &Manager{}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(25))
	t.Cleanup(l.stop)

	for i := 0; i < 30; i++ {
		l.observed(traffic.Observed{
			ID: fmt.Sprintf("1700000000-%04d", i+1), TaskID: "7", IntentID: 42, Method: "GET",
			URL: "http://app.example.test/assets/app.js", Host: "app.example.test", Template: "/assets/app.js", Status: 200,
			RespHeader: http.Header{"Content-Type": []string{"application/javascript; charset=utf-8"}},
			RespBody:   []byte("console.log('static');"),
		})
	}
	l.wait()
	if msg, ok := e.drainWarn(42); ok {
		t.Fatalf("static asset responses raised a stagnation warning: %q", msg)
	}
}
