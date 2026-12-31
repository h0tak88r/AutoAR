package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestRuntimeEgressDoesNotInterpretScriptData(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	ctx := WithRuntimeEgress(g.ctx())
	for _, command := range []string{
		`printf '%s' 'https://nonexistent.invalid/path'`,
		"cat <<'EOF'\nhttps://example.invalid\n198.51.100.7\nEOF",
		`grep '198.51.100.7' logfile`,
		`curl "https://${DESTINATION}/"`,
	} {
		input, _ := json.Marshal(map[string]string{"command": command})
		requests, result := g.ic.CheckTargets(ctx, g.scope, "Bash", input)
		if result.Code != "" || len(requests) != 0 {
			t.Fatalf("script data gated: %s %+v %+v", command, requests, result)
		}
	}
	pyExec := `{"code":"print('https://unknown.invalid')"}`
	for tool, input := range map[string]string{"py_exec": pyExec, "ExecuteExtraTool": `{"tool_name":"py_exec","params":` + pyExec + `}`} {
		if requests, result := g.ic.CheckTargets(ctx, g.scope, tool, []byte(input)); result.Code != "" || len(requests) != 0 {
			t.Fatalf("%s: script data gated: %+v %+v", tool, requests, result)
		}
		if requests, result := g.ic.CheckTargets(g.ctx(), g.scope, tool, []byte(input)); result.Code != "" || len(requests) != 1 {
			t.Fatalf("%s outside the sandbox: %+v %+v, want the target requested", tool, requests, result)
		}
	}
	if result := GateRenderedCommand(ctx, "local_python", "print('https://unknown.invalid')"); result.Code != "" {
		t.Fatalf("rendered script data gated: %+v", result)
	}
	if g.res.total() != 0 {
		t.Fatal("script triggered DNS")
	}
	// Unmanaged remote tools and real native URLs retain their gate.
	for _, tool := range []string{"remote_tool", "WebFetch", "local_python"} {
		requests, result := g.ic.CheckTargets(ctx, g.scope, tool, []byte(`{"url":"https://unknown.invalid"}`))
		if result.Code != "" || len(requests) != 1 || requests[0].Reason != "no_pin" {
			t.Fatalf("unmanaged %s bypassed: %+v", tool, result)
		}
	}
}

func TestScriptCannotOptIntoRuntimeEgress(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	requests, result := g.ic.CheckTargets(t.Context(), g.scope, "Bash", []byte(`{"command":"echo https://unknown.invalid","runtime_egress":true}`))
	if result.Code != "" || len(requests) != 1 || requests[0].Reason != "no_pin" {
		t.Fatalf("model enabled bypass: %+v", result)
	}
}

func TestRuntimeEgressRetainsBlockRulesAndReadFailures(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	ctx := WithRuntimeEgress(g.ctx())
	input := []byte(`{"command":"echo https://app.example.com/admin"}`)
	for _, rule := range []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_domain", Pattern: "app.example.com"},
		{Enabled: true, Kind: "exact_url", Pattern: "https://app.example.com/admin"},
		{Enabled: true, Kind: "fuzzy_url", Pattern: "/admin"},
	} {
		g.store.rules = []db.AssetInterceptRule{rule}
		_, res := g.ic.CheckTargets(ctx, g.scope, "Bash", input)
		if res.Code != TargetRuleBlocked {
			t.Fatalf("lost rule %+v: %+v", rule, res)
		}
		if res := GateRenderedCommand(ctx, "local_python", "echo https://app.example.com/admin"); res.Code != TargetRuleBlocked {
			t.Fatalf("rendered command lost rule: %+v", res)
		}
	}
	g.store.rules = nil
	g.store.fail["BlockRules"] = errors.New("store offline")
	_, res := g.ic.CheckTargets(ctx, g.scope, "Bash", input)
	if res.Code != TargetGateUnavailable {
		t.Fatalf("read failure bypass: %+v", res)
	}
	if res := GateRenderedCommand(ctx, "local_python", "echo https://app.example.com/admin"); res.Code != TargetGateUnavailable {
		t.Fatal(res)
	}
	delete(g.store.fail, "BlockRules")
	if res := GateRenderedCommand(ctx, "local_python", "echo https://unknown.invalid"); res.Code != "" {
		t.Fatal(res)
	}
	// A newly enabled rule on the same context restores scanning immediately.
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "unknown.invalid"}}
	if res := GateRenderedCommand(ctx, "local_python", "echo https://unknown.invalid"); res.Code != TargetRuleBlocked {
		t.Fatal(res)
	}
}

func TestRuntimeEgressTaskAllowRulesAndReadFailures(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	ctx := WithRuntimeEgress(g.ctx())
	input := []byte(`{"command":"curl http://198.51.100.7/"}`)
	g.store.allows = []db.AssetInterceptRule{{Enabled: true, Action: "allow", Kind: "exact_ip", Pattern: "198.51.100.7"}}
	requests, res := g.ic.CheckTargets(ctx, g.scope, "Bash", input)
	if res.Code != "" || len(requests) != 1 || requests[0].Reason != "no_pin" {
		t.Fatalf("allow replaced a pin: %+v %+v", requests, res)
	}
	g.store.allows[0].Enabled = false
	requests, res = g.ic.CheckTargets(ctx, g.scope, "Bash", input)
	if res.Code != "" || len(requests) != 0 {
		t.Fatalf("disabled allow kept scan: %+v %+v", requests, res)
	}
	g.store.fail["TaskAllowRules"] = errors.New("store offline")
	_, res = g.ic.CheckTargets(ctx, g.scope, "Bash", input)
	if res.Code != TargetGateUnavailable {
		t.Fatal(res)
	}
	if res := GateRenderedCommand(ctx, "local_python", "print('http://198.51.100.7/')"); res.Code != TargetGateUnavailable {
		t.Fatal(res)
	}
}

func TestRuntimeEgressConversationUsesClassicScan(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	g.scope.TaskID, g.scope.ConversationID = "", 7
	ctx := WithRuntimeEgress(g.ctx())
	if requests, res := g.ic.CheckTargets(ctx, g.scope, "Bash", []byte(`{"command":"echo hi"}`)); res.Code != "" || len(requests) != 0 {
		t.Fatalf("local conversation command: %+v %+v", requests, res)
	}
	if res := GateRenderedCommand(ctx, "local_python", "print('hi')"); res.Code != "" {
		t.Fatal(res)
	}
	requests, res := g.ic.CheckTargets(ctx, g.scope, "Bash", []byte(`{"command":"curl http://198.51.100.7/"}`))
	if res.Code != "" || len(requests) != 1 || requests[0].Reason != "no_pin" {
		t.Fatalf("conversation skipped target scan: %+v %+v", requests, res)
	}
}

// A sandboxed call of a task may name that task's own egress proxy on its
// proxy ports without an approval; the real target is still gated.
func TestRuntimeEgressExemptsOwnProxyPorts(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	sandboxed := WithRuntimeEgress(g.ctx())
	// An enabled rule keeps the target scan on for sandboxed Bash.
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}
	check := func(ctx context.Context, command string) ([]TargetRequest, TargetResult) {
		input, _ := json.Marshal(map[string]string{"command": command})
		return g.ic.CheckTargets(ctx, g.scope, "Bash", input)
	}
	for _, command := range []string{
		`curl -x http://artex-egress-7:3128 https://app.example.com/`,
		`ALL_PROXY=socks5h://ARTEX-EGRESS-7:1080 curl https://app.example.com/`,
		`exec 3<>/dev/tcp/artex-egress-7/3128; curl https://app.example.com/`,
	} {
		reqs, res := check(sandboxed, command)
		if res.Code != "" || len(reqs) != 1 || reqs[0].Host != "app.example.com" {
			t.Fatalf("%s: requests=%+v result=%+v, want only app.example.com", command, reqs, res)
		}
	}
	if reqs, res := check(sandboxed, `bash -c 'cat < /dev/null > /dev/tcp/artex-egress-7/3128'`); res.Code != "" || len(reqs) != 0 {
		t.Fatalf("proxy-only command: requests=%+v result=%+v, want a pass", reqs, res)
	}
	if !strings.Contains(strings.Join(g.store.outcomes(), " "), "allowed/exempt") {
		t.Fatalf("rows = %v, want the exempt pass logged", g.store.outcomes())
	}
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		command string
		port    int
		host    string
	}{
		{"another task's proxy", sandboxed, `curl -x http://artex-egress-8:3128 https://app.example.com/`, 3128, "artex-egress-8"},
		{"another port", sandboxed, `curl http://artex-egress-7:8080/`, 8080, "artex-egress-7"},
		{"unsandboxed call", g.ctx(), `curl -x http://artex-egress-7:3128 https://app.example.com/`, 3128, "artex-egress-7"},
	} {
		reqs, res := check(tc.ctx, tc.command)
		if res.Code != "" || !hasRequest(reqs, TargetRequest{Host: tc.host, Port: tc.port}) {
			t.Fatalf("%s: requests=%+v result=%+v, want %s:%d requested", tc.name, reqs, res, tc.host, tc.port)
		}
	}
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "artex-egress-7"}}
	if _, res := check(sandboxed, `curl -x http://artex-egress-7:3128 https://app.example.com/`); res.Code != TargetRuleBlocked {
		t.Fatalf("block rule on the proxy: %+v, want %s", res, TargetRuleBlocked)
	}
	if res := GateRenderedCommand(sandboxed, "probe", `curl -x http://artex-egress-7:3128 https://app.example.com/`); res.Code != TargetRuleBlocked {
		t.Fatalf("rendered command, block rule on the proxy: %+v, want %s", res, TargetRuleBlocked)
	}
}

// Only a command the sandbox worker runs may name the task's own egress proxy
// without an approval: a connection ARTEX opens itself, a direct hop, or another
// tool's pre-check on the same task context still needs one.
func TestRuntimeEgressOwnProxyNotExemptOutsideWorkerCommands(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	sandboxed := WithRuntimeEgress(g.ctx())
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}
	proxy := Target{Kind: TargetDomain, Host: "artex-egress-7", Port: 3128}

	// As dialTarget builds it; TestRuntimeEgressOwnProxyDialOpensRequest dials.
	c := &targetCheck{i: g.ic, ctx: sandboxed, scope: g.scope, tool: "WebFetch", fresh: true, direct: true}
	reqs, res := c.run([]Target{proxy})
	if res.Code != "" || !hasRequest(reqs, TargetRequest{Host: proxy.Host, Port: proxy.Port}) {
		t.Fatalf("direct connection: requests=%+v result=%+v, want %s requested", reqs, res, proxy)
	}
	reqs, res = g.ic.CheckTargets(WithDirectHop(sandboxed), g.scope, "probe", []byte(`{"url":"http://artex-egress-7:3128/"}`))
	if res.Code != "" || !hasRequest(reqs, TargetRequest{Host: proxy.Host, Port: proxy.Port}) {
		t.Fatalf("direct hop: requests=%+v result=%+v, want %s requested", reqs, res, proxy)
	}
	reqs, res = g.ic.CheckTargets(sandboxed, g.scope, "WebFetch", []byte(`{"url":"http://artex-egress-7:3128/"}`))
	if res.Code != "" || !hasRequest(reqs, TargetRequest{Host: proxy.Host, Port: proxy.Port}) {
		t.Fatalf("WebFetch pre-check: requests=%+v result=%+v, want %s requested", reqs, res, proxy)
	}
}

func TestRuntimeEgressOwnProxyDialOpensRequest(t *testing.T) {
	d := targetTestDB(t)
	ic, res, rec := pgDialGate(t, d)
	scope := taskScope(t, d, ic, time.Minute)
	ctx := WithRuntimeEgress(WithTargetScope(context.Background(), scope))
	proxy := sandbox.ProxyName(scope.TaskID)
	res.set(proxy, "172.29.0.2")

	_, err := PinnedDialer("WebFetch", true)(ctx, "tcp", proxy+":3128")
	if code, ok := IsTargetBlocked(err); !ok || code != TargetApprovalPending {
		t.Fatalf("panel dial of the task's proxy: %v, want %s", err, TargetApprovalPending)
	}
	if got := rec.calls(); len(got) != 0 {
		t.Fatalf("dialed %v, want nothing", got)
	}
	if open := openRows(t, d, scope); len(open) != 1 {
		t.Fatalf("%d open rows, want the request of the dial", len(open))
	}
}

// The interactive shell and rendered command handlers run in the worker too,
// so they get the same exemption as Bash.
func TestRuntimeEgressExemptsOwnProxyForShellAndRenderedCommands(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	sandboxed := WithRuntimeEgress(g.ctx())
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}
	shellOpen := `{"command":"curl -x http://artex-egress-7:3128 https://app.example.com/"}`
	pyExec := `{"code":"requests.get('https://app.example.com/', proxies={'https': 'http://artex-egress-7:3128'})"}`
	for _, tc := range []struct {
		tool  string
		input string
	}{
		{"shell_open", shellOpen},
		{"shell_send", `{"text":"ALL_PROXY=socks5h://artex-egress-7:1080 curl https://app.example.com/"}`},
		{"ExecuteExtraTool", `{"tool_name":"shell_open","params":` + shellOpen + `}`},
		{"py_exec", pyExec},
		{"ExecuteExtraTool", `{"tool_name":"py_exec","params":` + pyExec + `}`},
	} {
		reqs, res := g.ic.CheckTargets(sandboxed, g.scope, tc.tool, []byte(tc.input))
		if res.Code != "" || len(reqs) != 1 || reqs[0].Host != "app.example.com" {
			t.Fatalf("%s: requests=%+v result=%+v, want only app.example.com", tc.tool, reqs, res)
		}
	}
	if reqs, res := g.ic.CheckTargets(g.ctx(), g.scope, "shell_open", []byte(shellOpen)); res.Code != "" || !hasRequest(reqs, TargetRequest{Host: "artex-egress-7", Port: 3128}) {
		t.Fatalf("unsandboxed shell_open: requests=%+v result=%+v, want the proxy requested", reqs, res)
	}
	if res := GateRenderedCommand(sandboxed, "probe", `bash -c 'cat </dev/null >/dev/tcp/artex-egress-7/3128'`); res.Code != "" {
		t.Fatalf("rendered command naming only the proxy: %+v, want a pass", res)
	}
}

func TestParseADBEndpointsValidation(t *testing.T) {
	t.Parallel()
	got := ParseADBEndpoints("192.168.1.50:5555, tcp:127.0.0.1:5037  tcp://[::1]:5555\nAndroid-Emu.Local:5555 192.168.1.50:5555")
	want := []string{"192.168.1.50:5555", "127.0.0.1:5037", "::1:5555", "android-emu.local:5555"}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseADBEndpoints = %v, want %v", got, want)
	}
	// Bare hosts without port, invalid ports, CIDRs, URLs with paths/userinfo,
	// metadata, link-local, unspecified, 0.0.0.0/8, and multicast are refused.
	for _, bad := range []string{
		"",
		"192.168.1.50",
		"android-emu.local",
		"192.168.1.50:0",
		"192.168.1.50:70000",
		"10.0.0.0/24",
		"10.0.0.0/24:5555",
		"http://192.168.1.50:5555/path",
		"user@192.168.1.50:5555",
		"169.254.169.254:5555",
		"[fd00:ec2::254]:5555",
		"100.100.100.200:5555",
		"[fe80::1]:5555",
		"0.0.0.0:5555",
		"0.1.2.3:5555",
		"[::]:5555",
		"224.0.0.1:5555",
		"[ff02::1]:5555",
		"*.example.com:5555",
	} {
		if got := ParseADBEndpoints(bad); len(got) != 0 {
			t.Errorf("ParseADBEndpoints(%q) = %v, want empty", bad, got)
		}
	}
}

// Configured ADB device endpoints are platform exemptions for worker commands
// only: they never exempt a different IP or port, never exempt direct panel
// connections or non-worker tools, never bypass asset block rules, and are
// never exposed in global DerivedExemptions or written to task_scope.
func TestWorkerCommandExemptsConfiguredADBEndpoints(t *testing.T) {
	t.Setenv(ADBEndpointsEnv, "192.168.1.50:5555,tcp:127.0.0.1:5037")
	g := newGate(t)
	g.ic.SetWorkerCommandExemptions(ADBEndpointsFromEnv)
	// Keep the target scan active even when WithRuntimeEgress is set.
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}

	if derived := g.ic.DerivedExemptions(); len(derived) != 0 {
		t.Fatalf("DerivedExemptions = %+v, want empty (ADB exemptions are worker-command-only)", derived)
	}

	check := func(ctx context.Context, tool, input string) ([]TargetRequest, TargetResult) {
		return g.ic.CheckTargets(ctx, g.scope, tool, []byte(input))
	}
	checkBash := func(ctx context.Context, command string) ([]TargetRequest, TargetResult) {
		input, _ := json.Marshal(map[string]string{"command": command})
		return g.ic.CheckTargets(ctx, g.scope, "Bash", input)
	}

	for _, ctx := range []context.Context{g.ctx(), WithRuntimeEgress(g.ctx())} {
		for _, command := range []string{
			`adb -s 192.168.1.50:5555 shell pm list packages`,
			`adb connect 192.168.1.50:5555`,
			`ADB_SERVER_SOCKET=tcp:127.0.0.1:5037 adb -s 192.168.1.50:5555 shell am start -d myapp://callback`,
			`adb -s 192.168.1.50:5555 shell content query --uri content://com.app.provider/users`,
			`adb -s 192.168.1.50:5555 shell pm path package:com.example.app`,
			`adb -s 192.168.1.50:5555 shell am start -d 'intent://action#Intent;package=com.example.app;scheme=myapp;end'`,
		} {
			reqs, res := checkBash(ctx, command)
			if res.Code != "" || len(reqs) != 0 {
				t.Fatalf("%s: requests=%+v result=%+v, want exempt pass", command, reqs, res)
			}
		}
		// Real target alongside ADB device is still gated.
		reqs, res := checkBash(ctx, `adb -s 192.168.1.50:5555 shell curl https://app.example.com/`)
		if res.Code != "" || len(reqs) != 1 || reqs[0].Host != "app.example.com" || reqs[0].Port != 443 {
			t.Fatalf("adb + https: requests=%+v result=%+v, want only app.example.com:443", reqs, res)
		}
		// Interactive shell and rendered commands share the worker-command exemption.
		for _, tc := range []struct {
			tool  string
			input string
		}{
			{"shell_open", `{"command":"adb -s 192.168.1.50:5555 shell id"}`},
			{"shell_send", `{"text":"adb connect 192.168.1.50:5555\n"}`},
			{"py_exec", `{"code":"subprocess.run(['adb', 'connect', '192.168.1.50:5555'])"}`},
			{"ExecuteExtraTool", `{"tool_name":"shell_open","params":{"command":"adb -s 192.168.1.50:5555 shell id"}}`},
		} {
			reqs, res := check(ctx, tc.tool, tc.input)
			if res.Code != "" || len(reqs) != 0 {
				t.Fatalf("%s: requests=%+v result=%+v, want exempt pass", tc.tool, reqs, res)
			}
		}
		if res := GateRenderedCommand(ctx, "adb_probe", `adb -s 192.168.1.50:5555 shell id`); res.Code != "" {
			t.Fatalf("GateRenderedCommand: %+v, want exempt pass", res)
		}
	}

	if !strings.Contains(strings.Join(g.store.outcomes(), " "), "allowed/exempt") {
		t.Fatalf("rows = %v, want exempt pass logged", g.store.outcomes())
	}

	// Context-attached worker exemptions work without env/callback.
	gCtxOnly := newGate(t)
	gCtxOnly.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}
	ctxExempt := WithWorkerCommandExemptions(gCtxOnly.ctx(), "10.0.2.15:5555")
	if reqs, res := gCtxOnly.ic.CheckTargets(ctxExempt, gCtxOnly.scope, "Bash", []byte(`{"command":"adb -s 10.0.2.15:5555 shell id"}`)); res.Code != "" || len(reqs) != 0 {
		t.Fatalf("ctx worker exemption: requests=%+v result=%+v, want pass", reqs, res)
	}
	if reqs, res := gCtxOnly.ic.CheckTargets(gCtxOnly.ctx(), gCtxOnly.scope, "Bash", []byte(`{"command":"adb -s 10.0.2.15:5555 shell id","worker_exempt":["10.0.2.15:5555"]}`)); res.Code != "" || !hasRequest(reqs, TargetRequest{Host: "10.0.2.15", Port: 5555}) {
		t.Fatalf("untrusted JSON opted into worker exemption: requests=%+v result=%+v", reqs, res)
	}

	// Different IP, different port, or bare IP without port are NOT exempted.
	for _, tc := range []struct {
		name    string
		command string
		host    string
		port    int
	}{
		{"different IP", `adb -s 192.168.1.51:5555 shell id`, "192.168.1.51", 5555},
		{"different port", `curl http://192.168.1.50:8080/`, "192.168.1.50", 8080},
		{"bare IP without port", `ping -c1 192.168.1.50`, "192.168.1.50", 0},
	} {
		reqs, res := checkBash(g.ctx(), tc.command)
		if res.Code != "" || !hasRequest(reqs, TargetRequest{Host: tc.host, Port: tc.port}) {
			t.Fatalf("%s: requests=%+v result=%+v, want %s:%d requested", tc.name, reqs, res, tc.host, tc.port)
		}
	}

	// Direct panel connections, direct hops, WebFetch, GateRenderedURL, and
	// non-worker tools MUST NOT receive the ADB worker-command exemption.
	adbTarget := Target{Kind: TargetIP, Host: "192.168.1.50", Port: 5555}
	directCheck := &targetCheck{i: g.ic, ctx: g.ctx(), scope: g.scope, tool: "WebFetch", fresh: true, direct: true}
	if reqs, res := directCheck.run([]Target{adbTarget}); res.Code != "" || !hasRequest(reqs, TargetRequest{Host: adbTarget.Host, Port: adbTarget.Port}) {
		t.Fatalf("direct connection: requests=%+v result=%+v, want %s requested", reqs, res, adbTarget)
	}
	if reqs, res := g.ic.CheckTargets(WithDirectHop(g.ctx()), g.scope, "Bash", []byte(`{"command":"adb -s 192.168.1.50:5555 shell id"}`)); res.Code != "" || !hasRequest(reqs, TargetRequest{Host: adbTarget.Host, Port: adbTarget.Port}) {
		t.Fatalf("direct hop: requests=%+v result=%+v, want %s requested", reqs, res, adbTarget)
	}
	for _, tc := range []struct {
		tool  string
		input string
	}{
		{"WebFetch", `{"url":"http://192.168.1.50:5555/"}`},
		{"mcp__http__request", `{"url":"http://192.168.1.50:5555/"}`},
	} {
		reqs, res := check(g.ctx(), tc.tool, tc.input)
		if res.Code != "" || !hasRequest(reqs, TargetRequest{Host: adbTarget.Host, Port: adbTarget.Port}) {
			t.Fatalf("%s: requests=%+v result=%+v, want %s requested", tc.tool, reqs, res, adbTarget)
		}
	}

	// Explicit block rules still take precedence over ADB worker exemptions.
	for _, rule := range []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_ip", Pattern: "192.168.1.50"},
		{Enabled: true, Kind: "cidr", Pattern: "192.168.1.0/24"},
	} {
		g.store.rules = []db.AssetInterceptRule{rule}
		if _, res := checkBash(g.ctx(), `adb -s 192.168.1.50:5555 shell id`); res.Code != TargetRuleBlocked {
			t.Fatalf("block rule %+v bypassed in CheckTargets: %+v", rule, res)
		}
		if res := GateRenderedCommand(g.ctx(), "adb_probe", `adb -s 192.168.1.50:5555 shell id`); res.Code != TargetRuleBlocked {
			t.Fatalf("block rule %+v bypassed in GateRenderedCommand: %+v", rule, res)
		}
	}

	// When ARTEX_ADB_ENDPOINTS is unset, adb -s IP:port is gated normally.
	g.store.rules = nil
	t.Setenv(ADBEndpointsEnv, "")
	if reqs, res := checkBash(g.ctx(), `adb -s 192.168.1.50:5555 shell id`); res.Code != "" || !hasRequest(reqs, TargetRequest{Host: "192.168.1.50", Port: 5555}) {
		t.Fatalf("unconfigured ADB endpoint: requests=%+v result=%+v, want 192.168.1.50:5555 requested", reqs, res)
	}
}

func TestADBEndpointDirectPanelDialOpensRequest(t *testing.T) {
	t.Setenv(ADBEndpointsEnv, "192.168.1.50:5555")
	d := targetTestDB(t)
	ic, _, rec := pgDialGate(t, d)
	ic.SetWorkerCommandExemptions(ADBEndpointsFromEnv)
	scope := taskScope(t, d, ic, time.Minute)
	ctx := WithTargetScope(context.Background(), scope)

	// Worker command passes and writes zero rows to task_scope.
	if reqs, res := ic.CheckTargets(ctx, scope, "Bash", []byte(`{"command":"adb -s 192.168.1.50:5555 shell id"}`)); res.Code != "" || len(reqs) != 0 {
		t.Fatalf("worker command ADB call: requests=%+v result=%+v, want pass", reqs, res)
	}
	ref, err := scope.ref()
	if err != nil {
		t.Fatal(err)
	}
	if grants, err := d.TaskEgressGrants(ref.TaskID); err != nil || len(grants) != 0 {
		t.Fatalf("task_scope grants = %+v, %v; want none (ADB exemption must never write to task_scope)", grants, err)
	}

	// Direct panel dial to the exact same IP:port MUST still open an approval request.
	_, err = PinnedDialer("WebFetch", true)(ctx, "tcp", "192.168.1.50:5555")
	if code, ok := IsTargetBlocked(err); !ok || code != TargetApprovalPending {
		t.Fatalf("panel dial of configured ADB endpoint: %v, want %s", err, TargetApprovalPending)
	}
	if got := rec.calls(); len(got) != 0 {
		t.Fatalf("dialed %v, want nothing", got)
	}
	if open := openRows(t, d, scope); len(open) != 1 {
		t.Fatalf("%d open rows, want 1 for panel dial", len(open))
	}
}

func TestIntentURLBlockRulesEnforced(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	for _, tc := range []struct {
		name string
		rule db.AssetInterceptRule
		cmd  string
	}{
		{
			name: "intent https exact_url block",
			rule: db.AssetInterceptRule{Enabled: true, Kind: "exact_url", Pattern: "https://evil.example/admin"},
			cmd:  `adb shell am start -d 'intent://evil.example/admin#Intent;scheme=https;end'`,
		},
		{
			name: "intent https fuzzy_url block",
			rule: db.AssetInterceptRule{Enabled: true, Kind: "fuzzy_url", Pattern: "/admin"},
			cmd:  `adb shell am start -d 'intent://evil.example/admin#Intent;scheme=https;end'`,
		},
		{
			name: "intent encoded fallback exact_url block",
			rule: db.AssetInterceptRule{Enabled: true, Kind: "exact_url", Pattern: "https://evil.example/admin"},
			cmd:  `adb shell am start -d 'intent://foo#Intent;scheme=myapp;S.browser_fallback_url=https%3A%2F%2Fevil.example%2Fadmin;end'`,
		},
		{
			name: "intent unencoded fallback exact_domain block",
			rule: db.AssetInterceptRule{Enabled: true, Kind: "exact_domain", Pattern: "evil.example"},
			cmd:  `adb shell am start -d 'intent://foo#Intent;scheme=myapp;S.browser_fallback_url=https://evil.example/login;end'`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.store.rules = []db.AssetInterceptRule{tc.rule}
			input, _ := json.Marshal(map[string]string{"command": tc.cmd})
			if _, res := g.ic.CheckTargets(g.ctx(), g.scope, "Bash", input); res.Code != TargetRuleBlocked {
				t.Fatalf("CheckTargets = %+v, want %s", res, TargetRuleBlocked)
			}
		})
	}
}

// ownProxyAddrs stands in for the agent's record of the address the runner
// last reported for each task's proxy.
func ownProxyAddrs(addrs map[int64]string) func(int64) []string {
	return func(taskID int64) []string {
		if a, ok := addrs[taskID]; ok {
			return []string{a}
		}
		return nil
	}
}

// The worker may reach its proxy by the reported address instead of the name;
// on Kubernetes its proxy variables carry only the address. A worker command
// naming that address on the proxy ports needs no approval either.
func TestRuntimeEgressExemptsOwnProxyAddress(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	lookup := ownProxyAddrs(map[int64]string{7: "172.29.0.2", 8: "172.29.0.9"})
	sandboxed := WithOwnProxyHosts(WithRuntimeEgress(g.ctx()), lookup)
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}
	bash := func(command string) string {
		input, _ := json.Marshal(map[string]string{"command": command})
		return string(input)
	}
	shellOpen := bash(`curl -x http://172.29.0.2:3128 https://app.example.com/`)
	for _, tc := range []struct {
		tool  string
		input string
	}{
		{"Bash", bash(`curl -x http://172.29.0.2:3128 https://app.example.com/`)},
		{"Bash", bash(`ALL_PROXY=socks5h://172.29.0.2:1080 curl https://app.example.com/`)},
		{"shell_open", shellOpen},
		{"shell_send", `{"text":"ALL_PROXY=socks5h://172.29.0.2:1080 curl https://app.example.com/"}`},
		{"ExecuteExtraTool", `{"tool_name":"shell_open","params":` + shellOpen + `}`},
	} {
		reqs, res := g.ic.CheckTargets(sandboxed, g.scope, tc.tool, []byte(tc.input))
		if res.Code != "" || len(reqs) != 1 || reqs[0].Host != "app.example.com" {
			t.Fatalf("%s %s: requests=%+v result=%+v, want only app.example.com", tc.tool, tc.input, reqs, res)
		}
	}
	if reqs, res := g.ic.CheckTargets(sandboxed, g.scope, "Bash", []byte(bash(`bash -c 'cat < /dev/null > /dev/tcp/172.29.0.2/1080'`))); res.Code != "" || len(reqs) != 0 {
		t.Fatalf("address-only command: requests=%+v result=%+v, want a pass", reqs, res)
	}
	if res := GateRenderedCommand(sandboxed, "probe", `bash -c 'cat </dev/null >/dev/tcp/172.29.0.2/3128'`); res.Code != "" {
		t.Fatalf("rendered command naming only the address: %+v, want a pass", res)
	}
	if !strings.Contains(strings.Join(g.store.outcomes(), " "), "allowed/exempt") {
		t.Fatalf("rows = %v, want the exempt pass logged", g.store.outcomes())
	}

	for _, tc := range []struct {
		name  string
		ctx   context.Context
		tool  string
		input string
		host  string
		port  int
	}{
		{"another port", sandboxed, "Bash", bash(`curl http://172.29.0.2:8080/`), "172.29.0.2", 8080},
		{"no port", sandboxed, "Bash", bash(`ALL_PROXY=socks5h://172.29.0.2 curl https://app.example.com/`), "172.29.0.2", 0},
		{"another task's address", sandboxed, "Bash", bash(`curl -x http://172.29.0.9:3128 https://app.example.com/`), "172.29.0.9", 3128},
		{"unsandboxed Bash", WithOwnProxyHosts(g.ctx(), lookup), "Bash", bash(`curl -x http://172.29.0.2:3128 https://app.example.com/`), "172.29.0.2", 3128},
		{"unsandboxed shell_open", WithOwnProxyHosts(g.ctx(), lookup), "shell_open", shellOpen, "172.29.0.2", 3128},
	} {
		reqs, res := g.ic.CheckTargets(tc.ctx, g.scope, tc.tool, []byte(tc.input))
		if res.Code != "" || !hasRequest(reqs, TargetRequest{Host: tc.host, Port: tc.port}) {
			t.Fatalf("%s: requests=%+v result=%+v, want %s:%d requested", tc.name, reqs, res, tc.host, tc.port)
		}
	}

	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_ip", Pattern: "172.29.0.2"}}
	for _, tool := range []string{"Bash", "shell_open"} {
		if _, res := g.ic.CheckTargets(sandboxed, g.scope, tool, []byte(shellOpen)); res.Code != TargetRuleBlocked {
			t.Fatalf("%s, block rule on the address: %+v, want %s", tool, res, TargetRuleBlocked)
		}
	}
	if res := GateRenderedCommand(sandboxed, "probe", `curl -x http://172.29.0.2:3128 https://app.example.com/`); res.Code != TargetRuleBlocked {
		t.Fatalf("rendered command, block rule on the address: %+v, want %s", res, TargetRuleBlocked)
	}
}

// The address exemption follows #1190's scoping: a connection ARTEX opens
// itself, a direct hop or another tool's pre-check still needs an approval.
func TestRuntimeEgressOwnProxyAddressNotExemptOutsideWorkerCommands(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	sandboxed := WithOwnProxyHosts(WithRuntimeEgress(g.ctx()), ownProxyAddrs(map[int64]string{7: "172.29.0.2"}))
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}
	proxy := Target{Kind: TargetIP, Host: "172.29.0.2", Port: 3128}
	want := TargetRequest{Host: proxy.Host, Port: proxy.Port}

	c := &targetCheck{i: g.ic, ctx: sandboxed, scope: g.scope, tool: "WebFetch", fresh: true, direct: true}
	reqs, res := c.run([]Target{proxy})
	if res.Code != "" || !hasRequest(reqs, want) {
		t.Fatalf("direct connection: requests=%+v result=%+v, want %s requested", reqs, res, proxy)
	}
	reqs, res = g.ic.CheckTargets(WithDirectHop(sandboxed), g.scope, "probe", []byte(`{"url":"http://172.29.0.2:3128/"}`))
	if res.Code != "" || !hasRequest(reqs, want) {
		t.Fatalf("direct hop: requests=%+v result=%+v, want %s requested", reqs, res, proxy)
	}
	reqs, res = g.ic.CheckTargets(sandboxed, g.scope, "WebFetch", []byte(`{"url":"http://172.29.0.2:3128/"}`))
	if res.Code != "" || !hasRequest(reqs, want) {
		t.Fatalf("WebFetch pre-check: requests=%+v result=%+v, want %s requested", reqs, res, proxy)
	}
}

func TestRuntimeEgressOwnProxyAddressDialOpensRequest(t *testing.T) {
	d := targetTestDB(t)
	ic, _, rec := pgDialGate(t, d)
	scope := taskScope(t, d, ic, time.Minute)
	taskID, err := strconv.ParseInt(scope.TaskID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	lookup := ownProxyAddrs(map[int64]string{taskID: "172.29.0.2"})
	ctx := WithOwnProxyHosts(WithRuntimeEgress(WithTargetScope(context.Background(), scope)), lookup)

	_, err = PinnedDialer("WebFetch", true)(ctx, "tcp", "172.29.0.2:3128")
	if code, ok := IsTargetBlocked(err); !ok || code != TargetApprovalPending {
		t.Fatalf("panel dial of the task's proxy address: %v, want %s", err, TargetApprovalPending)
	}
	if got := rec.calls(); len(got) != 0 {
		t.Fatalf("dialed %v, want nothing", got)
	}
	if open := openRows(t, d, scope); len(open) != 1 {
		t.Fatalf("%d open rows, want the request of the dial", len(open))
	}
}

// After a proxy restart only the newly reported address is exempt: the old one
// may now belong to another container on the task network.
func TestRuntimeEgressOwnProxyAddressFollowsRestart(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	addrs := map[int64]string{7: "172.29.0.2"}
	sandboxed := WithOwnProxyHosts(WithRuntimeEgress(g.ctx()), ownProxyAddrs(addrs))
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}
	check := func(addr string) []TargetRequest {
		input, _ := json.Marshal(map[string]string{"command": "curl -x http://" + addr + ":3128 https://app.example.com/"})
		reqs, res := g.ic.CheckTargets(sandboxed, g.scope, "Bash", input)
		if res.Code != "" {
			t.Fatalf("%s: result=%+v", addr, res)
		}
		return reqs
	}
	if reqs := check("172.29.0.2"); hasRequest(reqs, TargetRequest{Host: "172.29.0.2", Port: 3128}) {
		t.Fatalf("before the restart: requests=%+v, want the address exempt", reqs)
	}
	addrs[7] = "172.29.0.5"
	if reqs := check("172.29.0.2"); !hasRequest(reqs, TargetRequest{Host: "172.29.0.2", Port: 3128}) {
		t.Fatalf("retired address: requests=%+v, want it requested", reqs)
	}
	if reqs := check("172.29.0.5"); hasRequest(reqs, TargetRequest{Host: "172.29.0.5", Port: 3128}) {
		t.Fatalf("new address: requests=%+v, want it exempt", reqs)
	}
}
