package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Gate on: the tool's own proxy is a target. An approved target URL does not
// let the call reach an unapproved proxy: the proxy is not dialled and a
// request opens on its host:port, recorded without the proxy credentials.
func TestCustomHTTPGatedOwnProxyNotDialed(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, targetHits, host, port := countingServer(t)
	_, proxyHits, _, proxyPort := countingServer(t)
	targetURL := "http://" + host + ":" + port + "/"
	direct := g.s.buildCustomTool(&db.Tool{Key: "probe_own_proxy", Kind: "http", Exec: execJSON(t, map[string]any{"url": targetURL})})
	approveTarget(t, g, task, direct, func() (string, bool) { return callTool(t, direct, gatedCtx(task, 0), `{}`, nil) }, host+":"+port)
	if out, isErr := callTool(t, direct, gatedCtx(task, 0), `{}`, nil); isErr || targetHits.Load() != 1 {
		t.Fatalf("approved direct call: error=%v out=%q", isErr, out)
	}

	proxyKey := "127.0.0.1:" + proxyPort
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_own_proxy", Kind: "http",
		Exec: execJSON(t, map[string]any{"url": targetURL, "proxy": "http://user:pw-secret@" + proxyKey})})
	out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil)
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || !strings.Contains(out, proxyKey) {
		t.Fatalf("unapproved proxy: error=%v out=%q", isErr, out)
	}
	if n := proxyHits.Load(); n != 0 {
		t.Fatalf("unapproved proxy received %d request(s)", n)
	}
	if n := targetHits.Load(); n != 1 {
		t.Fatalf("target received %d request(s), want only the direct one", n)
	}
	_, toolName, input, ok := openTargetRequest(t, g.m.pg, task.ID, proxyKey)
	if !ok || toolName != "probe_own_proxy" || strings.Contains(input, "pw-secret") || strings.Contains(input, "user") {
		t.Fatalf("request on the proxy: ok=%v tool=%q input=%s", ok, toolName, input)
	}
}

// A saved tool's own proxy is a direct hop: the approval pins the addresses it
// resolved, and a proxy name that later answers another address is refused
// instead of being dialled unpinned (DNS rebinding). The tool is saved so the
// manager knows it uses a proxy, as in production.
func TestCustomHTTPOwnProxyHostnameRebindingRefused(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, targetHits, host, port := countingServer(t)
	proxy, proxyHits, _, _ := countingServer(t)
	targetKey := host + ":" + port
	proxyKey := "proxy.example.com:3128"
	res := &countingResolver{answers: map[string][]string{"proxy.example.com": {"203.0.113.7"}}}
	g.m.interceptor.SetResolver(res)
	dialer := newRouteDialer(g)
	dialer.route("203.0.113.7:3128", proxy.Listener.Addr().String())
	tool := &db.Tool{Key: "probe_rebind_proxy", Kind: "http", Description: "probe",
		Exec: execJSON(t, map[string]any{"url": "http://" + targetKey + "/", "proxy": "http://" + proxyKey})}
	if err := g.m.pg.CreateCustomTool(tool); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteCustomTool(tool.Key) })
	built := g.s.buildCustomTool(tool)
	call := func() (string, bool) { return callTool(t, built, gatedCtx(task, 0), `{}`, nil) }

	approveTarget(t, g, task, built, call, targetKey)
	approveTarget(t, g, task, built, call, proxyKey)
	if out, isErr := call(); isErr || !strings.Contains(out, "probe-reached") || proxyHits.Load() != 1 {
		t.Fatalf("approved proxy: error=%v out=%q hits=%d", isErr, out, proxyHits.Load())
	}
	pins, err := g.m.pg.ActiveTargetPins(taskRef(t, task), "proxy.example.com", 3128)
	if err != nil || len(pins) != 1 || pins[0].NameOnlyEffective ||
		len(pins[0].PinnedIPs) != 1 || pins[0].PinnedIPs[0] != "203.0.113.7" {
		t.Fatalf("proxy pin: %+v, %v", pins, err)
	}

	res.set("proxy.example.com", "203.0.113.9")
	beforeTarget, beforeProxy, beforeCalls := targetHits.Load(), proxyHits.Load(), len(dialer.calls())
	out, isErr := call()
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || !strings.Contains(out, proxyKey) {
		t.Fatalf("rebound proxy: error=%v out=%q", isErr, out)
	}
	if proxyHits.Load() != beforeProxy || targetHits.Load() != beforeTarget {
		t.Fatalf("rebound proxy was reached: proxy=%d target=%d",
			proxyHits.Load()-beforeProxy, targetHits.Load()-beforeTarget)
	}
	if got := len(dialer.calls()); got != beforeCalls {
		t.Fatalf("dialled %v after the rebind", dialer.calls()[beforeCalls:])
	}
}

// Gate off (sandbox off) inside a task scope: a loopback lab proxy still works
// (just like a loopback target URL when TargetGate is off), while cloud
// metadata / link-local / unspecified proxy addresses remain hard-blocked.
func TestCustomHTTPOwnProxyGateOffUnchanged(t *testing.T) {
	g := newGateServer(t)
	off := false
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &off})
	_, hits, host, port := countingServer(t)
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_gate_off", Kind: "http",
		Exec: execJSON(t, map[string]any{"url": "http://api.example.com/", "proxy": "http://" + host + ":" + port})})
	if out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil); isErr || !strings.Contains(out, "probe-reached") || hits.Load() != 1 {
		t.Fatalf("gate off, loopback proxy: error=%v out=%q hits=%d", isErr, out, hits.Load())
	}
	metaTool := g.s.buildCustomTool(&db.Tool{Key: "probe_gate_off_meta", Kind: "http",
		Exec: execJSON(t, map[string]any{"url": "http://api.example.com/", "proxy": "http://169.254.169.254:80"})})
	if out, isErr := callTool(t, metaTool, gatedCtx(task, 0), `{}`, nil); !isErr || !strings.Contains(out, "proxy blocked") {
		t.Fatalf("gate off, metadata proxy: error=%v out=%q", isErr, out)
	}
}

// ARTEX_SANDBOX=required with the gate on: a proxy outside the task's egress
// scope is refused by the sandbox before the target gate sees the call, so it
// opens no approval request, on the proxy or on the target.
func TestSandboxHTTPToolOutOfScopeOwnProxyOpensNoRequest(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	target, targetHits := canaryServer(t, "127.0.0.1", nil)
	sandboxRequired(t)
	ctx := agent.WithSandboxRunInfo(gatedCtx(task, 0), agent.SandboxRunInfo{
		TaskID: task.ID, ScopeCIDRs: []string{"127.0.0.1/32"},
	})
	for _, proxy := range []string{"http://198.51.100.7:3128", "socks5://198.51.100.7:1080"} {
		tool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, map[string]any{
			"method": "GET", "url": target.URL + "/", "proxy": proxy,
		})})
		out, isErr := callTool(t, tool, ctx, `{}`, nil)
		if !isErr || !strings.Contains(out, "sandbox http tool blocked: tool proxy") {
			t.Fatalf("out-of-scope proxy %s: error=%v out=%q", proxy, isErr, out)
		}
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("out-of-scope proxy opened %d target request(s)", n)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target reached: hits=%d", targetHits.Load())
	}
}

// ARTEX_SANDBOX=required with the gate on: an in-scope socks5 proxy passes the
// sandbox scope check (which accepts web schemes only) and goes on to the gate.
func TestSandboxHTTPToolInScopeSOCKSOwnProxyGated(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	target, _ := canaryServer(t, "127.0.0.1", nil)
	targetKey := strings.TrimPrefix(target.URL, "http://")
	sandboxRequired(t)
	call := func(exec map[string]any) (string, bool) {
		tool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, exec)})
		ctx := agent.WithSandboxRunInfo(gatedCtx(task, 0), agent.SandboxRunInfo{
			TaskID: task.ID, ScopeCIDRs: []string{"127.0.0.1/32"},
		})
		return callTool(t, tool, ctx, `{}`, nil)
	}
	direct := map[string]any{"method": "GET", "url": target.URL + "/"}
	directTool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, direct)})
	approveTarget(t, g, task, directTool, func() (string, bool) { return call(direct) }, targetKey)
	out, isErr := call(map[string]any{"method": "GET", "url": target.URL + "/", "proxy": "socks5://127.0.0.1:1"})
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || !strings.Contains(out, "127.0.0.1:1") {
		t.Fatalf("in-scope socks5 proxy: error=%v out=%q", isErr, out)
	}
}

// ARTEX_SANDBOX=required with the gate on: an in-scope proxy still needs target
// approval. Once approved, the sandbox and target-gate checks both permit it.
func TestSandboxHTTPToolGatesOwnProxy(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	target, targetHits := canaryServer(t, "127.0.0.1", nil)
	proxy, proxyHits := canaryServer(t, "127.0.0.1", nil)
	targetKey := strings.TrimPrefix(target.URL, "http://")
	proxyKey := strings.TrimPrefix(proxy.URL, "http://")
	sandboxRequired(t)
	call := func(exec map[string]any) (string, bool) {
		tool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, exec)})
		ctx := agent.WithSandboxRunInfo(gatedCtx(task, 0), agent.SandboxRunInfo{
			TaskID: task.ID, ScopeCIDRs: []string{"127.0.0.1/32"},
		})
		return callTool(t, tool, ctx, `{}`, nil)
	}
	direct := map[string]any{"method": "GET", "url": target.URL + "/"}
	directTool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, direct)})
	approveTarget(t, g, task, directTool, func() (string, bool) { return call(direct) }, targetKey)
	before := targetHits.Load()
	proxied := map[string]any{"method": "GET", "url": target.URL + "/", "proxy": proxy.URL}
	out, isErr := call(proxied)
	if !isErr || !strings.Contains(out, "TARGET_APPROVAL_PENDING") || !strings.Contains(out, proxyKey) {
		t.Fatalf("required mode, unapproved in-scope proxy: error=%v out=%q", isErr, out)
	}
	if proxyHits.Load() != 0 || targetHits.Load() != before {
		t.Fatalf("unapproved proxy was reached: proxy hits=%d target hits=%d", proxyHits.Load(), targetHits.Load()-before)
	}
	if _, toolName, input, ok := openTargetRequest(t, g.m.pg, task.ID, proxyKey); !ok || toolName != "probe_sb_proxy" || !strings.Contains(input, proxyKey) {
		t.Fatalf("request on the proxy: ok=%v tool=%q input=%s", ok, toolName, input)
	}

	proxyTool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, proxied)})
	approveTarget(t, g, task, proxyTool, func() (string, bool) { return call(proxied) }, proxyKey)
	out, isErr = call(proxied)
	if isErr || !strings.Contains(out, "CANARY_BODY") || proxyHits.Load() != 1 || targetHits.Load() != before {
		t.Fatalf("required mode, approved in-scope proxy: error=%v out=%q proxy hits=%d", isErr, out, proxyHits.Load())
	}
}

func TestValidateHTTPToolProxyRejectsInternalAndInvalid(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1:18081",
		"127.0.0.1:18081",
		"http://[::1]:18081",
		"http://[::ffff:127.0.0.1]:18081",
		"http://2130706433:18081",
		"http://0x7f000001:18081",
		"http://0177.0.0.1:18081",
		"http://0.0.0.0:18081",
		"http://localhost:18081",
		"http://sub.localhost:18081",
		"http://169.254.169.254:80",
		"http://100.100.100.200:80",
		"http://[fd00:ec2::254]:80",
		"http://10.0.0.5:3128",
		"http://172.16.0.5:3128",
		"http://192.168.1.5:3128",
		"socks5://127.0.0.1:1080",
		"ftp://203.0.113.1:21",
		"file:///etc/passwd",
		"http://",
		"http://{proxy_host}:8080",
	}
	for _, p := range blocked {
		if err := validateHTTPToolProxy(p); err == nil {
			t.Errorf("validateHTTPToolProxy(%q) = nil, want refusal", p)
		}
	}

	allowed := []string{
		"",
		"http://203.0.113.1:8080",
		"https://203.0.113.1:8443",
		"socks5://203.0.113.1:1080",
		"socks5h://proxy.example.com:1080",
	}
	for _, p := range allowed {
		if err := validateHTTPToolProxy(p); err != nil {
			t.Errorf("validateHTTPToolProxy(%q) = %v, want nil", p, err)
		}
	}

	// Cloud metadata remains hard-blocked even when listed in the allowlist.
	t.Setenv(CustomToolProxyAllowlistEnv, "127.0.0.1:18081,169.254.169.254:80")
	if err := validateHTTPToolProxy("http://127.0.0.1:18081"); err != nil {
		t.Fatalf("allowlisted loopback proxy refused: %v", err)
	}
	if err := validateHTTPToolProxy("http://169.254.169.254:80"); err == nil {
		t.Fatal("cloud metadata proxy accepted despite hard block")
	}
}

func TestRunHTTPToolBlocksInternalProxy(t *testing.T) {
	noSandbox(t)
	var hits atomic.Int32
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"data":[{"id":"hit-marker"}]}`))
	}))
	defer listener.Close()

	u, err := url.Parse(listener.URL)
	if err != nil {
		t.Fatal(err)
	}
	port := u.Port()

	s := &Server{
		modelLookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "rebind.example.test" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, fmt.Errorf("unexpected lookup %s", host)
		},
	}

	for _, proxy := range []string{
		listener.URL,
		"http://localhost:" + port,
		"http://2130706433:" + port,
		"http://0x7f000001:" + port,
		"http://0177.0.0.1:" + port,
		"http://[::1]:" + port,
		"http://169.254.169.254:80",
		"http://rebind.example.test:" + port,
	} {
		raw, _ := json.Marshal(map[string]any{
			"method": "GET",
			"url":    "http://example.com/",
			"proxy":  proxy,
		})
		res, err := s.runHTTPTool(context.Background(), "test", raw, map[string]any{}, nil)
		if err != nil {
			t.Fatalf("proxy %q: unexpected error: %v", proxy, err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "proxy blocked") {
			t.Fatalf("proxy %q was not blocked: isError=%v out=%q", proxy, res.IsError, res.Flatten())
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("blocked internal proxies hit loopback listener %d time(s)", n)
	}

	// Explicitly allowlisting the exact host:port permits the loopback proxy.
	t.Setenv(CustomToolProxyAllowlistEnv, u.Host)
	raw, _ := json.Marshal(map[string]any{
		"method": "GET",
		"url":    "http://example.com/",
		"proxy":  listener.URL,
	})
	res, err := s.runHTTPTool(context.Background(), "test", raw, map[string]any{}, nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "hit-marker") || hits.Load() != 1 {
		t.Fatalf("allowlisted proxy failed: err=%v isError=%v out=%q hits=%d", err, res.IsError, res.Flatten(), hits.Load())
	}
}

func TestCustomToolTestEndpointBlocksLoopbackOwnProxy(t *testing.T) {
	g := newGateServer(t)
	_, hits, host, port := countingServer(t)
	proxyURL := "http://" + host + ":" + port
	code, out := g.do(t, "POST", "/api/tools/custom/test", fmt.Sprintf(
		`{"kind":"http","exec":{"method":"GET","url":"http://example.com/","proxy":%q},"params":{}}`, proxyURL))
	if code != 400 {
		t.Fatalf("POST /api/tools/custom/test with loopback proxy = HTTP %d %v, want 400", code, out)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("loopback listener received %d hit(s)", n)
	}
}

func TestCreateCustomToolRejectsInternalProxy(t *testing.T) {
	g := newGateServer(t)
	schema := `{"type":"object","properties":{"q":{"type":"string"}}}`
	for i, proxy := range []string{
		"http://127.0.0.1:18081",
		"http://[::1]:18081",
		"http://169.254.169.254:80",
		"http://localhost:18081",
		"http://10.0.0.5:3128",
	} {
		key := fmt.Sprintf("t_badproxy_%d", i)
		code, out := g.do(t, "POST", "/api/tools/custom", fmt.Sprintf(
			`{"key":%q,"kind":"http","enabled":true,"schema":%s,"exec":{"method":"GET","url":"http://example.com/","proxy":%q}}`,
			key, schema, proxy))
		if code != 400 {
			t.Errorf("create with proxy %q = HTTP %d %v, want 400", proxy, code, out)
		}
	}
}
