package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// sandboxRequired puts the process in ARTEX_SANDBOX=required mode for one test.
func sandboxRequired(t *testing.T) {
	t.Helper()
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
}

// canaryServer counts every request it receives. ip is the loopback address it
// listens on (127.0.0.1 or 127.0.0.2, both on lo).
func canaryServer(t *testing.T, ip string, h http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	hits := new(atomic.Int32)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if h != nil {
			h(w, r)
			return
		}
		_, _ = w.Write([]byte("CANARY_BODY"))
	}))
	ln, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Fatalf("listen %s: %v", ip, err)
	}
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, hits
}

func sandboxCtx(domains, cidrs []string) context.Context {
	return agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID: "custom-http-egress", ScopeDomains: domains, ScopeCIDRs: cidrs,
	})
}

func runHTTPSpec(t *testing.T, ctx context.Context, spec map[string]any) actool.Result {
	t.Helper()
	raw, _ := json.Marshal(spec)
	res, err := (&Server{}).runHTTPTool(ctx, "probe", raw, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	return res
}

// A URL outside the task scope is refused before any request leaves.
func TestSandboxHTTPToolRefusesOutOfScopeURL(t *testing.T) {
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	ctx := sandboxCtx([]string{"allowed.example"}, nil)

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": srv.URL + "/secret"})
	if !res.IsError || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("out-of-scope URL not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("out-of-scope server received %d request(s)", n)
	}
}

// A name in scope that resolves only to loopback is not dialed: the policy
// treats it as WebFetch does (loopback is denied unless listed in the CIDRs).
func TestSandboxHTTPToolRefusesScopedNameResolvingToLoopback(t *testing.T) {
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	ctx := sandboxCtx([]string{"localhost"}, nil)

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": "http://localhost:" + port + "/"})
	if !res.IsError || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("scoped name resolving to loopback not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("loopback server received %d request(s)", n)
	}
}

// A redirect from an in-scope URL to a host outside the scope fails; the
// outside host never receives the request.
func TestSandboxHTTPToolRefusesRedirectOutOfScope(t *testing.T) {
	sandboxRequired(t)
	outside, outsideHits := canaryServer(t, "127.0.0.2", nil)
	inScope, inHits := canaryServer(t, "127.0.0.1", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside.URL+"/stolen", http.StatusFound)
	})
	ctx := sandboxCtx(nil, []string{"127.0.0.1/32"})

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": inScope.URL + "/start"})
	if !res.IsError || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("out-of-scope redirect not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := inHits.Load(); n != 1 {
		t.Fatalf("in-scope server hits = %d, want 1", n)
	}
	if n := outsideHits.Load(); n != 0 {
		t.Fatalf("out-of-scope redirect target received %d request(s)", n)
	}
}

// A proxy configured on the tool is a connection the panel opens too: a proxy
// outside the scope is not dialed, even for an in-scope target.
func TestSandboxHTTPToolRefusesOutOfScopeProxy(t *testing.T) {
	sandboxRequired(t)
	target, targetHits := canaryServer(t, "127.0.0.1", nil)
	proxy, proxyHits := canaryServer(t, "127.0.0.2", nil)
	ctx := sandboxCtx(nil, []string{"127.0.0.1/32"})

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": target.URL + "/", "proxy": proxy.URL})
	if !res.IsError || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("out-of-scope proxy not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := proxyHits.Load(); n != 0 {
		t.Fatalf("out-of-scope proxy received %d request(s)", n)
	}
	if n := targetHits.Load(); n != 0 {
		t.Fatalf("target received %d request(s) around the proxy", n)
	}
}

// An in-scope URL still works under the sandbox (loopback listed in the scope
// CIDRs, the seam the WebFetch sandbox test uses).
func TestSandboxHTTPToolAllowsInScopeURL(t *testing.T) {
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	ctx := sandboxCtx(nil, []string{"127.0.0.1/32"})

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": srv.URL + "/ok"})
	if res.IsError || !strings.Contains(res.Flatten(), "CANARY_BODY") {
		t.Fatalf("in-scope URL refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("in-scope server hits = %d, want 1", n)
	}
}

// Sandbox off: the tool behaves as before, a loopback URL with no task scope
// and a redirect to another loopback host both go through.
func TestHTTPToolSandboxOffUnchanged(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(nil)
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	other, otherHits := canaryServer(t, "127.0.0.2", nil)
	srv, hits := canaryServer(t, "127.0.0.1", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/next", http.StatusFound)
	})

	res := runHTTPSpec(t, context.Background(), map[string]any{"method": "GET", "url": srv.URL + "/"})
	if res.IsError || !strings.Contains(res.Flatten(), "CANARY_BODY") {
		t.Fatalf("sandbox-off call changed: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if hits.Load() != 1 || otherHits.Load() != 1 {
		t.Fatalf("hits = %d/%d, want 1/1", hits.Load(), otherHits.Load())
	}
}

// customHTTPToolRow creates a Kind:"http" custom tool bound to the worker only,
// removed when the test ends.
func customHTTPToolRow(t *testing.T, pg *db.DB, key, rawURL string) *db.Tool {
	t.Helper()
	execRaw, _ := json.Marshal(map[string]any{"method": "GET", "url": rawURL})
	row := &db.Tool{
		Key: key, Description: "custom http egress probe", Kind: "http", Enabled: true,
		Agents: []string{"worker"}, Exec: execRaw,
		Schema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`),
	}
	_ = pg.DeleteCustomTool(key)
	if err := pg.CreateCustomTool(row); err != nil {
		t.Fatalf("create custom tool: %v", err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteCustomTool(key)
		_, _ = pg.Exec(`DELETE FROM tool_usage WHERE tool_key=$1`, key)
	})
	return row
}

func openToolsPG(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { pg.Close() })
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("init secrets: %v", err)
	}
	return pg
}

// The planner never receives a Kind:"http" custom tool bound to the worker,
// sandbox on or off; the worker does.
func TestCustomHTTPToolNotResolvedForPlanner(t *testing.T) {
	pg := openToolsPG(t)
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")
	wireTools(pg, nil)
	t.Cleanup(func() { agent.SetToolResolve(nil) })
	s := &Server{m: &Manager{pg: pg}}
	row := customHTTPToolRow(t, pg, "sec_http_egress_planner_probe", "http://127.0.0.1:1/")
	base := []actool.CoreTool{s.buildCustomTool(row)}

	for _, required := range []bool{false, true} {
		if required {
			sandboxRequired(t)
		}
		ctx := context.Background()
		if required {
			ctx = sandboxCtx(nil, nil)
		}
		if _, ok := names(agent.ToolResolve()(ctx, "planner", base))[row.Key]; ok {
			t.Fatalf("sandbox required=%v: planner received the Kind:http tool", required)
		}
		if _, ok := names(agent.ToolResolve()(ctx, "worker", base))[row.Key]; !ok {
			t.Fatalf("sandbox required=%v: worker lost the Kind:http tool", required)
		}
	}
}

// End to end, as the worker gets it: the tool the worker resolves refuses a URL
// outside the task scope under the sandbox, and the target is never reached.
func TestCustomHTTPToolWorkerSandboxRefusesOutOfScope(t *testing.T) {
	pg := openToolsPG(t)
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")
	wireTools(pg, nil)
	t.Cleanup(func() { agent.SetToolResolve(nil) })
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	s := &Server{m: &Manager{pg: pg}}
	row := customHTTPToolRow(t, pg, "sec_http_egress_worker_probe", srv.URL+"/secret?q={q}")

	ctx := sandboxCtx([]string{"allowed.example"}, nil)
	tool, ok := names(agent.ToolResolve()(ctx, "worker", []actool.CoreTool{s.buildCustomTool(row)}))[row.Key]
	if !ok {
		t.Fatal("worker did not receive the Kind:http tool")
	}
	res, err := tool.Call(ctx, json.RawMessage(`{"q":"x"}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("worker Kind:http call outside the scope not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("out-of-scope server received %d request(s)", n)
	}
}

// TestSandboxPanelToolsBlockRunnerNeverCIDRs verifies that runner-reported
// HealthResponse.NeverCIDRs (e.g. Docker bridge/runner subnet 172.18.0.0/16)
// block both custom HTTP tools and shared-browser URL checks even when an
// RFC1918 scope such as 172.16.0.0/12 is approved.
func TestSandboxPanelToolsBlockRunnerNeverCIDRs(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })

	stub := &stubSandboxClient{
		health: sandbox.HealthResponse{
			OK:         true,
			Docker:     true,
			NeverCIDRs: []string{"172.18.0.0/16", "172.17.0.1/32"},
		},
	}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: stub,
	})

	ctx := sandboxCtx(nil, []string{"172.16.0.0/12"})

	// Custom HTTP tool must block the runner infrastructure subnet.
	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": "http://172.18.0.5:8789/v1/health"})
	if !res.IsError || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("runHTTPTool allowed runner NeverCIDRs destination: isError=%v text=%q", res.IsError, res.Flatten())
	}

	// Shared browser URL guard must block the runner infrastructure subnet and
	// bridge gateway while allowing an unrelated target inside 172.16.0.0/12.
	for _, blocked := range []string{"http://172.18.0.5:8789/v1/health", "http://172.17.0.1:2375/"} {
		in, _ := json.Marshal(map[string]any{"url": blocked})
		if err := sandboxCheckBrowserInput(ctx, "browser_navigate", in); err == nil {
			t.Fatalf("sandboxCheckBrowserInput allowed runner NeverCIDRs URL %s", blocked)
		}
	}
	allowedIn, _ := json.Marshal(map[string]any{"url": "http://172.20.0.10/"})
	if err := sandboxCheckBrowserInput(ctx, "browser_navigate", allowedIn); err != nil {
		t.Fatalf("sandboxCheckBrowserInput denied non-never RFC1918 URL: %v", err)
	}
}

// TestSandboxPanelToolsFailClosedUntilRunnerHealthDiscovered verifies that
// panel tools fail closed while a health-capable runner's initial Health lookup
// fails, and immediately enforce discovered NeverCIDRs once the runner recovers.
func TestSandboxPanelToolsFailClosedUntilRunnerHealthDiscovered(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })

	stub := &stubSandboxClient{
		healthEr: sandbox.ErrRunnerUnavailable,
	}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: stub,
	})

	ctx := sandboxCtx(nil, []string{"172.16.0.0/12"})

	// While initial discovery fails, both runner subnet and normal RFC1918
	// targets must fail closed in custom HTTP tools and shared browser guards.
	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": "http://172.20.0.10/"})
	if !res.IsError || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("runHTTPTool allowed destination before runner discovery: isError=%v text=%q", res.IsError, res.Flatten())
	}
	for _, blocked := range []string{"http://172.18.0.5:8789/v1/health", "http://172.20.0.10/"} {
		in, _ := json.Marshal(map[string]any{"url": blocked})
		if err := sandboxCheckBrowserInput(ctx, "browser_navigate", in); err == nil {
			t.Fatalf("sandboxCheckBrowserInput allowed %s before runner discovery", blocked)
		}
	}

	// Runner recovers: 172.18.0.5 remains blocked by discovered NeverCIDRs and
	// 172.20.0.10 is allowed immediately without waiting for backoff.
	stub.mu.Lock()
	stub.healthEr = nil
	stub.health = sandbox.HealthResponse{
		OK:         true,
		Docker:     true,
		NeverCIDRs: []string{"172.18.0.0/16"},
	}
	stub.mu.Unlock()

	runnerIn, _ := json.Marshal(map[string]any{"url": "http://172.18.0.5:8789/v1/health"})
	if err := sandboxCheckBrowserInput(ctx, "browser_navigate", runnerIn); err == nil {
		t.Fatal("sandboxCheckBrowserInput allowed runner subnet after recovery")
	}
	allowedIn, _ := json.Marshal(map[string]any{"url": "http://172.20.0.10/"})
	if err := sandboxCheckBrowserInput(ctx, "browser_navigate", allowedIn); err != nil {
		t.Fatalf("sandboxCheckBrowserInput denied 172.20.0.10 after recovery: %v", err)
	}
}
