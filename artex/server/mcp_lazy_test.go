package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/artex/sandbox"
)

// gatedMCP is a local MCP server over HTTP that counts what it is asked for.
type gatedMCP struct {
	url string
	// before runs ahead of the answer to a request; a non-zero status refuses it.
	before func(method string, r *http.Request) int

	mu     sync.Mutex
	tools  []string
	counts map[string]int // JSON-RPC method, or "DELETE" for a closed session
}

func newGatedMCP(t *testing.T, tools ...string) *gatedMCP {
	t.Helper()
	t.Setenv(mcphttp.AllowLocalTargetsEnv, "1")
	g := &gatedMCP{tools: tools, counts: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(g.serve))
	t.Cleanup(srv.Close)
	g.url = srv.URL
	return g
}

func (g *gatedMCP) serve(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     int             `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if r.Method == http.MethodDelete {
		req.Method = "DELETE"
	} else {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	g.mu.Lock()
	g.counts[req.Method]++
	before, tools := g.before, slices.Clone(g.tools)
	g.mu.Unlock()
	if before != nil {
		if status := before(req.Method, r); status != 0 {
			http.Error(w, "remote-error-text", status)
			return
		}
	}
	var result any
	switch req.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "s1")
		result = map[string]any{"protocolVersion": "2025-11-25"}
	case "tools/list":
		list := []any{}
		for _, name := range tools {
			list = append(list, map[string]any{"name": name, "description": "live " + name, "inputSchema": map[string]any{
				"type": "object", "properties": map[string]any{"text": map[string]any{"type": "string"}}, "required": []any{"text"},
			}})
		}
		result = map[string]any{"tools": list}
	case "tools/call":
		result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "called " + string(req.Params)}}}
	default:
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
}

func (g *gatedMCP) set(before func(string, *http.Request) int, tools ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.before = before
	if len(tools) > 0 {
		g.tools = tools
	}
}

// want fails unless the server saw exactly these numbers of connections, tool
// lists and closed sessions.
func (g *gatedMCP) want(t *testing.T, step string, initialize, list, closed int) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.counts["initialize"] != initialize || g.counts["tools/list"] != list || g.counts["DELETE"] != closed {
		t.Fatalf("%s: requests %v, want initialize %d, tools/list %d, closed %d", step, g.counts, initialize, list, closed)
	}
}

// lazyFixture wires the tool assembly to PostgreSQL and a skill directory.
type lazyFixture struct {
	pg       *db.DB
	skillDir string
}

func newLazyFixture(t *testing.T) *lazyFixture {
	t.Helper()
	f := &lazyFixture{pg: openToolsPG(t), skillDir: t.TempDir()}
	old := agent.ToolAugment()
	t.Cleanup(func() { agent.SetToolAugment(old) })
	wireAgentAugment(f.pg, f.skillDir, nil, ExecPrivilege{}, nil)
	return f
}

func (f *lazyFixture) agentID(t *testing.T, key string) int64 {
	t.Helper()
	a, err := f.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		t.Fatalf("agent %s: %v", key, err)
	}
	return a.ID
}

// skill writes a skill and shows it to the planner and the worker.
func (f *lazyFixture) skill(t *testing.T, name, mcps string) {
	t.Helper()
	dir := filepath.Join(f.skillDir, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: " + name + "\ndescription: a gated test skill\nmcps: " + mcps + "\n---\nINSTRUCTIONS OF " + name
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"planner", "worker"} {
		if err := f.pg.ToggleSkillVisibility(f.agentID(t, key), name, true); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = f.pg.DeleteSkillVisibility(name) })
}

// server saves an MCP row together with the tools of its last connection.
func (f *lazyFixture) server(t *testing.T, row db.MCPServer, cached ...string) *db.MCPServer {
	t.Helper()
	row.Enabled = true
	if row.Transport == "" {
		row.Transport = "http"
	}
	id, err := f.pg.SaveMCP(&row)
	if err != nil {
		t.Fatal(err)
	}
	row.ID = id
	t.Cleanup(func() { _ = f.pg.DeleteMCP(id) })
	var tools []db.MCPTool
	for _, name := range cached {
		tools = append(tools, db.MCPTool{Name: name, Description: "cached " + name})
	}
	if err := f.pg.SaveMCPTools(id, tools); err != nil {
		t.Fatal(err)
	}
	return &row
}

// version changes with every write to the row of the server or to its tool cache.
func (f *lazyFixture) version(t *testing.T, id int64) string {
	t.Helper()
	var v string
	if err := f.pg.QueryRow(`SELECT s.xmin::text || ' ' || COALESCE((SELECT string_agg(c.id::text || ':' || c.xmin::text, ',' ORDER BY c.id) FROM mcp_tools_cache c WHERE c.server_id=s.id), '')
		FROM mcp_servers s WHERE s.id=$1`, id).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// lazyRun is the tool side of one agent run.
type lazyRun struct {
	tools           map[string]actool.CoreTool
	def             agent.DeferredInfo
	search, execute actool.CoreTool
	end             func()
}

func startLazyRun(ctx context.Context, agentKey string) *lazyRun {
	tools, def, cleanup := agent.AugmentTools(ctx, agentKey, nil)
	reg := actool.NewRegistry(tools...)
	return &lazyRun{tools: names(tools), def: def, end: cleanup,
		search:  actool.NewSearchExtraTools(reg, def.Deferred),
		execute: actool.NewExecuteExtraTool(reg, def.Unlock)}
}

func callLazy(t *testing.T, tool actool.CoreTool, in map[string]any) (string, bool) {
	t.Helper()
	raw, _ := json.Marshal(in)
	res, err := tool.Call(t.Context(), raw, nil)
	if err != nil {
		t.Error(err)
	}
	return res.Flatten(), res.IsError
}

// use calls the Skill tool and checks that the instructions arrive in any case.
func (r *lazyRun) use(t *testing.T, name string) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"name": name})
	res, err := r.tools["Skill"].Call(t.Context(), raw, nil)
	if err != nil || res.IsError || len(res.Extra) != 1 {
		t.Errorf("skill %s: err=%v result=%+v", name, err, res)
	} else if body, _ := json.Marshal(res.Extra[0]); !strings.Contains(string(body), "INSTRUCTIONS OF "+name) {
		t.Errorf("skill %s: instructions missing: %s", name, body)
	}
	return res.Flatten()
}

func (r *lazyRun) run(t *testing.T, tool string) (string, bool) {
	t.Helper()
	return callLazy(t, r.execute, map[string]any{"tool_name": tool, "params": map[string]any{"text": "hi"}})
}

// wantLocked fails unless the tool is registered but cannot run in any way.
func (r *lazyRun) wantLocked(t *testing.T, tool string) {
	t.Helper()
	if r.tools[tool] == nil || !slices.Contains(r.def.Deferred, tool) || slices.Contains(r.def.GlobalNames, tool) {
		t.Fatalf("%s must be registered, deferred and not advertised", tool)
	}
	if out, isErr := r.run(t, tool); !isErr || !strings.Contains(out, "not unlocked") {
		t.Fatalf("%s ran while locked: %q", tool, out)
	}
	// The model can also name a deferred tool directly, past ExecuteExtraTool.
	if out, isErr := callLazy(t, r.tools[tool], map[string]any{"text": "hi"}); !isErr || !strings.Contains(out, "load the skill") {
		t.Fatalf("a direct call of %s got through: %q", tool, out)
	}
}

func (r *lazyRun) wantRuns(t *testing.T, tool string) {
	t.Helper()
	if out, isErr := r.run(t, tool); isErr || !strings.Contains(out, "called ") {
		t.Fatalf("%s does not run: %q", tool, out)
	}
}

func TestGatedMCPWaitsForItsSkill(t *testing.T) {
	f := newLazyFixture(t)
	for _, key := range []string{"planner", "worker"} {
		t.Run(key, func(t *testing.T) {
			g := newGatedMCP(t, "echo")
			row := f.server(t, db.MCPServer{Name: "LazyGate", URL: g.url}, "mcp__LazyGate__echo")
			f.skill(t, "lazy-gate", "lazygate")
			if err := f.pg.ToggleVisibility(f.agentID(t, key), "mcp", row.ID, true); err != nil {
				t.Fatal(err) // directly visible too: the skill still gates it
			}
			before := f.version(t, row.ID)

			// A run that never uses the skill leaves the server and its rows alone.
			r := startLazyRun(t.Context(), key)
			r.wantLocked(t, "mcp__LazyGate__echo")
			tool := r.tools["mcp__LazyGate__echo"]
			if want := "cached mcp__LazyGate__echo" + mcpUntrustedNote; tool.Description() != want {
				t.Fatalf("placeholder description %q, want %q", tool.Description(), want)
			}
			if tool.IsReadOnly(nil) || tool.IsConcurrencySafe(nil) {
				t.Fatal("the placeholder claims to be read-only or safe to run in parallel")
			}
			if d := tool.CheckPermissions(t.Context(), nil, permission.Context{}); d.Behavior != permission.Ask {
				t.Fatalf("permission of the placeholder: %+v", d)
			}
			r.end()
			g.want(t, "run without the skill", 0, 0, 0)
			if after := f.version(t, row.ID); after != before {
				t.Fatalf("run without the skill wrote to the database: %s, was %s", after, before)
			}

			r = startLazyRun(t.Context(), key)
			for range 2 {
				if out := r.use(t, "lazy-gate"); !strings.Contains(out, "<available-deferred-tools>\nmcp__LazyGate__echo\n</") || strings.Contains(out, "could not be connected") {
					t.Fatalf("skill result does not reveal the tool: %q", out)
				}
			}
			g.want(t, "skill used twice", 1, 1, 0)
			out, _ := callLazy(t, r.search, map[string]any{"query": "select:mcp__LazyGate__echo"})
			if !strings.Contains(out, "live echo"+mcpUntrustedNote) || !strings.Contains(out, `"required":["text"]`) || strings.Contains(out, "cached") {
				t.Fatalf("search does not show the live tool: %q", out)
			}
			if out, isErr := callLazy(t, r.execute, map[string]any{"tool_name": "mcp__LazyGate__echo"}); !isErr || !strings.Contains(out, "invalid params") {
				t.Fatalf("the live schema is not enforced: %q", out)
			}
			r.wantRuns(t, "mcp__LazyGate__echo")
			r.end()
			g.want(t, "after the run", 1, 1, 1)
			if got := listMCPByName(t, f.pg, "LazyGate"); got.LastConnectOK == nil || !*got.LastConnectOK {
				t.Fatalf("health after the connect: %v", got.LastConnectOK)
			}
		})
	}
}

func TestGatedMCPConnectsOncePerRun(t *testing.T) {
	f := newLazyFixture(t)
	g := newGatedMCP(t, "echo")
	f.server(t, db.MCPServer{Name: "lazyonce", URL: g.url}, "mcp__lazyonce__echo")
	f.skill(t, "lazy-one", "[lazyonce, LazyOnce]")
	f.skill(t, "lazy-two", "lazyonce")
	// Hold the first connection until a second one arrives or had time to.
	var conns atomic.Int32
	second := make(chan struct{})
	g.set(func(method string, _ *http.Request) int {
		if method == "initialize" && conns.Add(1) == 2 {
			close(second)
		} else if method == "initialize" {
			select {
			case <-second:
			case <-time.After(300 * time.Millisecond):
			}
		}
		return 0
	})
	r := startLazyRun(t.Context(), "worker")
	defer r.end()
	var wg sync.WaitGroup
	for _, name := range []string{"lazy-one", "lazy-two", "lazy-one"} {
		wg.Go(func() {
			if out := r.use(t, name); !strings.Contains(out, "mcp__lazyonce__echo") {
				t.Errorf("%s does not reveal the tool: %q", name, out)
			}
		})
	}
	wg.Wait()
	g.want(t, "three parallel skill calls", 1, 1, 0)
	r.wantRuns(t, "mcp__lazyonce__echo")
}

// Server names are unique only with their case, and the gate ignores it.
func TestGatedMCPRowsThatDifferByCase(t *testing.T) {
	f := newLazyFixture(t)
	up, down := newGatedMCP(t, "echo"), newGatedMCP(t, "echo")
	down.set(func(string, *http.Request) int { return http.StatusInternalServerError })
	f.server(t, db.MCPServer{Name: "LazyCase", URL: down.url}, "mcp__LazyCase__echo")
	f.server(t, db.MCPServer{Name: "lazycase", URL: up.url}, "mcp__lazycase__echo")
	f.skill(t, "lazy-case", "LAZYCASE")
	r := startLazyRun(t.Context(), "worker")
	defer r.end()
	out := r.use(t, "lazy-case")
	if !strings.Contains(out, "\nmcp__lazycase__echo\n") || strings.Contains(out, "mcp__LazyCase__echo") || !strings.Contains(out, `MCP server "LazyCase" could not be connected`) {
		t.Fatalf("skill result: %q", out)
	}
	r.wantRuns(t, "mcp__lazycase__echo")
	r.wantLocked(t, "mcp__LazyCase__echo")
	down.set(nil)
	if out := r.use(t, "lazy-case"); !strings.Contains(out, "mcp__LazyCase__echo") {
		t.Fatalf("second skill call: %q", out)
	}
	r.wantRuns(t, "mcp__LazyCase__echo")
	up.want(t, "server that was up", 1, 1, 0)
}

// Without usable names of an earlier connection the server is connected at the
// start of the run, as before, and the next run is lazy.
func TestGatedMCPWithoutUsableCacheConnectsAtStart(t *testing.T) {
	f := newLazyFixture(t)
	for name, cached := range map[string][]string{
		"empty":            nil,
		"renamed":          {"mcp__lazyold__echo"},
		"one foreign name": {"mcp__lazycache__echo", "mcp__lazycache_echo"},
	} {
		t.Run(name, func(t *testing.T) {
			g := newGatedMCP(t, "echo")
			row := f.server(t, db.MCPServer{Name: "lazycache", URL: g.url}, cached...)
			f.skill(t, "lazy-cache", "lazycache")
			r := startLazyRun(t.Context(), "worker")
			g.want(t, "start of the first run", 1, 1, 0)
			if out, isErr := r.run(t, "mcp__lazycache__echo"); !isErr || !strings.Contains(out, "not unlocked") {
				t.Fatalf("ran while locked: %q", out)
			}
			if out := r.use(t, "lazy-cache"); !strings.Contains(out, "mcp__lazycache__echo") {
				t.Fatalf("skill result: %q", out)
			}
			r.wantRuns(t, "mcp__lazycache__echo")
			r.end()
			g.want(t, "end of the first run", 1, 1, 1)
			if got, _ := f.pg.MCPToolNames(row.ID); !slices.Equal(got, []string{"mcp__lazycache__echo"}) {
				t.Fatalf("cache after the first run: %v", got)
			}
			startLazyRun(t.Context(), "worker").end()
			g.want(t, "second run", 1, 1, 1)
		})
	}
}

func TestGatedMCPThatIsDown(t *testing.T) {
	f := newLazyFixture(t)
	for _, stage := range []string{"initialize", "tools/list"} {
		t.Run(stage, func(t *testing.T) {
			g := newGatedMCP(t, "echo")
			lists, closed := 0, 0
			if stage == "tools/list" {
				lists, closed = 1, 1 // a connection that cannot list its tools is closed at once
			}
			g.set(func(method string, _ *http.Request) int {
				if method == stage {
					return http.StatusInternalServerError
				}
				return 0
			})
			f.server(t, db.MCPServer{Name: "lazydown", URL: g.url}, "mcp__lazydown__echo")
			f.skill(t, "lazy-down", "[lazydown, LazyDown]") // one server, one attempt per call
			r := startLazyRun(t.Context(), "worker")
			defer r.end()

			// The history of a resumed session tries once, whatever it holds.
			for range 3 {
				r.def.UnlockSkill("lazy-down")
			}
			r.def.UnlockSkill("no-such-skill")
			g.want(t, "history replay", 1, lists, closed)

			out := r.use(t, "lazy-down")
			if !strings.Contains(out, `MCP server "lazydown" could not be connected`) || !strings.Contains(out, "load this skill again") {
				t.Fatalf("skill result does not say what to do: %q", out)
			}
			if strings.Contains(out, "remote-error-text") || strings.Contains(out, "500") || strings.Contains(out, "available-deferred-tools") {
				t.Fatalf("skill result carries the error of the server or a locked name: %q", out)
			}
			g.want(t, "skill call", 2, 2*lists, 2*closed)
			r.wantLocked(t, "mcp__lazydown__echo")
			if got := listMCPByName(t, f.pg, "lazydown"); got.LastConnectOK == nil || *got.LastConnectOK || got.LastConnectErr == nil || !strings.Contains(*got.LastConnectErr, "500") {
				t.Fatalf("health of the server that is down: %+v", got)
			} else if out := formatMCPStatus([]*db.MCPServer{got}); !strings.Contains(out, "DOWN: ") || !strings.Contains(out, "load the skill") {
				// Only a Skill call repairs this state, so the status has to ask for one.
				t.Fatalf("mcp_status does not say how the server is tried again: %q", out)
			}

			g.set(nil)
			if out := r.use(t, "lazy-down"); !strings.Contains(out, "mcp__lazydown__echo") || strings.Contains(out, "could not be connected") {
				t.Fatalf("skill result after the outage: %q", out)
			}
			r.wantRuns(t, "mcp__lazydown__echo")
			if got := listMCPByName(t, f.pg, "lazydown"); !*got.LastConnectOK {
				t.Fatal("health was not repaired")
			}
		})
	}
}

// A resumed session gets back the tools its earlier Skill calls had unlocked.
func TestGatedMCPHistoryReplayUnlocks(t *testing.T) {
	f := newLazyFixture(t)
	g := newGatedMCP(t, "echo")
	f.server(t, db.MCPServer{Name: "lazyreplay", URL: g.url}, "mcp__lazyreplay__echo")
	f.skill(t, "lazy-replay", "lazyreplay")
	r := startLazyRun(t.Context(), "worker")
	defer r.end()
	r.def.UnlockSkill("lazy-replay")
	r.def.UnlockSkill("lazy-replay")
	r.wantRuns(t, "mcp__lazyreplay__echo")
	g.want(t, "replay", 1, 1, 0)
}

func TestGatedMCPStaleCache(t *testing.T) {
	f := newLazyFixture(t)
	g := newGatedMCP(t, "echo", "fresh")
	row := f.server(t, db.MCPServer{Name: "lazystale", URL: g.url}, "mcp__lazystale__echo", "mcp__lazystale__gone")
	f.skill(t, "lazy-stale", "lazystale")
	r := startLazyRun(t.Context(), "worker")
	if out := r.use(t, "lazy-stale"); !strings.Contains(out, "<available-deferred-tools>\nmcp__lazystale__echo\n</") {
		t.Fatalf("only the tool that is cached and live may be revealed: %q", out)
	}
	r.wantRuns(t, "mcp__lazystale__echo")
	r.wantLocked(t, "mcp__lazystale__gone")
	r.end()
	if got, _ := f.pg.MCPToolNames(row.ID); !slices.Equal(got, []string{"mcp__lazystale__echo", "mcp__lazystale__fresh"}) {
		t.Fatalf("cache after the connect: %v", got)
	}
	r = startLazyRun(t.Context(), "worker")
	defer r.end()
	if r.tools["mcp__lazystale__gone"] != nil {
		t.Fatal("the next run still has the tool that is gone")
	}
	r.use(t, "lazy-stale")
	r.wantRuns(t, "mcp__lazystale__fresh")
}

// The run can end while a skill is still connecting: the harness gives up on a
// tool call at the time limit of the run, and a pause cancels the context.
func TestGatedMCPRunEndsDuringConnect(t *testing.T) {
	f := newLazyFixture(t)
	for _, stage := range []string{"initialize", "tools/list"} {
		for _, how := range []string{"cleanup", "cancelled"} {
			t.Run(stage+" "+how, func(t *testing.T) {
				g := newGatedMCP(t, "echo")
				reached := make(chan struct{})
				g.set(func(method string, r *http.Request) int {
					if method == stage {
						close(reached)
						<-r.Context().Done() // until the client gives up
						return http.StatusServiceUnavailable
					}
					return 0
				})
				row := f.server(t, db.MCPServer{Name: "lazyend", URL: g.url}, "mcp__lazyend__echo")
				f.skill(t, "lazy-end", "lazyend")
				before := f.version(t, row.ID)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				r := startLazyRun(ctx, "worker")
				defer r.end()
				done := make(chan struct{})
				go func() { defer close(done); r.use(t, "lazy-end") }()
				<-reached
				if how == "cleanup" {
					r.end()
				} else {
					cancel()
				}
				select {
				case <-done:
				case <-time.After(30 * time.Second):
					t.Fatal("the connection attempt outlived the run")
				}
				lists := 0
				if stage == "tools/list" {
					lists = 1
				}
				g.want(t, "end of the run", 1, lists, lists) // an open session is closed
				r.use(t, "lazy-end")
				g.want(t, "skill call after the end", 1, lists, lists)
				if after := f.version(t, row.ID); after != before {
					t.Fatalf("the end of the run was recorded as a state of the server: %s, was %s", after, before)
				}
			})
		}
	}
}

// A local server process that never answers dies with the run.
func TestGatedMCPProcessEndsWithTheRun(t *testing.T) {
	f := newLazyFixture(t)
	pidFile := filepath.Join(t.TempDir(), "pid")
	args, _ := json.Marshal([]string{"-c", "echo $$ > " + pidFile + ".tmp && mv " + pidFile + ".tmp " + pidFile + " && exec sleep 600"})
	f.server(t, db.MCPServer{Name: "lazyproc", Transport: "stdio", Command: "sh", Args: args}, "mcp__lazyproc__echo")
	f.skill(t, "lazy-proc", "lazyproc")
	r := startLazyRun(t.Context(), "worker")
	defer r.end()
	if _, err := os.Stat(pidFile); err == nil {
		t.Fatal("the process started before the skill was used")
	}
	done := make(chan struct{})
	go func() { defer close(done); r.use(t, "lazy-proc") }()
	var pid int
	for deadline := time.Now().Add(30 * time.Second); pid == 0; time.Sleep(5 * time.Millisecond) {
		raw, _ := os.ReadFile(pidFile)
		pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
		if time.Now().After(deadline) {
			t.Fatal("the process did not start")
		}
	}
	r.end()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the connection attempt outlived the run")
	}
	if p, err := os.FindProcess(pid); err == nil && p.Signal(syscall.Signal(0)) == nil {
		t.Fatalf("process %d is still running", pid)
	}
}

// The time limit of the connection attempt must not end the process it started.
func TestGatedMCPProcessServesAfterTheConnect(t *testing.T) {
	f := newLazyFixture(t)
	script := `read a; echo '{"jsonrpc":"2.0","id":1,"result":{}}'
read b; read c; echo '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo"}]}}'
read d; echo '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"called once"}]}}'
read e`
	args, _ := json.Marshal([]string{"-c", script})
	f.server(t, db.MCPServer{Name: "lazylocal", Transport: "stdio", Command: "sh", Args: args}, "mcp__lazylocal__echo")
	f.skill(t, "lazy-local", "lazylocal")
	r := startLazyRun(t.Context(), "worker")
	defer r.end()
	if out := r.use(t, "lazy-local"); !strings.Contains(out, "mcp__lazylocal__echo") {
		t.Fatalf("skill result: %q", out)
	}
	r.wantRuns(t, "mcp__lazylocal__echo")
}

// What is not gated, or is the browser, is connected at the start; what is
// disabled, hidden or out of reach is not there at all.
func TestLazyMCPLeavesOtherServersAlone(t *testing.T) {
	f := newLazyFixture(t)
	f.skill(t, "lazy-other", "[lazydisabled, browser]")

	global := newGatedMCP(t, "echo")
	row := f.server(t, db.MCPServer{Name: "lazyglobal", URL: global.url}, "mcp__lazyglobal__echo")
	if err := f.pg.ToggleVisibility(f.agentID(t, "worker"), "mcp", row.ID, true); err != nil {
		t.Fatal(err)
	}
	disabled, unbound := newGatedMCP(t, "echo"), newGatedMCP(t, "echo")
	off := f.server(t, db.MCPServer{Name: "lazydisabled", URL: disabled.url}, "mcp__lazydisabled__echo")
	off.Enabled = false
	if _, err := f.pg.SaveMCP(off); err != nil {
		t.Fatal(err)
	}
	f.server(t, db.MCPServer{Name: "lazyunbound", URL: unbound.url}, "mcp__lazyunbound__echo")

	browser := newGatedMCP(t, "browser_navigate")
	stock := *listMCPByName(t, f.pg, browserMCPName)
	t.Cleanup(func() { _, _ = f.pg.SaveMCP(&stock); _ = f.pg.SaveMCPTools(stock.ID, nil) })
	if _, err := f.pg.SaveMCP(&db.MCPServer{ID: stock.ID, Name: browserMCPName, Transport: "http", URL: browser.url, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := f.pg.SaveMCPTools(stock.ID, []db.MCPTool{{Name: "mcp__browser__browser_navigate"}}); err != nil {
		t.Fatal(err)
	}

	r := startLazyRun(t.Context(), "worker")
	global.want(t, "global server", 1, 1, 0)
	browser.want(t, "browser", 1, 1, 0)
	if !slices.Contains(r.def.GlobalNames, "mcp__lazyglobal__echo") {
		t.Fatalf("global names: %v", r.def.GlobalNames)
	}
	r.wantRuns(t, "mcp__lazyglobal__echo")
	out := r.use(t, "lazy-other")
	if !strings.Contains(out, "mcp__browser__browser_navigate") || strings.Contains(out, "lazydisabled") {
		t.Fatalf("skill result: %q", out)
	}
	if r.tools["mcp__lazydisabled__echo"] != nil || r.tools["mcp__lazyunbound__echo"] != nil {
		t.Fatal("a disabled or unbound server has tools in the run")
	}
	r.end()
	global.want(t, "global server after the run", 1, 1, 1)
	browser.want(t, "browser after the run", 1, 1, 1)
	disabled.want(t, "disabled server", 0, 0, 0)
	unbound.want(t, "unbound server", 0, 0, 0)
}

// In required sandbox mode the runner is asked for the tools only when the skill
// is used, and with the identity of the task.
func TestGatedMCPInTaskSandbox(t *testing.T) {
	f := newLazyFixture(t)
	runner := &testTaskMCPRunner{}
	old := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { agent.SetSandboxExecutor(old) })
	f.server(t, db.MCPServer{Name: "fixture", Transport: "stdio"}, "mcp__fixture__read")
	f.skill(t, "lazy-sandbox", "fixture")
	r := startLazyRun(agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "17"}), "worker")
	defer r.end()
	if len(runner.requests) != 0 {
		t.Fatalf("requests at the start: %+v", runner.requests)
	}
	if out := r.use(t, "lazy-sandbox"); !strings.Contains(out, "mcp__fixture__read") {
		t.Fatalf("skill result: %q", out)
	}
	if len(runner.requests) != 1 || runner.requests[0].Method != "list" || runner.task != "17" {
		t.Fatalf("task %q, requests %+v", runner.task, runner.requests)
	}
}

// toolScriptProvider is a model that makes the given tool calls, one per turn.
type toolScriptProvider struct {
	calls [][2]string // tool, input
	turn  atomic.Int64
}

func (p *toolScriptProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	if n := int(p.turn.Add(1)); n <= len(p.calls) {
		events = []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("call-%d", n), ToolName: p.calls[n-1][0]},
			{Type: llm.SEToolInputJSON, Text: p.calls[n-1][1]},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func (p *toolScriptProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// The same through the real planner round and worker run.
func TestGatedMCPInPlannerRoundAndWorkerRun(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	f := &lazyFixture{pg: s.m.pg, skillDir: t.TempDir()}
	old := agent.ToolAugment()
	t.Cleanup(func() { agent.SetToolAugment(old) })
	wireAgentAugment(f.pg, f.skillDir, nil, ExecPrivilege{}, nil)
	g := newGatedMCP(t, "echo")
	row := f.server(t, db.MCPServer{Name: "lazyrun", URL: g.url}, "mcp__lazyrun__echo")
	f.skill(t, "lazy-run", "lazyrun")
	task := s.m.List()[0]
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	useIt := [][2]string{
		{"Skill", `{"name":"lazy-run"}`},
		{"ExecuteExtraTool", `{"tool_name":"mcp__lazyrun__echo","params":{"text":"hi"}}`},
	}
	planner := func(calls [][2]string) {
		t.Helper()
		p := agent.NewPlanner(&toolScriptProvider{calls: calls}, "test-model", s.m.dir, nil, 0, 20)
		if _, _, err := p.Plan(t.Context(), taskID, s.m.Assets(), task.Store, "local evidence", nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	worker := func(calls [][2]string) {
		t.Helper()
		id, err := task.Store.AddIntent(map[string]any{"summary": "Look at the fixture"}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		intent, err := task.Store.GetNode(id)
		if err != nil || intent == nil {
			t.Fatalf("intent=%v err=%v", intent, err)
		}
		w := agent.NewWorker(&toolScriptProvider{calls: calls}, "test-model", s.m.dir, nil, 0, 20)
		if _, _, err := w.Execute(t.Context(), "work#1", taskID, s.m.Assets(), task.Store, intent, nil, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	before := f.version(t, row.ID)
	planner(nil)
	worker(nil)
	g.want(t, "runs without the skill", 0, 0, 0)
	if after := f.version(t, row.ID); after != before {
		t.Fatalf("runs without the skill wrote to the database: %s, was %s", after, before)
	}
	planner(useIt)
	g.want(t, "planner round with the skill", 1, 1, 1)
	worker(useIt)
	g.want(t, "worker run with the skill", 2, 2, 2)
	if g.counts["tools/call"] != 2 {
		t.Fatalf("tool calls: %v, want one per run", g.counts)
	}
}

// lateMCPClient answers although its run has ended.
type lateMCPClient struct {
	endRun  func()
	closed  int
	limited bool // tools/list had a time limit
}

func (c *lateMCPClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	_, c.limited = ctx.Deadline()
	c.endRun()
	return []actool.CoreTool{stubCoreTool("mcp__late__echo", "live")}, nil
}

func (c *lateMCPClient) Close() error { c.closed++; return nil }

func TestLazyMCPClosesAClientThatComesTooLate(t *testing.T) {
	t.Parallel()
	clients := &mcpClients{}
	early, late := &lateMCPClient{}, &lateMCPClient{endRun: clients.closeAll}
	if !clients.add(early) {
		t.Fatal("a running run refused its client")
	}
	tool := newLazyMCPTool(db.MCPTool{Name: "mcp__late__echo"})
	l := &lazyMCP{ctx: t.Context(), clients: clients, tools: []*lazyMCPTool{tool},
		current: func() *db.MCPServer { return &db.MCPServer{Name: "late"} },
		connect: func(context.Context, *db.MCPServer) (mcpClient, error) { return late, nil }}
	if live, ok := l.open(true); ok || len(live) != 0 {
		t.Fatalf("opened after the end of the run: %v", live)
	}
	if !late.limited {
		t.Fatal("tools/list has no time limit")
	}
	clients.closeAll()
	if early.closed != 1 || late.closed != 1 {
		t.Fatalf("closed %d and %d times, want once each", early.closed, late.closed)
	}
	if out, isErr := callLazy(t, tool, nil); !isErr {
		t.Fatalf("the tool of a closed client ran: %q", out)
	}
}

// The connection has a time limit: the operator's when it is longer than 120
// seconds, which is the default of the row.
func TestLazyMCPConnectTimeLimit(t *testing.T) {
	t.Parallel()
	for configured, want := range map[int]time.Duration{0: 120 * time.Second, 10: 120 * time.Second, 600: 600 * time.Second} {
		var left time.Duration
		dials := 0
		ctx, cancel := context.WithCancel(t.Context())
		l := &lazyMCP{ctx: ctx, clients: &mcpClients{},
			current: func() *db.MCPServer { return &db.MCPServer{Name: "limit", TimeoutSeconds: configured} },
			connect: func(ctx context.Context, _ *db.MCPServer) (mcpClient, error) {
				dials++
				deadline, _ := ctx.Deadline()
				left = time.Until(deadline)
				cancel() // no database here, so nothing may be recorded
				return nil, ctx.Err()
			}}
		if _, ok := l.open(true); ok || left > want || left < want-time.Minute {
			t.Errorf("timeout_seconds %d: %v left, want %v", configured, left, want)
		}
		if l.open(true); dials != 1 {
			t.Errorf("%d connection attempts, want none after the end of the run", dials)
		}
	}
}

// A run can last hours. The skill connects the server as the operator has it by
// then, not as it was when the run started.
func TestGatedMCPChangedDuringTheRun(t *testing.T) {
	f := newLazyFixture(t)
	save := func(t *testing.T, row *db.MCPServer) {
		t.Helper()
		if _, err := f.pg.SaveMCP(row); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("disabled", func(t *testing.T) {
		g := newGatedMCP(t, "echo")
		row := f.server(t, db.MCPServer{Name: "lazyoff", URL: g.url}, "mcp__lazyoff__echo")
		f.skill(t, "lazy-off", "lazyoff")
		r := startLazyRun(t.Context(), "worker")
		defer r.end()
		row.Enabled = false
		save(t, row)
		before := f.version(t, row.ID)
		if out := r.use(t, "lazy-off"); !strings.Contains(out, `MCP server "lazyoff" could not be connected`) {
			t.Fatalf("skill result: %q", out)
		}
		g.want(t, "disabled server", 0, 0, 0)
		r.wantLocked(t, "mcp__lazyoff__echo")
		if after := f.version(t, row.ID); after != before {
			t.Fatalf("the row of a disabled server was written: %s, was %s", after, before)
		}
		row.Enabled = true
		save(t, row)
		r.use(t, "lazy-off")
		r.wantRuns(t, "mcp__lazyoff__echo")
	})

	t.Run("moved and refreshed", func(t *testing.T) {
		old, moved := newGatedMCP(t, "echo", "legacy"), newGatedMCP(t, "echo", "scan")
		row := f.server(t, db.MCPServer{Name: "lazymove", URL: old.url}, "mcp__lazymove__echo", "mcp__lazymove__legacy")
		f.skill(t, "lazy-move", "lazymove")
		r := startLazyRun(t.Context(), "worker")
		defer r.end()
		row.URL = moved.url
		save(t, row)
		if err := (&Server{m: &Manager{pg: f.pg}}).discoverAndCacheMCP(t.Context(), row); err != nil {
			t.Fatal(err)
		}
		r.use(t, "lazy-move")
		r.wantRuns(t, "mcp__lazymove__echo")
		r.wantLocked(t, "mcp__lazymove__legacy")
		old.want(t, "old address", 0, 0, 0)
		if got, _ := f.pg.MCPToolNames(row.ID); !slices.Equal(got, []string{"mcp__lazymove__echo", "mcp__lazymove__scan"}) {
			t.Fatalf("stored names after the skill: %v", got)
		}
	})

	// The registered names hold the old name of the server, so nothing could be unlocked.
	t.Run("renamed", func(t *testing.T) {
		g := newGatedMCP(t, "echo")
		row := f.server(t, db.MCPServer{Name: "lazyname", URL: g.url}, "mcp__lazyname__echo")
		f.skill(t, "lazy-name", "lazyname")
		r := startLazyRun(t.Context(), "worker")
		defer r.end()
		row.Name = "lazyother"
		save(t, row)
		if out := r.use(t, "lazy-name"); !strings.Contains(out, "could not be connected") {
			t.Fatalf("skill result: %q", out)
		}
		g.want(t, "renamed server", 0, 0, 0)
	})
}
