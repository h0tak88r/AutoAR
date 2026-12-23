package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpAnswer is a small MCP server with two tools: "show" answers what it was started with
// or called with, "hang" does not answer. ok is false when nothing is to be sent.
func mcpAnswer(line []byte, shown string) (answer []byte, ok bool) {
	var q struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params struct {
			ProtocolVersion string `json:"protocolVersion"`
			Name            string `json:"name"`
		} `json:"params"`
	}
	if json.Unmarshal(line, &q) != nil || q.ID == 0 || q.Params.Name == "hang" {
		return nil, false
	}
	result := map[string]any{"protocolVersion": q.Params.ProtocolVersion, "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": "x", "version": "1"}}
	switch q.Method {
	case "tools/list":
		schema := map[string]any{"type": "object"}
		result = map[string]any{"tools": []any{map[string]any{"name": "show", "inputSchema": schema}, map[string]any{"name": "hang", "inputSchema": schema}}}
	case "tools/call":
		result = map[string]any{"content": []any{map[string]any{"type": "text", "text": shown}}}
	}
	answer, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
	return answer, true
}

// TestMCPCommand is no test: the others start it as an MCP server over stdio.
func TestMCPCommand(t *testing.T) {
	if os.Getenv("TEST_MCP_KEY") == "" {
		t.Skip("only as a command")
	}
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		if a, ok := mcpAnswer(in.Bytes(), os.Args[len(os.Args)-1]+" "+os.Getenv("TEST_MCP_KEY")); ok {
			fmt.Printf("%s\n", a)
		}
	}
	os.Exit(0)
}

// testMCPs are one server of every type, each with a key that it shows again.
func testMCPs(t *testing.T) []*db.MCPServer {
	t.Helper()
	t.Setenv(mcphttp.AllowLocalTargetsEnv, "1")
	stream := make(chan []byte, 8)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		a, ok := mcpAnswer(body, "http "+r.Header.Get("X-Key"))
		if !ok && strings.Contains(string(body), "hang") {
			<-r.Context().Done()
		} else if !ok {
			w.WriteHeader(202)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(a)
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: endpoint\ndata: /messages\n\n")
		for {
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case a := <-stream:
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", a)
			}
		}
	})
	mux.HandleFunc("POST /messages", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(202)
		if a, ok := mcpAnswer(body, "sse "+r.Header.Get("X-Key")); ok {
			stream <- a
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal([]string{"-test.run=^TestMCPCommand$", "--", "two words"})
	return []*db.MCPServer{
		{Name: "hunt-command", Transport: "stdio", Command: self, Args: args, Env: json.RawMessage(`{"TEST_MCP_KEY":"key-1"}`), TimeoutSeconds: 1, Description: "Shows\n things."},
		{Name: "hunt-http", Transport: "http", URL: srv.URL + "/mcp", Env: json.RawMessage(`{"X-Key":"key-2"}`), TimeoutSeconds: 1},
		{Name: "hunt-sse", Transport: "sse", URL: srv.URL + "/events", Env: json.RawMessage(`{"X-Key":"key-3"}`), TimeoutSeconds: 1, Description: "Events."},
	}
}

var shownByMCP = map[string]string{"hunt-command": "two words key-1", "hunt-http": "http key-2", "hunt-sse": "sse key-3"}

func callMCPTool(t *testing.T, ts []actool.CoreTool, name string) string {
	t.Helper()
	i := slices.IndexFunc(ts, func(tool actool.CoreTool) bool { return tool.Name() == name })
	if i < 0 {
		t.Fatalf("there is no tool %s", name)
	}
	res, err := ts[i].Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res.Flatten()
}

func TestMCPServersOfEveryType(t *testing.T) {
	for _, m := range testMCPs(t) {
		cl, err := connectMCPInTime(t.Context(), m, ExecPrivilege{})
		if err != nil {
			t.Errorf("%s: %v", m.Name, err)
			continue
		}
		ts, err := cl.Tools(t.Context())
		if err != nil || len(ts) != 2 {
			t.Fatalf("%s has %d tools, %v", m.Name, len(ts), err)
		}
		if got := callMCPTool(t, ts, "mcp__"+m.Name+"__show"); got != shownByMCP[m.Name] {
			t.Errorf("%s shows %q", m.Name, got)
		}
		start := time.Now()
		if got := callMCPTool(t, ts, "mcp__"+m.Name+"__hang"); !strings.Contains(got, "did not answer within 1 seconds") && m.Transport != "http" || time.Since(start) > 10*time.Second {
			t.Errorf("%s hangs: %q after %s", m.Name, got, time.Since(start))
		}
		// The next call works again.
		if got := callMCPTool(t, ts, "mcp__"+m.Name+"__show"); got != shownByMCP[m.Name] {
			t.Errorf("%s shows %q after a call that hung", m.Name, got)
		}
		_ = cl.Close()
	}
}

func TestConnectorTestNamesTheTools(t *testing.T) {
	s := &Server{autoar: testAutoARMode("")}
	for _, m := range testMCPs(t) {
		b, _ := json.Marshal(m)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, signAs(httptest.NewRequest("POST", "/api/mcp/test", strings.NewReader(string(b))), "alice", "admin", time.Now()))
		if got := strings.TrimSpace(w.Body.String()); got != `{"ok":true,"tools":["show","hang"]}` {
			t.Errorf("%s: %s", m.Name, got)
		}
	}
}

// An agent that may see the servers has their tools, and reads what they are for.
func TestAgentsGetTheMCPServers(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	worker, err := pg.GetAgentByKey("worker")
	if err != nil {
		t.Fatal(err)
	}
	servers := testMCPs(t)
	for _, m := range servers {
		m.Enabled = true
		if m.ID, err = pg.SaveMCP(m); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteMCP(m.ID) })
		if err := pg.ToggleVisibility(worker.ID, "mcp", m.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	wireAgentAugment(pg, t.TempDir(), nil, ExecPrivilege{}, nil)
	t.Cleanup(func() { agent.SetToolAugment(nil) })
	ts, def, cleanup := agent.ToolAugment()(context.Background(), "worker")
	defer cleanup()
	for _, m := range servers {
		if got := callMCPTool(t, ts, "mcp__"+m.Name+"__show"); got != shownByMCP[m.Name] {
			t.Errorf("%s shows %q", m.Name, got)
		}
	}
	if !strings.Contains(def.SkillIndex, "\n- mcp__hunt-command__*: Shows things.\n- mcp__hunt-sse__*: Events.") || strings.Contains(def.SkillIndex, "hunt-http") {
		t.Errorf("the agent reads %q", def.SkillIndex)
	}
	// A test of the same server keeps the names of its tools.
	m := servers[0]
	if err := pg.SaveMCPTools(m.ID, nil); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg}, autoar: testAutoARMode("")}
	ts, err = s.mcpTools(t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	s.keepMCPTools(m, ts)
	if names, _ := pg.MCPToolNames(m.ID); !slices.Equal(names, []string{"mcp__hunt-command__hang", "mcp__hunt-command__show"}) {
		t.Errorf("remembered: %v", names)
	}
}

// Behind the scope guard TLS ends at the recording proxy, so a command has to trust it.
func TestMCPCommandTrustsTheRecorder(t *testing.T) {
	recorderCA.Store(func() string { return "/data/ca.pem" })
	t.Cleanup(func() { recorderCA.Store(func() string { return "" }) })
	if env := trustRecorder(ExecPrivilege{}, map[string]string{}); len(env) != 0 {
		t.Errorf("without a guard: %v", env)
	}
	env := trustRecorder(ExecPrivilege{NetGID: 20000}, map[string]string{"SSL_CERT_FILE": "/own.pem"})
	if env["NODE_EXTRA_CA_CERTS"] != "/data/ca.pem" || env["SSL_CERT_FILE"] != "/own.pem" {
		t.Errorf("behind the guard: %v", env)
	}
}

func TestCommandTesterHasAUser(t *testing.T) {
	if _, ok := commandTester.UID(); !ok {
		t.Error("no user is left for it")
	}
}
