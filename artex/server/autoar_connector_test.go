package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	normamcp "github.com/Autumn-27/norma/mcp"
)

// tryMCP asks a server for its tools as discoverAndCacheMCP does, and says why there are none.
func tryMCP(t *testing.T, s *Server, m *db.MCPServer) string {
	t.Helper()
	start := time.Now()
	ctx, cancel := context.WithTimeout(asMCPTester(t.Context()), mcpTestTimeout)
	defer cancel()
	cl, err := connectMCP(ctx, m, s.execPriv)
	if err != nil {
		return s.mcpFailure(err, m, start)
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		return s.mcpFailure(err, m, start)
	}
	names := "tools:"
	for _, tool := range ts {
		names += " " + strings.TrimPrefix(tool.Name(), normamcp.ToolName(m.Name, ""))
	}
	return names
}

func TestWhyAnMCPServerFails(t *testing.T) {
	const token = "connector-token-1"
	mcp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/web":
			_, _ = io.WriteString(w, "<html>hello "+token)
			return
		case r.URL.Path != "/mcp":
			http.Error(w, "nothing here "+token, 404)
			return
		case r.Header.Get("Authorization") != "Bearer "+token:
			http.Error(w, "bad token "+r.Header.Get("Authorization"), 401)
			return
		}
		var req struct {
			ID     *int   `json:"id"`
			Method string `json:"method"`
			Params struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == nil {
			w.WriteHeader(202)
			return
		}
		result := map[string]any{"protocolVersion": req.Params.ProtocolVersion, "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": "x", "version": "1"}}
		if req.Method == "tools/list" {
			schema := map[string]any{"type": "object"}
			result = map[string]any{"tools": []any{map[string]any{"name": "a", "inputSchema": schema}, map[string]any{"name": "b", "inputSchema": schema}}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": *req.ID, "result": result})
	}))
	defer mcp.Close()
	closed := httptest.NewServer(nil)
	closed.Close()

	test := func(m *db.MCPServer) string {
		got := tryMCP(t, &Server{}, m)
		if strings.Contains(got, token) || strings.Contains(got, "wrong-token") {
			t.Errorf("the answer shows a token: %s", got)
		}
		return got
	}
	server := func(address, auth string) *db.MCPServer {
		m := &db.MCPServer{Name: "test", Transport: "http", URL: address, Env: []byte(`{}`)}
		if auth != "" {
			m.Env, _ = json.Marshal(map[string]string{"Authorization": "Bearer " + auth})
		}
		return m
	}

	// The same guard as in a hunt: this server is on loopback.
	if got := test(server(mcp.URL+"/mcp", token)); !strings.Contains(got, "may not connect to this address") {
		t.Errorf("loopback: %s", got)
	}
	if got := test(server("http://169.254.169.254/latest/meta-data/", "")); !strings.Contains(got, "may not connect to this address") {
		t.Errorf("metadata: %s", got)
	}

	t.Setenv(mcphttp.AllowLocalTargetsEnv, "1")
	for name, c := range map[string]struct {
		m    *db.MCPServer
		want string
	}{
		"right":        {server(mcp.URL+"/mcp", token), "tools: a b"},
		"wrong token":  {server(mcp.URL+"/mcp", "wrong-token"), "refused the token (HTTP 401)"},
		"no token":     {server(mcp.URL+"/mcp", ""), "wants a token (HTTP 401)"},
		"wrong path":   {server(mcp.URL+"/", token), "no MCP at this path (HTTP 404)"},
		"a web page":   {server(mcp.URL+"/web", token), "not as an MCP server"},
		"closed":       {server(closed.URL, token), "connection refused"},
		"https":        {server(strings.Replace(mcp.URL, "http:", "https:", 1)+"/mcp", token), "speaks http"},
		"unknown name": {server("http://no-such-host.invalid/mcp", token), "host name was not found"},
		"no command":   {&db.MCPServer{Name: "test", Transport: "stdio", Command: "no-such-command-1", Env: []byte(`{"AUTH_TOKEN":"` + token + `"}`)}, "does not exist"},
	} {
		if got := test(c.m); !strings.Contains(got, c.want) {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// The switch "a person approves every call" is an interception rule: it is there before the
// server is, follows its name, and goes with it.
func TestMCPServerThatAsks(t *testing.T) {
	g, do := memberServer(t, "")
	save := func(body string) {
		t.Helper()
		if code, got := do("admin", "POST", "/api/mcp", body); code != 200 {
			t.Fatalf("save: %d %s", code, got)
		}
	}
	row := func(name string) (id int64, ask bool) {
		t.Helper()
		_, got := do("admin", "GET", "/api/mcp", "")
		var l struct{ Servers []db.MCPServer }
		if err := json.Unmarshal([]byte(got), &l); err != nil {
			t.Fatal(err)
		}
		for _, m := range l.Servers {
			if m.Name == name {
				return m.ID, *m.Ask
			}
		}
		return 0, false
	}
	asked := func(tool string) bool {
		d, ok := g.m.interceptor.MatchConnector(tool, []byte(`{}`))
		return ok && d.HumanOnly
	}
	rules := func() (n int) {
		all, err := g.m.pg.ListInterceptRules()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range all {
			if strings.Contains(r.Name, "ask-test") {
				n++
			}
		}
		return n
	}
	t.Cleanup(func() {
		for _, name := range []string{"ask-test", "ask-test.2"} {
			if id, _ := row(name); id != 0 {
				do("admin", "DELETE", fmt.Sprintf("/api/mcp/%d", id), "")
			}
		}
	})
	const server = `"transport":"http","url":"https://mcp.example.com/mcp","args":[],"env":{},"enabled":false`
	// As AutoAR up to v7.11 left them.
	if _, err := g.m.pg.CreateInterceptRule("AutoAR: never approve ask-test automatically", "tool_name", "regex", "^mcp__ask-test__", "deny", "", 999, true, false, 0, "deny"); err != nil {
		t.Fatal(err)
	}
	save(`{"name":"ask-test","ask":true,` + server + `}`)
	id, ask := row("ask-test")
	if id == 0 || !ask || !asked("mcp__ask-test__buy") || asked("mcp__ask-tests__buy") {
		t.Fatalf("server %d asks: %v", id, ask)
	}
	// Whoever says nothing about it changes nothing, and saving again makes no second rule.
	save(fmt.Sprintf(`{"id":%d,"name":"ask-test",%s}`, id, server))
	save(fmt.Sprintf(`{"id":%d,"name":"ask-test","ask":true,%s}`, id, server))
	if _, ask := row("ask-test"); !ask || rules() != 2 {
		t.Errorf("after two changes it asks: %v, %d rules", ask, rules())
	}
	save(fmt.Sprintf(`{"id":%d,"name":"ask-test.2",%s}`, id, server))
	if _, ask := row("ask-test.2"); !ask || !asked("mcp__ask-test.2__buy") || asked("mcp__ask-testx2__buy") || asked("mcp__ask-test__buy") || rules() != 1 {
		t.Errorf("under its new name it asks: %v, %d rules", ask, rules())
	}
	if code, _ := do("member", "POST", "/api/mcp", fmt.Sprintf(`{"id":%d,"name":"ask-test.2","ask":false,%s}`, id, server)); code != 403 {
		t.Errorf("a member changes it: %d", code)
	}
	save(fmt.Sprintf(`{"id":%d,"name":"ask-test.2","ask":false,%s}`, id, server))
	if _, ask := row("ask-test.2"); ask || asked("mcp__ask-test.2__buy") || rules() != 0 {
		t.Errorf("it still asks: %v, %d rules", ask, rules())
	}
	save(fmt.Sprintf(`{"id":%d,"name":"ask-test.2","ask":true,%s}`, id, server))
	if code, _ := do("admin", "DELETE", fmt.Sprintf("/api/mcp/%d", id), ""); code != 200 || rules() != 0 {
		t.Errorf("deleted: %d, %d rules left", code, rules())
	}
}
