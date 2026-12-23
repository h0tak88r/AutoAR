package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/mcphttp"
)

func TestConnectorTest(t *testing.T) {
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

	s := &Server{autoar: testAutoARMode("")}
	test := func(role string, body map[string]any) (int, string) {
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, signAs(httptest.NewRequest("POST", "/api/mcp/test", strings.NewReader(string(b))), "alice", role, time.Now()))
		if strings.Contains(w.Body.String(), token) || strings.Contains(w.Body.String(), "wrong-token") {
			t.Errorf("the answer shows a token: %s", w.Body)
		}
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	server := func(address, auth string) map[string]any {
		env := map[string]string{}
		if auth != "" {
			env["Authorization"] = "Bearer " + auth
		}
		return map[string]any{"transport": "http", "url": address, "env": env}
	}

	if code, _ := test("member", server(mcp.URL+"/mcp", token)); code != 403 {
		t.Errorf("a member's test answered %d", code)
	}
	// The same guard as in a hunt: this server is on loopback.
	if _, got := test("admin", server(mcp.URL+"/mcp", token)); !strings.Contains(got, "may not connect to this address") {
		t.Errorf("loopback: %s", got)
	}
	if _, got := test("admin", server("http://169.254.169.254/latest/meta-data/", "")); !strings.Contains(got, "may not connect to this address") {
		t.Errorf("metadata: %s", got)
	}

	t.Setenv(mcphttp.AllowLocalTargetsEnv, "1")
	for name, c := range map[string]struct {
		body map[string]any
		want string
	}{
		"right":        {server(mcp.URL+"/mcp", token), `{"ok":true,"tools":["a","b"]}`},
		"wrong token":  {server(mcp.URL+"/mcp", "wrong-token"), "refused the token (HTTP 401)"},
		"no token":     {server(mcp.URL+"/mcp", ""), "wants a token (HTTP 401)"},
		"wrong path":   {server(mcp.URL+"/", token), "no MCP at this path (HTTP 404)"},
		"a web page":   {server(mcp.URL+"/web", token), "not as an MCP server"},
		"closed":       {server(closed.URL, token), "connection refused"},
		"https":        {server(strings.Replace(mcp.URL, "http:", "https:", 1)+"/mcp", token), "speaks http"},
		"unknown name": {server("http://no-such-host.invalid/mcp", token), "host name was not found"},
		"no command":   {map[string]any{"transport": "stdio", "command": "no-such-command-1", "env": map[string]string{"AUTH_TOKEN": token}}, "does not exist"},
	} {
		if code, got := test("admin", c.body); code != 200 || !strings.Contains(got, c.want) {
			t.Errorf("%s: %d %s", name, code, got)
		}
	}
}
