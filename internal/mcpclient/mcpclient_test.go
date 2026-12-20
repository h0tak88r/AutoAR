package mcpclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// stubMCP is a minimal streamable-HTTP MCP server for the client test: it
// answers the initialize handshake, tools/list and tools/call with single JSON
// responses, and 202s the initialized notification.
func stubMCP(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		// A notification (no id) just gets acknowledged.
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "test-session")
		reply := func(result any) {
			b, _ := json.Marshal(result)
			resp := map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": json.RawMessage(b)}
			_ = json.NewEncoder(w).Encode(resp)
		}
		switch req.Method {
		case "initialize":
			reply(map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}})
		case "tools/list":
			reply(map[string]any{"tools": []map[string]any{
				{"name": "echo", "description": "echo back the text"},
				{"name": "ping", "description": "health check"},
			}})
		case "tools/call":
			reply(map[string]any{"content": []map[string]any{
				{"type": "text", "text": "hello from stub"},
			}})
		default:
			http.Error(w, "unknown method", http.StatusBadRequest)
		}
	}))
}

func TestHTTPSessionListAndCall(t *testing.T) {
	srv := stubMCP(t)
	defer srv.Close()

	sess, err := Connect(context.Background(), Server{Name: "stub", Type: TransportRemote, URL: srv.URL})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer sess.Close()

	tools, err := sess.ListTools(context.Background())
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	if len(tools) != 2 || tools[0].Name != "echo" {
		t.Fatalf("tools: %+v", tools)
	}

	res, err := sess.CallTool(context.Background(), "echo", map[string]any{"text": "hi"})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %q", res.Text)
	}
	if res.Text != "hello from stub" {
		t.Fatalf("call text: %q", res.Text)
	}
}

func TestConnectUnknownTransport(t *testing.T) {
	if _, err := Connect(context.Background(), Server{Name: "x", Type: "carrier-pigeon"}); err == nil {
		t.Fatal("want error for unknown transport")
	}
}

func TestResolveSecretPlain(t *testing.T) {
	// A plain value is returned unchanged; a {env:...} ref is read from the env.
	if got := resolveSecret("plain"); got != "plain" {
		t.Errorf("plain: %q", got)
	}
	t.Setenv("MCP_TEST_TOKEN", "sekret")
	if got := resolveSecret("{env:MCP_TEST_TOKEN}"); got != "sekret" {
		t.Errorf("env ref: %q", got)
	}
}
