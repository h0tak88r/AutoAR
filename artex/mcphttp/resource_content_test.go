package mcphttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A tools/call result may carry the file as an embedded resource (GitHub MCP
// get_file_contents does).
func TestEmbeddedResourceContent(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		result := `{"protocolVersion":"2025-11-25"}`
		switch req.Method {
		case "tools/list":
			result = `{"tools":[{"name":"get_file","inputSchema":{"type":"object"}}]}`
		case "tools/call":
			result = `{"content":[{"type":"text","text":"successfully downloaded text file"},{"type":"resource","resource":{"uri":"repo://a/b/config.yml","mimeType":"text/plain","text":"port: 8080"}}]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(mustJSON(req.ID)) + `,"result":` + result + `}`))
	}))
	defer srv.Close()
	c, err := New(context.Background(), "gh", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := c.Tools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	res, err := tools[0].Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Flatten(); !strings.Contains(got, "port: 8080") {
		t.Fatalf("file content dropped, model sees only: %q", got)
	}
}

// Call returns the text of a failed result and quotes it in the error.
func TestCallErrorWithEmbeddedResource(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		result := `{"protocolVersion":"2025-11-25"}`
		if req.Method == "tools/call" {
			result = `{"isError":true,"content":[{"type":"text","text":"failed"},{"type":"resource","resource":{"uri":"repo://log","text":"line 3: bad port"}}]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(mustJSON(req.ID)) + `,"result":` + result + `}`))
	}))
	defer srv.Close()
	c, err := New(context.Background(), "gh", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	const want = "failed\nline 3: bad port"
	got, err := c.Call(context.Background(), "get_file", map[string]any{})
	if got != want {
		t.Errorf("text = %q, want %q", got, want)
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want it to quote %q", err, want)
	}
}

func TestContentWriterSeparatesResources(t *testing.T) {
	for in, want := range map[string]string{
		`[{"text":"a"},{"text":"b"}]`:                                                      "ab",
		`[{"resource":{"text":"port: 8080"}},{"text":"done"}]`:                             "port: 8080\ndone",
		`[{"text":"a"},{"resource":{"text":"r1"}},{"text":""},{"resource":{"text":"r2"}}]`: "a\nr1\nr2",
	} {
		var blocks []contentBlock
		if err := json.Unmarshal([]byte(in), &blocks); err != nil {
			t.Fatal(err)
		}
		var w contentWriter
		for _, blk := range blocks {
			w.add(blk)
		}
		if got := w.String(); got != want {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
