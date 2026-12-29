package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// listTools runs Tools against a server that answers tools/list with page(cursor)
// and returns the tool names, joined.
func listTools(t *testing.T, page func(cursor string) string, timeout ...time.Duration) (string, error) {
	t.Helper()
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		result := `{"protocolVersion":"2025-11-25"}`
		if req.Method == "tools/list" {
			result = page(req.Params.Cursor)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, result)
	}))
	c, err := New(context.Background(), "s", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range timeout {
		c.http.Timeout = d
	}
	tools, err := c.Tools(context.Background())
	var names []string
	for _, tool := range tools {
		names = append(names, strings.TrimPrefix(tool.Name(), "mcp__s__"))
	}
	return strings.Join(names, " "), err
}

func TestToolsReadsEveryPage(t *testing.T) {
	pages := map[string]string{
		"":   `{"tools":[{"name":"a"},{"name":"b"}],"nextCursor":"p2"}`,
		"p2": `{"tools":[],"nextCursor":"p3"}`, // an empty page is not the end
		"p3": `{"tools":[{"name":"c"}]}`,
	}
	got, err := listTools(t, func(cursor string) string { return pages[cursor] })
	if err != nil || got != "a b c" {
		t.Fatalf("tools %q, err %v; want a b c", got, err)
	}
}

// The server is untrusted: it must not keep the client asking for pages.
func TestToolsStopsOnEndlessPages(t *testing.T) {
	got, err := listTools(t, func(string) string { return `{"tools":[{"name":"a"}],"nextCursor":"again"}` })
	if err != nil || got != "a" {
		t.Errorf("server that ignores the cursor: tools %q, err %v; want a", got, err)
	}
	n := 0
	got, err = listTools(t, func(string) string {
		n++
		return fmt.Sprintf(`{"tools":[{"name":"t%d"}],"nextCursor":"c%d"}`, n, n)
	})
	if err == nil || got != "" || n != mcpMaxToolPages {
		t.Errorf("endless new cursors: tools %q, err %v after %d pages, want only an error after %d", got, err, n, mcpMaxToolPages)
	}
	n = 0
	big := strings.Repeat("x", mcpMaxRPCBytes/2)
	got, err = listTools(t, func(string) string {
		n++
		return fmt.Sprintf(`{"tools":[{"name":"t%d","description":%q}],"nextCursor":"c%d"}`, n, big, n)
	})
	if err == nil || got != "" || n != 2 {
		t.Errorf("large pages: tools %q, err %v after %d pages, want only an error after 2", got, err, n)
	}
}

// Each page is fast enough, but all of them share the time limit of one request.
func TestToolsPagesShareOneTimeLimit(t *testing.T) {
	var n atomic.Int32
	got, err := listTools(t, func(string) string {
		time.Sleep(50 * time.Millisecond)
		i := n.Add(1)
		return fmt.Sprintf(`{"tools":[{"name":"t%d"}],"nextCursor":"c%d"}`, i, i)
	}, 500*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) || got != "" || n.Load() >= mcpMaxToolPages {
		t.Errorf("tools %q, err %v after %d pages, want a timeout before %d", got, err, n.Load(), mcpMaxToolPages)
	}
}
