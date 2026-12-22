package mcphttp

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

// A key in the path or the query of a server's address stays out of every message.
func TestErrorsHideTheKeyInTheAddress(t *testing.T) {
	const key = "made-up-key"
	hangUp := func(w http.ResponseWriter, _ *http.Request) {
		c, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = c.Close()
		}
	}
	var answer http.HandlerFunc
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, r) }))
	address := srv.URL + "/" + key + "/mcp?key=" + key
	streamable := func(raw string) error { _, err := New(t.Context(), "x", raw, nil, false, 5); return err }
	sse := func(raw string) error { _, err := NewSSE(t.Context(), "x", raw, nil, false); return err }
	for name, c := range map[string]struct {
		answer http.HandlerFunc
		dial   func(string) error
		raw    string
		want   string
	}{
		"down":      {hangUp, streamable, address, srv.URL},
		"sse, down": {hangUp, sse, address, srv.URL},
		"no scheme": {nil, streamable, "mcp.example.com/mcp?key=" + key, "absolute"},
		"not a URL": {nil, streamable, "https://mcp.example.com/%zz?key=" + key, "%zz"},
		"other origin": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://other.example.com"+r.RequestURI, 307)
		}, streamable, address, "https://other.example.com"},
		"sse, other endpoint": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "data: https://other.example.com%s\n\n", r.RequestURI)
		}, sse, address, "https://other.example.com"},
	} {
		answer = c.answer
		if err := c.dial(c.raw); err == nil || strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	c := &Client{server: "x", url: address, http: srv.Client()}
	answer = hangUp
	if _, err := c.Call(t.Context(), "search", nil); !errors.Is(err, io.EOF) || strings.Contains(err.Error(), key) {
		t.Errorf("a call: %v", err)
	}
}
