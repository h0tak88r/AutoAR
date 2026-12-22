package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLegacySSEClientDiscoverAndCall(t *testing.T) {
	var mu sync.Mutex
	var stream http.ResponseWriter
	var flusher http.Flusher
	sessions := make(map[string]bool)
	messages := make(chan []byte, 8)

	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			id := "test-session"
			mu.Lock()
			sessions[id] = true
			stream, flusher = w, w.(http.Flusher)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			fmt.Fprintf(w, "event: endpoint\ndata: %s/message?sessionId=%s\n\n", "http://"+r.Host, id)
			flusher.Flush()
			for {
				select {
				case payload := <-messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			mu.Lock()
			knownSession := sessions["test-session"]
			mu.Unlock()
			if r.URL.Query().Get("sessionId") != "test-session" || !knownSession {
				http.Error(w, "unknown session", http.StatusBadRequest)
				return
			}
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			var result any
			switch req.Method {
			case "initialize":
				result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "test", "version": "1"}}
			case "tools/list":
				result = map[string]any{"tools": []any{map[string]any{"name": "echo", "description": "echo input", "inputSchema": map[string]any{"type": "object"}}}}
			case "tools/call":
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}}
			default:
				result = map[string]any{}
			}
			resultJSON, err := json.Marshal(result)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(resultJSON)})
			mu.Lock()
			streamReady := stream != nil
			mu.Unlock()
			if streamReady {
				messages <- payload
			}
		default:
			http.NotFound(w, r)
		}
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", map[string]string{"Authorization ": "Bearer test"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tools, err := c.Tools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || !strings.Contains(tools[0].Name(), "echo") {
		t.Fatalf("unexpected tools: %#v", tools)
	}
	got, err := c.Call(ctx, "echo", map[string]any{"value": "x"})
	if err != nil || got != "ok" {
		t.Fatalf("Call() = %q, %v", got, err)
	}
}

func TestReadLimitedLine(t *testing.T) {
	short := bufio.NewReaderSize(strings.NewReader("hello\nnext\n"), 4)
	got, err := readLimitedLine(short, 16)
	if err != nil || got != "hello\n" {
		t.Fatalf("short = %q, %v", got, err)
	}
	got, err = readLimitedLine(short, 16)
	if err != nil || got != "next\n" {
		t.Fatalf("second = %q, %v", got, err)
	}

	exact := strings.Repeat("a", 7) + "\n"
	got, err = readLimitedLine(bufio.NewReaderSize(strings.NewReader(exact), 3), 8)
	if err != nil || got != exact {
		t.Fatalf("exact = %q, %v", got, err)
	}

	over := strings.Repeat("b", 8) + "\n"
	if _, err = readLimitedLine(bufio.NewReaderSize(strings.NewReader(over), 3), 8); err == nil || !strings.Contains(err.Error(), "exceeds 8 bytes") {
		t.Fatalf("over: %v", err)
	}

	got, err = readLimitedLine(bufio.NewReader(strings.NewReader("tail")), 16)
	if got != "tail" || !errors.Is(err, io.EOF) {
		t.Fatalf("eof = %q, %v", got, err)
	}
}

func TestReadSSEEndpointRejectsLongLine(t *testing.T) {
	base, err := url.Parse("https://mcp.example.com/sse")
	if err != nil {
		t.Fatal(err)
	}
	line := "data: " + strings.Repeat("a", mcpMaxRPCBytes) + "\n"
	if _, err = readSSEEndpoint(bufio.NewReader(strings.NewReader(line)), base); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("long line: %v", err)
	}
}

func TestReadSSEEndpointSameOrigin(t *testing.T) {
	base, err := url.Parse("https://mcp.example.com:8443/sse")
	if err != nil {
		t.Fatal(err)
	}
	read := func(line string) (string, error) {
		stream := "event: endpoint\ndata: " + line + "\n\n"
		return readSSEEndpoint(bufio.NewReader(strings.NewReader(stream)), base)
	}
	for _, line := range []string{
		"/message?sessionId=1",
		"https://mcp.example.com:8443/message",
		"HTTPS://MCP.EXAMPLE.COM:8443/message",
		"//mcp.example.com:8443/message",
	} {
		got, err := read(line)
		if err != nil {
			t.Errorf("%q: %v", line, err)
			continue
		}
		u, err := url.Parse(got)
		if err != nil || !sameOrigin(base, u) {
			t.Errorf("%q: resolved to %q, not the configured origin", line, got)
		}
	}
	for _, line := range []string{
		"https://evil.example/message",
		"http://mcp.example.com:8443/message",
		"https://mcp.example.com:444/message",
		"//evil.example/message",
		"http://user:pass@mcp.example.com:8443/message",
		"ftp://mcp.example.com/message",
	} {
		if got, err := read(line); err == nil {
			t.Errorf("%q: accepted as %q, want a refusal", line, got)
		}
	}
}

func TestReadSSEEndpointDefaultPort(t *testing.T) {
	base, err := url.Parse("https://mcp.example.com/sse")
	if err != nil {
		t.Fatal(err)
	}
	stream := "data: https://mcp.example.com:443/message\n\n"
	if _, err := readSSEEndpoint(bufio.NewReader(strings.NewReader(stream)), base); err != nil {
		t.Fatalf("explicit default port refused: %v", err)
	}
}

func TestParseMCPURL(t *testing.T) {
	for _, raw := range []string{"ftp://x/y", "not-a-url", "http:///nohost", ""} {
		if _, err := parseMCPURL(raw); err == nil {
			t.Errorf("%q accepted, want a refusal", raw)
		}
	}
	for _, raw := range []string{"http://x/y", "https://x:8443/y"} {
		if _, err := parseMCPURL(raw); err != nil {
			t.Errorf("%q refused: %v", raw, err)
		}
	}
}

func TestLegacySSERefusesCrossOriginEndpoint(t *testing.T) {
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: endpoint\ndata: http://evil.invalid/message\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false); err == nil {
		t.Fatal("cross-origin SSE endpoint accepted")
	}
}

func TestMCPClientRefusesCrossOriginRedirect(t *testing.T) {
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
	}))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer src.Close()

	base, err := url.Parse(src.URL + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{CheckRedirect: redirectPolicy(base)}
	resp, err := hc.Get(src.URL + "/sse")
	if err == nil {
		resp.Body.Close()
		t.Fatal("cross-origin redirect accepted")
	}
	if hits != 0 {
		t.Fatalf("redirect target was reached %d times", hits)
	}
}

func TestMCPClientAllowsSameOriginRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/sse2", http.StatusFound)
	})
	mux.HandleFunc("/sse2", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	base, err := url.Parse(srv.URL + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{CheckRedirect: redirectPolicy(base)}
	resp, err := hc.Get(srv.URL + "/sse")
	if err != nil {
		t.Fatalf("same-origin redirect refused: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestLegacySSECloseUnblocksPendingCall(t *testing.T) {
	messages := make(chan []byte, 4)
	callPosted := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: endpoint\ndata: /msg\n\n")
		w.(http.Flusher).Flush()
		for {
			select {
			case payload := <-messages:
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	})
	mux.HandleFunc("/msg", func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.WriteHeader(http.StatusAccepted)
		if req.Method == "initialize" {
			raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"protocolVersion": "2024-11-05"}})
			messages <- raw
			return
		}
		if req.Method == "tools/call" {
			select {
			case <-callPosted:
			default:
				close(callPosted)
			}
		}
	})
	srv := newLocalMCPServer(t, mux)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatalf("NewSSE: %v", err)
	}

	defer c.Close()
	callDone := make(chan error, 1)
	go func() {
		_, err := c.Call(ctx, "t", nil)
		callDone <- err
	}()

	select {
	case <-callPosted:
	case err := <-callDone:
		t.Fatalf("Call returned before server received tools/call: %v", err)
	case <-ctx.Done():
		t.Fatalf("waiting for tools/call: %v", ctx.Err())
	}
	_ = c.Close()

	select {
	case err := <-callDone:
		if err == nil {
			t.Fatal("expected error when SSE client is closed mid-call")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("pending Call hung after Close()")
	}

	// Subsequent call on closed stream must also fail immediately, not hang.
	afterDone := make(chan error, 1)
	go func() {
		_, err := c.Call(ctx, "t", nil)
		afterDone <- err
	}()
	select {
	case err := <-afterDone:
		if err == nil {
			t.Fatal("expected error calling closed SSE client")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("subsequent Call on closed SSE client hung")
	}
}

func TestNewSSERespectsHandshakeContext(t *testing.T) {
	release := make(chan struct{})
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("NewSSE ignored handshake context deadline")
	}
}
