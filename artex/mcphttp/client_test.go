package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Scope the loopback opt-in to a single fixture. Other tests may need the
// default policy, and a developer may explicitly disable loopback in their shell.
func newLocalMCPServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	t.Setenv(AllowLocalTargetsEnv, "1")
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

// The handshake and discovery still exercise real HTTP. Only the delayed
// response runs under synctest, where socket I/O would stop the fake clock.
type delayedCallTransport struct{ delay time.Duration }

func (d delayedCallTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return nil, err
	}
	if req.Method != "tools/call" {
		return nil, fmt.Errorf("unexpected method %q", req.Method)
	}
	select {
	case <-r.Context().Done():
		return nil, r.Context().Err()
	case <-time.After(d.delay):
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"done"}]}}`, req.ID)
		return w.Result(), nil
	}
}

func TestStreamableClientRequestTimeout(t *testing.T) {
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"t","version":"0"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"slow_call","description":"slow","inputSchema":{"type":"object"}}]}}`, req.ID)
		default:
			http.NotFound(w, r)
		}
	}))

	for _, tc := range []struct {
		name               string
		seconds            int
		delay, wantElapsed time.Duration
	}{
		{"short timeout", 1, 3 * time.Second, time.Second},
		{"long timeout", 10, 3 * time.Second, 3 * time.Second},
		{"long timeout exceeded", 10, 11 * time.Second, 10 * time.Second},
		{"default timeout", 0, 3 * time.Second, 3 * time.Second},
		{"default timeout exceeded", 0, 121 * time.Second, 120 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			c, err := New(ctx, "t", srv.URL, nil, false, tc.seconds)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer c.Close()
			if _, err := c.Tools(ctx); err != nil {
				t.Fatalf("tools/list: %v", err)
			}
			c.http.CloseIdleConnections()
			c.http.Transport = delayedCallTransport{tc.delay}
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				got, err := c.Call(t.Context(), "slow_call", nil)
				if elapsed := time.Since(start); elapsed != tc.wantElapsed {
					t.Fatalf("Call took %v, want %v (err=%v)", elapsed, tc.wantElapsed, err)
				}
				if tc.wantElapsed < tc.delay {
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("Call error = %v, want context.DeadlineExceeded", err)
					}
				} else if err != nil || got != "done" {
					t.Fatalf("Call = %q, %v, want done", got, err)
				}
			})
		})
	}
}

// initRequest captures what the client sent for one MCP request.
type initRequest struct {
	method, header, bodyVersion string
}

func recordRequest(r *http.Request) (rpcRequest, initRequest) {
	var req rpcRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	rec := initRequest{method: req.Method, header: r.Header.Get("MCP-Protocol-Version")}
	if p, ok := req.Params.(map[string]any); ok {
		rec.bodyVersion, _ = p["protocolVersion"].(string)
	}
	return req, rec
}

// TestStreamableClientProtocolVersions uses spec-shaped servers that each support
// one version: they answer initialize with their own version, accept a request
// without MCP-Protocol-Version, and reject any other header value. The client
// must send no version header on initialize and the negotiated one afterwards.
func TestStreamableClientProtocolVersions(t *testing.T) {
	for _, supported := range []string{"2025-11-25", "2025-06-18", "2025-03-26"} {
		t.Run(supported, func(t *testing.T) {
			var seen []initRequest
			srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				req, rec := recordRequest(r)
				seen = append(seen, rec)
				if rec.header != "" && rec.header != supported {
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, `{"code":"UNSUPPORTED_PROTOCOL_VERSION"}`)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch req.Method {
				case "initialize":
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":%q,"capabilities":{},"serverInfo":{"name":"t","version":"0"}}}`, req.ID, supported)
				case "notifications/initialized":
					w.WriteHeader(http.StatusAccepted)
				case "tools/list":
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[]}}`, req.ID)
				default:
					http.NotFound(w, r)
				}
			}))

			c, err := New(context.Background(), "t", srv.URL, nil, false, 0)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer c.Close()
			if _, err := c.Tools(context.Background()); err != nil {
				t.Fatalf("tools/list: %v", err)
			}
			if c.protocol != supported {
				t.Fatalf("negotiated protocol = %q", c.protocol)
			}
			var inits int
			for _, rec := range seen {
				if rec.method == "initialize" {
					inits++
					if rec.header != "" {
						t.Fatalf("initialize carried MCP-Protocol-Version %q", rec.header)
					}
					if rec.bodyVersion != protocolVersion {
						t.Fatalf("initialize offered %q, want %q", rec.bodyVersion, protocolVersion)
					}
					continue
				}
				if rec.header != supported {
					t.Fatalf("%s carried MCP-Protocol-Version %q, want %q", rec.method, rec.header, supported)
				}
			}
			if inits != 1 {
				t.Fatalf("initialize attempts = %d, want 1", inits)
			}
		})
	}
}

func TestStreamableClientHostOverrideAcrossSession(t *testing.T) {
	type observed struct {
		method string
		host   string
		header string
	}
	var seen []observed
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := r.Method
		var req rpcRequest
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&req)
			method = req.Method
		}
		seen = append(seen, observed{method: method, host: r.Host, header: r.Header.Get("X-MCP-Test")})
		w.Header().Set("Content-Type", "application/json")
		switch method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "session-1")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"t","version":"0"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}}`, req.ID)
		case "tools/call":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"ok"}]}}`, req.ID)
		default:
			http.NotFound(w, r)
		}
	}))

	c, err := New(context.Background(), "t", srv.URL, map[string]string{
		"Host":       "127.0.0.1:9876",
		"X-MCP-Test": "header-preserved",
	}, false, 0)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if _, err := c.Tools(context.Background()); err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	if got, err := c.Call(context.Background(), "echo", map[string]any{}); err != nil || got != "ok" {
		t.Fatalf("tools/call = %q, %v", got, err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	wantMethods := []string{"initialize", "notifications/initialized", "tools/list", "tools/call", http.MethodDelete}
	if len(seen) != len(wantMethods) {
		t.Fatalf("requests = %+v, want %d methods", seen, len(wantMethods))
	}
	for i, want := range wantMethods {
		if seen[i].method != want {
			t.Errorf("request %d method = %q, want %q", i, seen[i].method, want)
		}
		if seen[i].host != "127.0.0.1:9876" {
			t.Errorf("%s Host = %q, want override", seen[i].method, seen[i].host)
		}
		if seen[i].header != "header-preserved" {
			t.Errorf("%s X-MCP-Test = %q", seen[i].method, seen[i].header)
		}
	}
}

// TestStreamableClientVersionRejectionForms keeps the fallback loop honest for
// servers that reject the initialize body version instead of negotiating: an
// HTTP 400 "Unsupported protocol version", the JSON-RPC -32602 error from the
// spec's example, and an unrelated failure that must not trigger a retry.
func TestStreamableClientVersionRejectionForms(t *testing.T) {
	cases := []struct {
		name     string
		reject   func(w http.ResponseWriter, id int)
		fallback bool
	}{
		{"http 400", func(w http.ResponseWriter, _ int) {
			http.Error(w, "Bad Request: Unsupported protocol version", http.StatusBadRequest)
		}, true},
		{"json-rpc -32602", func(w http.ResponseWriter, id int) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32602,"message":"Unsupported protocol version","data":{"supported":["2025-06-18"],"requested":"2025-11-25"}}}`, id)
		}, true},
		{"unrelated 401", func(w http.ResponseWriter, _ int) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var inits []initRequest
			var after []initRequest
			srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				req, rec := recordRequest(r)
				if req.Method == "initialize" {
					inits = append(inits, rec)
					if rec.bodyVersion != "2025-06-18" {
						tc.reject(w, req.ID)
						return
					}
				} else {
					after = append(after, rec)
				}
				w.Header().Set("Content-Type", "application/json")
				switch req.Method {
				case "initialize":
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"t","version":"0"}}}`, req.ID)
				case "notifications/initialized":
					w.WriteHeader(http.StatusAccepted)
				default:
					http.NotFound(w, r)
				}
			}))

			c, err := New(context.Background(), "t", srv.URL, nil, false, 0)
			for _, rec := range inits {
				if rec.header != "" {
					t.Fatalf("initialize carried MCP-Protocol-Version %q", rec.header)
				}
			}
			if !tc.fallback {
				if err == nil {
					_ = c.Close()
					t.Fatal("expected connect error")
				}
				if len(inits) != 1 {
					t.Fatalf("unrelated error retried: %d initialize attempts", len(inits))
				}
				return
			}
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer c.Close()
			if len(inits) != 2 || inits[0].bodyVersion != protocolVersion || inits[1].bodyVersion != "2025-06-18" {
				t.Fatalf("fallback attempts = %+v", inits)
			}
			if c.protocol != "2025-06-18" {
				t.Fatalf("negotiated protocol = %q", c.protocol)
			}
			if len(after) == 0 || after[0].method != "notifications/initialized" || after[0].header != "2025-06-18" {
				t.Fatalf("requests after initialize = %+v", after)
			}
		})
	}
}

func TestDecodeRPCCapsBody(t *testing.T) {
	ok := `{"jsonrpc":"2.0","id":1,"result":{}}`
	got, err := decodeRPC(strings.NewReader(ok))
	if err != nil || got == nil || got.ID != 1 {
		t.Fatalf("small body: got=%+v err=%v", got, err)
	}
	if _, err := decodeRPC(strings.NewReader(strings.Repeat("x", mcpMaxRPCBytes+1))); err == nil {
		t.Fatal("oversize body must fail")
	}
}

func TestParseSSECapsPayload(t *testing.T) {
	chunk := strings.Repeat("a", 64*1024)
	var b strings.Builder
	for b.Len() <= mcpMaxRPCBytes {
		b.WriteString("data: ")
		b.WriteString(chunk)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	if _, err := parseSSE(strings.NewReader(b.String()), 1); err == nil {
		t.Fatal("oversize SSE payload must fail")
	}
}

func TestStreamableClientSSEContentType(t *testing.T) {
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "Text/Event-Stream; charset=utf-8")
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"serverInfo\":{\"name\":\"t\",\"version\":\"0\"}}}\n\n", req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/call":
			w.Header().Set("Content-Type", "text/event-stream-other")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"json-ok"}]}}`, req.ID)
		default:
			http.NotFound(w, r)
		}
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := New(ctx, "t", srv.URL, nil, false, 0)
	if err != nil {
		t.Fatalf("connect with mixed-case SSE Content-Type: %v", err)
	}
	defer c.Close()
	got, err := c.Call(ctx, "ping", nil)
	if err != nil || got != "json-ok" {
		t.Fatalf("Call with non-SSE prefix subtype = %q, %v; want json-ok, nil", got, err)
	}
}
