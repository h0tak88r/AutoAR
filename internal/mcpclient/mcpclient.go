// Package mcpclient is an MCP (Model Context Protocol) client: it connects to
// the MCP servers an operator configures — the same ones they run in OpenCode or
// Claude — and exposes their tools to AutoAR's agent. Two transports are
// supported: "local" (stdio: spawn a command, speak newline-delimited JSON-RPC
// over its stdin/stdout) and "remote" (streamable HTTP: POST JSON-RPC, read a
// JSON or SSE reply). Secret values in env/headers are kept as {file:...} /
// {env:...} references and resolved only at connect time, so AutoAR never stores
// a raw secret.
package mcpclient

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// Transport kinds, matching OpenCode's config vocabulary.
const (
	TransportLocal  = "local"  // stdio: a spawned command
	TransportRemote = "remote" // streamable HTTP
)

// Server is one configured MCP server. For local servers Command (argv) and Env
// apply; for remote servers URL and Headers apply. Env and Header values may be
// {file:PATH} or {env:NAME} references, resolved at connect time.
type Server struct {
	Name    string            `json:"name"`
	Type    string            `json:"type"` // local | remote
	Command []string          `json:"command,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Enabled bool              `json:"enabled"`
}

// Tool is one tool a server advertises.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// CallResult is the text payload of a tools/call reply, flattened for the agent.
type CallResult struct {
	Text    string `json:"text"`
	IsError bool   `json:"isError"`
}

// protocolVersion is the MCP revision this client speaks.
const protocolVersion = "2025-06-18"

// defaultTimeout bounds a single connect+list or connect+call cycle.
var defaultTimeout = 45 * time.Second

// rpcRequest / rpcResponse are JSON-RPC 2.0 envelopes.
type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int            `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
	Method  string          `json:"method"` // set on server-initiated notifications
}

// transport is one live connection to a server.
type transport interface {
	// call sends a request and returns its result, skipping notifications.
	call(ctx context.Context, method string, params any) (json.RawMessage, error)
	// notify sends a fire-and-forget notification.
	notify(ctx context.Context, method string, params any) error
	close()
}

// Session is a connected server ready for tools/list and tools/call.
type Session struct {
	srv Server
	tr  transport
	mu  sync.Mutex
	id  int
}

// Connect opens a transport to srv and completes the MCP initialize handshake.
// The caller must Close the returned Session.
func Connect(ctx context.Context, srv Server) (*Session, error) {
	var (
		tr  transport
		err error
	)
	switch srv.Type {
	case TransportRemote:
		tr, err = newHTTPTransport(srv)
	case TransportLocal, "":
		tr, err = newStdioTransport(ctx, srv)
	default:
		return nil, fmt.Errorf("mcpclient: unknown transport %q", srv.Type)
	}
	if err != nil {
		return nil, err
	}
	s := &Session{srv: srv, tr: tr}
	if err := s.initialize(ctx); err != nil {
		tr.close()
		return nil, err
	}
	return s, nil
}

func (s *Session) initialize(ctx context.Context) error {
	params := map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "autoar", "version": "1"},
	}
	if _, err := s.tr.call(ctx, "initialize", params); err != nil {
		return fmt.Errorf("mcpclient: initialize %q: %w", s.srv.Name, err)
	}
	// The spec requires the initialized notification before any other request.
	_ = s.tr.notify(ctx, "notifications/initialized", map[string]any{})
	return nil
}

// ListTools returns the server's advertised tools.
func (s *Session) ListTools(ctx context.Context) ([]Tool, error) {
	raw, err := s.tr.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("mcpclient: tools/list %q: %w", s.srv.Name, err)
	}
	var out struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("mcpclient: tools/list decode %q: %w", s.srv.Name, err)
	}
	return out.Tools, nil
}

// CallTool invokes one tool and flattens its content to text.
func (s *Session) CallTool(ctx context.Context, name string, args map[string]any) (CallResult, error) {
	if args == nil {
		args = map[string]any{}
	}
	raw, err := s.tr.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return CallResult{}, fmt.Errorf("mcpclient: tools/call %s/%s: %w", s.srv.Name, name, err)
	}
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return CallResult{Text: string(raw)}, nil // hand back whatever came
	}
	var b strings.Builder
	for _, c := range out.Content {
		if c.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(c.Text)
		}
	}
	return CallResult{Text: b.String(), IsError: out.IsError}, nil
}

// Close releases the transport.
func (s *Session) Close() {
	if s != nil && s.tr != nil {
		s.tr.close()
	}
}

// nextID hands out monotonically increasing JSON-RPC ids.
func (s *Session) nextID() int { s.id++; return s.id }

// resolveSecret expands a {file:PATH} or {env:NAME} reference. A plain value is
// returned unchanged. ~ in a file path is expanded to the user's home.
func resolveSecret(v string) string {
	t := strings.TrimSpace(v)
	switch {
	case strings.HasPrefix(t, "{file:") && strings.HasSuffix(t, "}"):
		p := strings.TrimSpace(t[len("{file:") : len(t)-1])
		if strings.HasPrefix(p, "~") {
			if home, err := os.UserHomeDir(); err == nil {
				p = home + strings.TrimPrefix(p, "~")
			}
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	case strings.HasPrefix(t, "{env:") && strings.HasSuffix(t, "}"):
		return os.Getenv(strings.TrimSpace(t[len("{env:") : len(t)-1]))
	}
	return v
}

// resolveMap resolves every value in m (for env / headers at connect time).
func resolveMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = resolveSecret(v)
	}
	return out
}
