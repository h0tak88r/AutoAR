// Package mcphttp contains remote Streamable HTTP and legacy SSE MCP clients.
//
// The core mcp package only speaks stdio; this adapts an HTTP/JSON-RPC MCP server
// to the same tool.CoreTool shape (mcp__server__tool) WITHOUT touching the SDK.
// It implements the MCP "Streamable HTTP" transport: JSON-RPC over HTTP POST, with
// the server free to answer either as application/json or a text/event-stream (SSE)
// carrying the response. Custom headers (e.g. Authorization) come from the MCP
// row's env map, so a bearer token is configured as {"Authorization":"Bearer …"}.
package mcphttp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/internal/dataenvelope"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const protocolVersion = "2025-11-25"
const legacySSEProtocolVersion = "2024-11-05"

// mcpMaxRPCBytes is the largest JSON-RPC response (JSON body or SSE data
// payload) the client will buffer. A remote MCP server is untrusted.
const mcpMaxRPCBytes = 8 << 20

// mcpMaxToolPages is the most tools/list pages the client requests.
const mcpMaxToolPages = 100

// mcpDefaultTimeout bounds a request when the server has no timeout of its own.
const mcpDefaultTimeout = 120 * time.Second

// mcpCloseTimeout bounds the best-effort session DELETE in Close. It is a
// variable so tests can shrink it.
var mcpCloseTimeout = 5 * time.Second

// ToolName mirrors mcp.ToolName so remote tools share the mcp__server__tool scheme.
func ToolName(server, name string) string { return "mcp__" + server + "__" + name }

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message) }

// Client is a connection to one remote MCP server. New uses Streamable HTTP;
// NewSSE uses the legacy GET /sse + POST /message transport.
type Client struct {
	server  string
	url     string
	headers map[string]string
	http    *http.Client

	mu        sync.Mutex
	nextID    int
	sessionID string
	// closed is set by Close; a session renewal that finishes after
	// Close must not install (and leak) a fresh session.
	closed bool
	// initialized is set once initialize succeeds. Until then the
	// MCP-Protocol-Version header is omitted: the spec requires it on requests
	// after initialization, and the offered version already travels in the
	// initialize body.
	initialized bool
	// renewing makes concurrent calls that find the session expired share one
	// renewal. It is a one-slot lock that a cancelled call can stop waiting for.
	renewing chan struct{}

	// legacySSE is the pre-2025 MCP SSE transport used by servers such as GSL5.
	legacySSE    bool
	messageURL   string
	streamBody   io.ReadCloser
	streamCtx    context.Context
	streamCancel context.CancelFunc
	streamDone   chan struct{}
	legacyMu     sync.Mutex
	pendingMu    sync.Mutex
	pending      map[int]chan *rpcResponse
	streamErr    chan error
	protocol     string
}

func normalizeHeaders(headers map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		clean := strings.TrimSpace(key)
		if clean == "" || strings.ContainsAny(clean, "\r\n") {
			return nil, fmt.Errorf("invalid HTTP header name %q", key)
		}
		out[clean] = value
	}
	return out, nil
}

// applyHeaders attaches configured headers to a request. Go's HTTP transport
// ignores Header["Host"]; the virtual host must be set on Request.Host.
func applyHeaders(req *http.Request, headers map[string]string) {
	for key, value := range headers {
		if strings.EqualFold(key, "Host") {
			req.Host = value
			continue
		}
		req.Header.Set(key, value)
	}
}

// originKey returns the scheme, host and effective port of u, in a form two
// URLs can be compared with. Empty means u is not an absolute http(s) URL with
// a host.
func originKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	var port string
	switch scheme {
	case "http":
		port = "80"
	case "https":
		port = "443"
	default:
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	if p := u.Port(); p != "" {
		port = p
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// sameOrigin reports whether u has the same scheme, host and effective port as
// base.
func sameOrigin(base, u *url.URL) bool {
	key := originKey(base)
	return key != "" && key == originKey(u)
}

// redirectPolicy refuses a redirect that leaves the origin of the configured
// endpoint, so a remote MCP server cannot retarget authenticated requests.
func redirectPolicy(base *url.URL) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("mcp: stopped after 10 redirects")
		}
		if !sameOrigin(base, req.URL) {
			return fmt.Errorf("mcp: refusing a redirect to another origin: %s", nameable(req.URL))
		}
		return nil
	}
}

// nameable is what a message may say of an address. Many servers keep a key in the
// path or the query, and a message reaches agents, everybody who reads a hunt, and
// the log.
func nameable(u *url.URL) string { return u.Scheme + "://" + u.Host }

// hideAddress cuts the address in a request's error down to that.
func hideAddress(err error) error {
	var failed *url.Error
	if errors.As(err, &failed) {
		u, perr := url.Parse(failed.URL)
		failed.URL = ""
		if perr == nil {
			failed.URL = nameable(u)
		}
	}
	return err
}

// parseMCPURL parses and validates a configured MCP endpoint URL.
func parseMCPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("mcp url: %w", hideAddress(err))
	}
	if originKey(u) == "" {
		return nil, errors.New("mcp url must be an absolute http or https URL with a host")
	}
	return u, nil
}

// New connects to a remote MCP endpoint and performs the initialize handshake.
// headers are sent on every request (Authorization, custom API keys, …).
// When insecure is true, TLS certificate verification is skipped so servers that
// present a self-signed certificate can still be reached (issue #108).
// timeoutSeconds bounds each request (handshake, tools/list, one tools/call); 0
// falls back to the 120s default. Analysis servers with minutes-long tool calls
// raise it per server.
func New(ctx context.Context, server, url string, headers map[string]string, insecure bool, timeoutSeconds int) (*Client, error) {
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	timeout := mcpDefaultTimeout
	if timeoutSeconds > 0 {
		timeout = time.Duration(timeoutSeconds) * time.Second
	}
	base, err := parseMCPURL(url)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: timeout, CheckRedirect: redirectPolicy(base), Transport: mcpTransport(insecure)}
	c := &Client{
		server:   server,
		url:      url,
		headers:  cleanHeaders,
		http:     hc,
		protocol: protocolVersion,
		renewing: make(chan struct{}, 1),
	}
	if err := c.initialize(ctx); err != nil {
		c.releaseFailedSession(ctx)
		return nil, err
	}
	return c, nil
}

// NewSSE connects to the legacy MCP SSE transport: a long-lived GET /sse
// announces a per-session POST /message endpoint, while JSON-RPC responses are
// delivered asynchronously as SSE message events.
func NewSSE(ctx context.Context, server, sseURL string, headers map[string]string, insecure bool) (*Client, error) {
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	base, err := parseMCPURL(sseURL)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{CheckRedirect: redirectPolicy(base), Transport: mcpTransport(insecure)} // the SSE stream is intentionally long-lived.
	streamCtx, cancel := context.WithCancel(context.Background())
	// Honor ctx during the initial GET /sse + endpoint handshake without
	// tying the long-lived SSE stream lifetime to the handshake context.
	stopHandshake := context.AfterFunc(ctx, cancel)
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, sseURL, nil)
	if err != nil {
		stopHandshake()
		cancel()
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	applyHeaders(req, cleanHeaders)
	resp, err := hc.Do(req)
	if err != nil {
		stopHandshake()
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, hideAddress(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := readSnippet(resp.Body)
		resp.Body.Close()
		stopHandshake()
		cancel()
		return nil, fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, snippet)
	}
	reader := bufio.NewReader(resp.Body)
	endpoint, err := readSSEEndpoint(reader, base)
	if err != nil {
		resp.Body.Close()
		stopHandshake()
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if !stopHandshake() {
		resp.Body.Close()
		cancel()
		return nil, ctx.Err()
	}
	c := &Client{
		server:       server,
		url:          sseURL,
		headers:      cleanHeaders,
		http:         hc,
		legacySSE:    true,
		messageURL:   endpoint,
		streamBody:   resp.Body,
		streamCtx:    streamCtx,
		streamCancel: cancel,
		streamDone:   make(chan struct{}),
		pending:      make(map[int]chan *rpcResponse),
		streamErr:    make(chan error, 1),
		protocol:     legacySSEProtocolVersion,
	}
	go c.readLegacySSE(reader)
	if err := c.initialize(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// readLimitedLine reads one line, delimiter included, and refuses a line
// longer than max. ReadString would buffer the whole line, and a legacy SSE
// peer can withhold the newline.
func readLimitedLine(r *bufio.Reader, max int) (string, error) {
	if max < 0 {
		max = 0
	}
	var b strings.Builder
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > max || b.Len() > max-len(frag) {
			return "", fmt.Errorf("mcp sse line exceeds %d bytes", max)
		}
		b.Write(frag)
		if err == nil || !errors.Is(err, bufio.ErrBufferFull) || len(frag) == 0 {
			return b.String(), err
		}
	}
}

// readSSEEndpoint reads the message endpoint announced by the SSE stream. The
// endpoint must stay on the origin of the configured SSE URL: the POSTs that
// follow carry the operator's headers, and a remote server must not be able to
// retarget them.
func readSSEEndpoint(r *bufio.Reader, base *url.URL) (string, error) {
	for {
		line, err := readLimitedLine(r, mcpMaxRPCBytes)
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		candidate := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if candidate == "" {
			continue
		}
		u, err := url.Parse(candidate)
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint URL: %w", hideAddress(err))
		}
		if u.User != nil {
			return "", errors.New("mcp sse endpoint must not carry userinfo")
		}
		abs := u
		if !u.IsAbs() {
			abs = base.ResolveReference(u)
		}
		if !sameOrigin(base, abs) {
			return "", fmt.Errorf("mcp sse endpoint %q is not on the configured origin", nameable(abs))
		}
		return abs.String(), nil
	}
}

func (c *Client) readLegacySSE(r *bufio.Reader) {
	defer close(c.streamDone)
	for {
		line, err := readLimitedLine(r, mcpMaxRPCBytes)
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				select {
				case c.streamErr <- err:
				default:
				}
			}
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var response rpcResponse
		if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &response); err != nil || response.ID == 0 {
			continue
		}
		c.pendingMu.Lock()
		ch := c.pending[response.ID]
		delete(c.pending, response.ID)
		c.pendingMu.Unlock()
		if ch != nil {
			ch <- &response
		}
	}
}

func (c *Client) initialize(ctx context.Context) error {
	versions := []string{protocolVersion, "2025-06-18"}
	if c.legacySSE {
		versions = []string{legacySSEProtocolVersion}
	}
	for i, version := range versions {
		c.mu.Lock()
		c.protocol = version
		c.mu.Unlock()
		result, err := c.call(ctx, "initialize", map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "artex", "version": "0.2"},
		})
		if err != nil {
			if i+1 < len(versions) && isUnsupportedVersion(err) {
				continue
			}
			return err
		}
		var negotiated struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		c.mu.Lock()
		if json.Unmarshal(result, &negotiated) == nil && negotiated.ProtocolVersion != "" {
			c.protocol = negotiated.ProtocolVersion
		}
		c.initialized = true
		c.mu.Unlock()
		return c.notify(ctx, "notifications/initialized", map[string]any{})
	}
	return fmt.Errorf("mcp: no supported protocol version")
}

// isUnsupportedVersion reports whether err is a server rejecting the offered
// protocol version: the spec's "Unsupported protocol version" (JSON-RPC -32602,
// or an HTTP 400 on the MCP-Protocol-Version header) or the
// UNSUPPORTED_PROTOCOL_VERSION code some servers return instead.
func isUnsupportedVersion(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unsupported protocol version") ||
		strings.Contains(msg, "unsupported_protocol_version")
}

// Tools lists the server's tools and adapts them to CoreTools.
func (c *Client) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	out := []actool.CoreTool{}
	params := map[string]any{}
	names, cursors := map[string]bool{}, map[string]bool{}
	size := 0
	// One time limit for all pages, or a slow server could multiply it.
	timeout := mcpDefaultTimeout
	if c.http.Timeout > 0 {
		timeout = c.http.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for range mcpMaxToolPages {
		raw, err := c.call(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		if size += len(raw); size > mcpMaxRPCBytes {
			return nil, fmt.Errorf("mcp: tool list exceeds %d bytes", mcpMaxRPCBytes)
		}
		var res struct {
			Tools      []remoteTool `json:"tools"`
			NextCursor string       `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, err
		}
		for _, rt := range res.Tools {
			if !names[rt.Name] {
				names[rt.Name] = true
				out = append(out, c.wrap(rt))
			}
		}
		// A server that ignores the cursor sends the same page and cursor again.
		if res.NextCursor == "" || cursors[res.NextCursor] {
			return out, nil
		}
		cursors[res.NextCursor] = true
		params = map[string]any{"cursor": res.NextCursor}
	}
	return nil, fmt.Errorf("mcp: tool list has more than %d pages", mcpMaxToolPages)
}

type remoteTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (c *Client) wrap(rt remoteTool) actool.CoreTool {
	schema := rt.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	full := ToolName(c.server, rt.Name)
	return actool.Build(actool.Spec{
		Name:        full,
		Description: rt.Description,
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("call MCP tool " + full + "?")
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			params := map[string]any{"name": rt.Name}
			if trimmed := bytes.TrimSpace(in); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
				if !json.Valid(trimmed) {
					return actool.Errorf(actool.Capture(tc, "Error: invalid MCP tool arguments JSON")), nil
				}
				params["arguments"] = json.RawMessage(trimmed)
			}
			raw, err := c.call(ctx, "tools/call", params)
			if err != nil {
				return actool.Errorf(actool.Capture(tc, "Error: "+sanitizeMCPToolOutput(err.Error()))), nil
			}
			var res struct {
				Content    []contentBlock  `json:"content"`
				Structured json.RawMessage `json:"structuredContent"`
				IsError    bool            `json:"isError"`
			}
			if err := json.Unmarshal(raw, &res); err != nil {
				return actool.Errorf(actool.Capture(tc, "Error: bad MCP response: "+sanitizeMCPToolOutput(err.Error()))), nil
			}
			var b contentWriter
			hasText := false
			for _, blk := range res.Content {
				b.add(blk)
				hasText = hasText || blk.Text != "" || blk.Resource.Text != ""
				b.addNote(blk.note())
				if b.Len() > mcpMaxRPCBytes {
					break
				}
			}
			if s := string(res.Structured); !hasText && s != "null" {
				b.addNote(s)
			}
			// Sanitize BEFORE Capture so both the inline result returned to the model
			// and any spilled output file on disk have forged data-envelope markers
			// and smuggled Unicode/chat-template controls neutralized.
			text := sanitizeMCPToolOutput(b.String())
			// Consistent with built-in/custom tools: oversized output goes through Capture —
			// truncated at the session's MaxOutputChars (default 30000), and when
			// ToolOutputDir is configured the full output spills to disk leaving only the
			// head + pointer, so a large MCP result does not flood the context whole.
			return actool.Result{Content: []llm.ContentBlock{llm.TextBlock(actool.Capture(tc, text))}, IsError: res.IsError}, nil
		},
	})
}

// sanitizeMCPToolOutput neutralizes forged ARTEX_DATA boundary markers
// (including confusable and invisible-rune variants), strips smuggled Unicode
// tag/bidi runes, and breaks chat-template control tokens in remote MCP tool
// output before it reaches the agent or spills to disk.
func sanitizeMCPToolOutput(s string) string {
	return dataenvelope.SanitizeUntrustedText(s)
}

// contentBlock is one block of a tools/call result. An embedded resource, such
// as a file a server returns, carries its text one level down.
type contentBlock struct {
	Type     looseString `json:"type"`
	Text     string      `json:"text"`
	MimeType looseString `json:"mimeType"`
	Name     looseString `json:"name"`
	URI      looseString `json:"uri"`
	Resource struct {
		Text     string      `json:"text"`
		URI      looseString `json:"uri"`
		MimeType looseString `json:"mimeType"`
		Blob     isString    `json:"blob"`
	} `json:"resource"`
}

// looseString is a string that only a note uses. Any other JSON type reads as
// "", so that a wrong one does not discard the text of the result.
type looseString string

func (s *looseString) UnmarshalJSON(data []byte) error {
	var v string
	_ = json.Unmarshal(data, &v)
	*s = looseString(v)
	return nil
}

// isString tells whether a JSON value is a string, an empty one included.
type isString bool

func (s *isString) UnmarshalJSON(data []byte) error {
	*s = len(data) > 0 && data[0] == '"'
	return nil
}

// note names a block that has no text, so that the model does not take the
// result for an empty one. It is "" for the other blocks.
func (b contentBlock) note() string {
	switch {
	case b.Type == "image" || b.Type == "audio":
		return fmt.Sprintf("[%s %s: content not shown]", b.Type, b.MimeType)
	case b.Type == "resource_link":
		return fmt.Sprintf("[resource link %s: %s]", b.Name, b.URI)
	case b.Type == "resource" && bool(b.Resource.Blob):
		return fmt.Sprintf("[binary resource %s %s: content not shown]", b.Resource.MimeType, b.Resource.URI)
	}
	return ""
}

// contentWriter joins the blocks of a result. Text blocks are concatenated as
// they come; a resource is kept on its own lines.
type contentWriter struct {
	strings.Builder
	afterResource bool
}

func (w *contentWriter) add(blk contentBlock) {
	for i, s := range []string{blk.Text, blk.Resource.Text} {
		if s == "" {
			continue
		}
		resource := i == 1
		if w.Len() > 0 && (resource || w.afterResource) {
			w.WriteByte('\n')
		}
		w.WriteString(s)
		w.afterResource = resource
	}
}

// addNote writes a note, or structured content, on its own line.
// One that does not fit in the size limit is left out.
func (w *contentWriter) addNote(note string) {
	if note == "" || w.Len()+1+len(note) > mcpMaxRPCBytes {
		return
	}
	if w.Len() > 0 {
		w.WriteByte('\n')
	}
	w.WriteString(note)
	w.afterResource = true
}

// Call invokes one tool and returns the concatenated text of its content blocks
// (ScopeSentry answers with a single JSON text block). Unlike the CoreTool wrapper
// from Tools(), this bypasses the agent permission (AskUser) layer — it is meant
// for backend batch jobs (e.g. asset sync) that call MCP tools programmatically.
func (c *Client) Call(ctx context.Context, tool string, args any) (string, error) {
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": tool, "arguments": args})
	if err != nil {
		return "", err
	}
	var res struct {
		Content []contentBlock `json:"content"`
		IsError bool           `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("bad MCP response: %w", err)
	}
	var text contentWriter
	for _, blk := range res.Content {
		text.add(blk)
	}
	if res.IsError {
		return text.String(), fmt.Errorf("mcp tool %q error: %s", tool, text.String())
	}
	return text.String(), nil
}

// Close terminates the MCP session best-effort (DELETE with the session id, per the
// Streamable HTTP spec). Servers that don't track sessions simply ignore it.
func (c *Client) Close() error {
	if c.legacySSE {
		if c.streamCancel != nil {
			c.streamCancel()
		}
		if c.streamBody != nil {
			_ = c.streamBody.Close()
		}
		select {
		case <-c.streamDone:
		case <-time.After(time.Second):
		}
		return nil
	}
	c.mu.Lock()
	sid := c.sessionID
	c.sessionID = "" // claim it: a second Close must not re-send the DELETE
	c.closed = true
	c.mu.Unlock()
	if sid == "" {
		return nil
	}
	// Bound the DELETE separately: c.http.Timeout is the per-request tool
	// timeout (120s by default, raisable to minutes), which would let a
	// silent server stall shutdown for that long.
	ctx, cancel := context.WithTimeout(context.Background(), mcpCloseTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Mcp-Session-Id", sid)
	applyHeaders(req, c.headers)
	if resp, err := c.http.Do(req); err == nil {
		resp.Body.Close()
	}
	return nil
}

// --- JSON-RPC over Streamable HTTP ---

func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	c.mu.Unlock()
	resp, err := c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params}, true)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("mcp: empty response for %s", method)
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	return resp.Result, nil
}

func (c *Client) notify(ctx context.Context, method string, params any) error {
	_, err := c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", Method: method, Params: params}, false)
	return err
}

// roundTrip sends one JSON-RPC frame. A server that restarted or dropped the
// session answers 404, and the Streamable HTTP spec then requires a new session:
// it is opened once and the frame, which the server did not process, is sent again.
func (c *Client) roundTrip(ctx context.Context, body rpcRequest, expectResp bool) (*rpcResponse, error) {
	if c.legacySSE {
		return c.legacyRoundTrip(ctx, body, expectResp)
	}
	resp, expired, err := c.post(ctx, body, expectResp)
	if expired == "" || body.Method == "initialize" || body.Method == "notifications/initialized" {
		return resp, err
	}
	if c.http != nil && c.http.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.http.Timeout)
		defer cancel()
	}
	if rerr := c.renewSession(ctx, expired); rerr != nil {
		return nil, fmt.Errorf("mcp: session expired, renewal failed: %w", rerr)
	}
	resp, _, err = c.post(ctx, body, expectResp)
	return resp, err
}

// renewSession replaces the expired session, unless another call already did.
// The handshake runs on a separate Client, so calls in flight never see a
// half-open session and a failed renewal is tried again by the next call.
func (c *Client) renewSession(ctx context.Context, expired string) error {
	select {
	case c.renewing <- struct{}{}:
		defer func() { <-c.renewing }()
	case <-ctx.Done():
		return ctx.Err()
	}
	c.mu.Lock()
	closed := c.closed
	renewed := c.sessionID != expired
	c.mu.Unlock()
	if closed {
		return errors.New("mcp: client is closed")
	}
	if renewed {
		return nil
	}
	fresh := &Client{server: c.server, url: c.url, headers: c.headers, http: c.http}
	if err := fresh.initialize(ctx); err != nil {
		fresh.releaseFailedSession(ctx)
		return err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		cctx, cancel := context.WithTimeout(context.Background(), mcpCloseTimeout)
		defer cancel()
		fresh.closeSession(cctx)
		return errors.New("mcp: client is closed")
	}
	c.sessionID, c.protocol = fresh.sessionID, fresh.protocol
	c.mu.Unlock()
	return nil
}

// releaseFailedSession sends a bounded best-effort DELETE when an initialize
// handshake fails after the server already allocated a session id.
func (c *Client) releaseFailedSession(ctx context.Context) {
	c.mu.Lock()
	hasSession := c.sessionID != ""
	c.mu.Unlock()
	if !hasSession {
		return
	}
	cleanupTimeout := mcpCloseTimeout
	if c.http != nil && c.http.Timeout > 0 && c.http.Timeout < cleanupTimeout {
		cleanupTimeout = c.http.Timeout
	}
	if ctx.Err() != nil {
		go func() {
			cctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
			defer cancel()
			c.closeSession(cctx)
		}()
		return
	}
	cctx, cancel := context.WithTimeout(ctx, cleanupTimeout)
	defer cancel()
	c.closeSession(cctx)
}

func (c *Client) closeSession(ctx context.Context) {
	c.mu.Lock()
	sid := c.sessionID
	initialized, version := c.initialized, c.protocol
	c.mu.Unlock()
	if sid == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, nil)
	if err != nil {
		return
	}
	if initialized && version != "" {
		req.Header.Set("MCP-Protocol-Version", version)
	}
	applyHeaders(req, c.headers)
	req.Header.Set("Mcp-Session-Id", sid)
	if resp, err := c.http.Do(req); err == nil {
		resp.Body.Close()
	}
}

// post POSTs one JSON-RPC frame. When expectResp is false (a notification) the
// server replies 202 Accepted with no body. Otherwise the reply is parsed from JSON
// or from an SSE stream, whichever the server chose. expired is the session id the
// frame carried when the server answered 404 to it, "" otherwise.
func (c *Client) post(ctx context.Context, body rpcRequest, expectResp bool) (_ *rpcResponse, expired string, _ error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(data))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	c.mu.Lock()
	sid := c.sessionID
	initialized, version := c.initialized, c.protocol
	c.mu.Unlock()
	if initialized && version != "" {
		req.Header.Set("MCP-Protocol-Version", version)
	}
	applyHeaders(req, c.headers)
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, "", hideAddress(err)
	}
	defer resp.Body.Close()

	// Capture the session id the server assigns on initialize.
	if sid == "" {
		if got := resp.Header.Get("Mcp-Session-Id"); got != "" {
			c.mu.Lock()
			c.sessionID = got
			c.mu.Unlock()
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp.StatusCode == http.StatusNotFound {
			expired = sid
		}
		return nil, expired, fmt.Errorf("mcp http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	if !expectResp {
		return nil, "", nil // notification — no JSON-RPC body to parse
	}
	if mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err == nil && mediaType == "text/event-stream" {
		out, err := parseSSE(resp.Body, body.ID)
		return out, "", err
	}
	out, err := decodeRPC(resp.Body)
	return out, "", err
}

// decodeRPC reads one JSON-RPC response, refusing a body larger than
// mcpMaxRPCBytes so a remote server cannot force an unbounded allocation.
func decodeRPC(r io.Reader) (*rpcResponse, error) {
	data, err := io.ReadAll(io.LimitReader(r, mcpMaxRPCBytes+1))
	if err != nil {
		return nil, fmt.Errorf("mcp: read json response: %w", err)
	}
	if len(data) > mcpMaxRPCBytes {
		return nil, fmt.Errorf("mcp: json response exceeds %d bytes", mcpMaxRPCBytes)
	}
	var out rpcResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("mcp: decode json response: %w", err)
	}
	return &out, nil
}

// legacyRoundTrip posts to the endpoint announced by GET /sse. The HTTP POST
// only acknowledges receipt; the JSON-RPC response arrives on the SSE stream.
func (c *Client) legacyRoundTrip(ctx context.Context, body rpcRequest, expectResp bool) (*rpcResponse, error) {
	// Serializing calls keeps the first implementation deterministic while the
	// shared SSE reader still handles asynchronous delivery.
	c.legacyMu.Lock()
	defer c.legacyMu.Unlock()

	select {
	case <-c.streamDone:
		select {
		case err := <-c.streamErr:
			return nil, fmt.Errorf("mcp sse stream: %w", err)
		default:
			return nil, errors.New("mcp sse stream closed")
		}
	default:
	}

	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var responseCh chan *rpcResponse
	if expectResp {
		responseCh = make(chan *rpcResponse, 1)
		c.pendingMu.Lock()
		c.pending[body.ID] = responseCh
		c.pendingMu.Unlock()
		defer func() {
			c.pendingMu.Lock()
			delete(c.pending, body.ID)
			c.pendingMu.Unlock()
		}()
	}
	postCtx, postCancel := context.WithCancel(ctx)
	defer postCancel()
	if c.streamCtx != nil {
		stopPost := context.AfterFunc(c.streamCtx, postCancel)
		defer stopPost()
	}
	req, err := http.NewRequestWithContext(postCtx, http.MethodPost, c.messageURL, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	applyHeaders(req, c.headers)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, hideAddress(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	if !expectResp {
		return nil, nil
	}
	select {
	case response := <-responseCh:
		return response, nil
	case err := <-c.streamErr:
		select {
		case response := <-responseCh:
			return response, nil
		default:
		}
		return nil, fmt.Errorf("mcp sse stream: %w", err)
	case <-c.streamDone:
		select {
		case response := <-responseCh:
			return response, nil
		default:
		}
		select {
		case err := <-c.streamErr:
			return nil, fmt.Errorf("mcp sse stream: %w", err)
		default:
			return nil, errors.New("mcp sse stream closed")
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// parseSSE reads an SSE stream and returns the first data frame that is a JSON-RPC
// response matching wantID (server-to-client requests/notifications are skipped).
func parseSSE(r io.Reader, wantID int) (*rpcResponse, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	var dataBuf strings.Builder
	flush := func() (*rpcResponse, bool) {
		if dataBuf.Len() == 0 {
			return nil, false
		}
		payload := dataBuf.String()
		dataBuf.Reset()
		var out rpcResponse
		if err := json.Unmarshal([]byte(payload), &out); err != nil {
			return nil, false
		}
		if out.ID != wantID {
			return nil, false
		}
		return &out, true
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" { // event boundary
			if resp, ok := flush(); ok {
				return resp, nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataBuf.WriteString(strings.TrimSpace(line[len("data:"):]))
			if dataBuf.Len() > mcpMaxRPCBytes {
				return nil, fmt.Errorf("mcp: sse payload exceeds %d bytes", mcpMaxRPCBytes)
			}
		}
	}
	if resp, ok := flush(); ok {
		return resp, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("mcp: no matching response in event stream")
}

// readSnippet returns the start of an error response body, quoted: the body is
// remote input and ends up in log lines and the health status, where a raw CR
// or LF would let the server forge a line.
func readSnippet(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 2048))
	return strconv.Quote(strings.TrimSpace(string(b)))
}
