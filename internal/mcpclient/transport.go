package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// ---- stdio transport (local servers) ----

type stdioTransport struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
	mu  sync.Mutex
	id  int
}

func newStdioTransport(ctx context.Context, srv Server) (*stdioTransport, error) {
	if len(srv.Command) == 0 {
		return nil, fmt.Errorf("mcpclient: local server %q has no command", srv.Name)
	}
	// Detached from ctx so the process lives for the whole session; close() kills it.
	cmd := exec.Command(srv.Command[0], srv.Command[1:]...)
	cmd.Env = os.Environ()
	for k, v := range resolveMap(srv.Env) {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("mcpclient: start %q: %w", srv.Name, err)
	}
	r := bufio.NewReaderSize(out, 1<<20)
	return &stdioTransport{cmd: cmd, in: in, out: r}, nil
}

func (t *stdioTransport) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.id++
	id := t.id
	if err := t.write(rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params}); err != nil {
		return nil, err
	}
	// Read until the response with our id arrives (skip notifications / other ids).
	type result struct {
		raw json.RawMessage
		err error
	}
	ch := make(chan result, 1)
	go func() {
		for {
			line, err := t.out.ReadBytes('\n')
			if len(line) > 0 {
				var resp rpcResponse
				if json.Unmarshal(bytes.TrimSpace(line), &resp) == nil && resp.ID != nil && *resp.ID == id {
					if resp.Error != nil {
						ch <- result{err: fmt.Errorf("rpc error %d: %s", resp.Error.Code, resp.Error.Message)}
						return
					}
					ch <- result{raw: resp.Result}
					return
				}
			}
			if err != nil {
				ch <- result{err: fmt.Errorf("mcpclient: read: %w", err)}
				return
			}
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		return r.raw, r.err
	}
}

func (t *stdioTransport) notify(ctx context.Context, method string, params any) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.write(rpcRequest{JSONRPC: "2.0", Method: method, Params: params})
}

func (t *stdioTransport) write(req rpcRequest) error {
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = t.in.Write(b)
	return err
}

func (t *stdioTransport) close() {
	_ = t.in.Close()
	if t.cmd.Process != nil {
		_ = t.cmd.Process.Kill()
	}
	_ = t.cmd.Wait()
}

// ---- streamable HTTP transport (remote servers) ----

type httpTransport struct {
	url     string
	headers map[string]string
	client  *http.Client
	mu      sync.Mutex
	session string
	id      int
}

func newHTTPTransport(srv Server) (*httpTransport, error) {
	if strings.TrimSpace(srv.URL) == "" {
		return nil, fmt.Errorf("mcpclient: remote server %q has no url", srv.Name)
	}
	return &httpTransport{
		url:     srv.URL,
		headers: resolveMap(srv.Headers),
		client:  &http.Client{Timeout: defaultTimeout},
	}, nil
}

func (t *httpTransport) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	t.mu.Lock()
	t.id++
	id := t.id
	t.mu.Unlock()
	body, err := t.post(ctx, rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return nil, err
	}
	resp, err := findResponse(body, id)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("rpc error %d: %s", resp.Error.Code, resp.Error.Message)
	}
	return resp.Result, nil
}

func (t *httpTransport) notify(ctx context.Context, method string, params any) error {
	_, err := t.post(ctx, rpcRequest{JSONRPC: "2.0", Method: method, Params: params})
	return err
}

// post sends one JSON-RPC message and returns the raw response body (JSON or SSE).
func (t *httpTransport) post(ctx context.Context, req rpcRequest) ([]byte, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range t.headers {
		hr.Header.Set(k, v)
	}
	t.mu.Lock()
	sess := t.session
	t.mu.Unlock()
	if sess != "" {
		hr.Header.Set("Mcp-Session-Id", sess)
	}
	resp, err := t.client.Do(hr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if s := resp.Header.Get("Mcp-Session-Id"); s != "" {
		t.mu.Lock()
		t.session = s
		t.mu.Unlock()
	}
	if resp.StatusCode == http.StatusAccepted {
		return nil, nil // notification acknowledged
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcpclient: http %d: %s", resp.StatusCode, strings.TrimSpace(clip(string(data), 300)))
	}
	return data, nil
}

// findResponse extracts the JSON-RPC response with id from a body that is either
// a single JSON object or an SSE stream of "data: {json}" lines.
func findResponse(body []byte, id int) (*rpcResponse, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var resp rpcResponse
		if err := json.Unmarshal(trimmed, &resp); err != nil {
			return nil, fmt.Errorf("mcpclient: decode: %w", err)
		}
		return &resp, nil
	}
	// SSE: scan data: lines for the matching id.
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload[0] != '{' {
			continue
		}
		var resp rpcResponse
		if json.Unmarshal([]byte(payload), &resp) == nil && resp.ID != nil && *resp.ID == id {
			return &resp, nil
		}
	}
	return nil, fmt.Errorf("mcpclient: no response for id %d", id)
}

func (t *httpTransport) close() {}

// clip truncates s to n runes with an ellipsis.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
