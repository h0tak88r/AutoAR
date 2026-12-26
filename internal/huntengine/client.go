package huntengine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxReply = 32 << 20

// Client calls the engine's API as AutoAR itself (RoleService).
type Client struct {
	cfg  Config
	HTTP *http.Client
}

// direct is shared by every client. The engine is a neighbour: a request through
// an outbound proxy (HTTP_PROXY) would not reach it and would show its headers.
var direct = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	return t
}()

// NewClient returns a client for the configured engine, or Load's error.
func NewClient() (*Client, error) {
	cfg, err := Load()
	if err != nil {
		return nil, err
	}
	return &Client{cfg: cfg, HTTP: &http.Client{
		Transport: direct,
		Timeout:   2 * time.Minute, // longer than any caller waits for one answer
		// The engine never redirects its API; following one could carry the
		// signed headers to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Config returns the client's configuration.
func (c *Client) Config() Config { return c.cfg }

// APIError is a non-2xx answer from the engine.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("hunt engine: HTTP %d: %s", e.Status, e.Message)
}

// JSON sends in (nil for no body) to path, e.g. "/api/tasks?limit=5", and
// decodes the reply into out (nil to ignore it).
func (c *Client) JSON(ctx context.Context, method, path string, in, out any) error {
	return c.JSONAs(ctx, "autoar", RoleService, method, path, in, out)
}

// JSONAs is JSON on behalf of a signed-in AutoAR user, so the engine records and
// checks that user, not AutoAR.
func (c *Client) JSONAs(ctx context.Context, user, role, method, path string, in, out any) error {
	raw, err := c.BytesAs(ctx, user, role, method, path, in)
	if err != nil || out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return err
	}
	return json.Unmarshal(raw, out)
}

// BytesAs is JSONAs for an answer that need not be JSON, such as a report.
func (c *Client) BytesAs(ctx context.Context, user, role, method, path string, in any) ([]byte, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.cfg.BaseURL.String(), "/")+path, body)
	if err != nil {
		return nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	c.cfg.Sign(req, user, role, time.Now())
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("hunt engine: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxReply))
	if err != nil {
		return nil, fmt.Errorf("hunt engine: %w", err)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = http.StatusText(res.StatusCode)
		}
		return nil, &APIError{Status: res.StatusCode, Message: e.Error}
	}
	return raw, nil
}
