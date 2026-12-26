// Package ghidra is a thin client for the ghidra-headless-rest sidecar, which
// wraps Ghidra analyzeHeadless behind a local REST API. The sidecar analyzes
// uploaded binaries; it never executes them.
//
// The service is optional. Set ARTEX_GHIDRA_URL (for example
// http://ghidra:9090) to enable it; ARTEX_GHIDRA_API_KEY adds a bearer token
// for deployments that put the sidecar behind an authenticating proxy. Without
// a URL the agent tools report that the service is not configured.
package ghidra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxResponseBytes bounds what a single call may pull into memory. Decompiled
// functions are the largest legitimate payload; anything above this is a
// misconfigured endpoint, not a result the model could use.
const maxResponseBytes = 8 << 20

// DefaultMaxUploadBytes caps binary uploads on the client side, matching the
// sidecar overlay's MAX_UPLOAD_SIZE (512 MiB).
const DefaultMaxUploadBytes int64 = 512 << 20

// ErrNotConfigured is returned when ARTEX_GHIDRA_URL is empty.
var ErrNotConfigured = errors.New("ghidra sidecar is not configured: set ARTEX_GHIDRA_URL")

// Client talks to one ghidra-headless-rest instance.
type Client struct {
	baseURL        string
	baseParsed     *url.URL
	baseErr        error
	apiKey         string
	maxUploadBytes int64
	http           *http.Client
}

// shared is the client of the current settings. Each client has a connection pool
// of its own, so one per call would leave an idle connection behind every time.
var shared struct {
	sync.Mutex
	url, key string
	client   *Client
}

// FromEnv returns the client for ARTEX_GHIDRA_URL and ARTEX_GHIDRA_API_KEY. The
// same client is returned until one of them changes.
func FromEnv() *Client {
	url, key := os.Getenv("ARTEX_GHIDRA_URL"), os.Getenv("ARTEX_GHIDRA_API_KEY")
	shared.Lock()
	defer shared.Unlock()
	if shared.client != nil {
		if shared.url == url && shared.key == key {
			return shared.client
		}
		shared.client.http.CloseIdleConnections()
	}
	shared.url, shared.key, shared.client = url, key, New(url, key)
	return shared.client
}

func ghidraTransport() *http.Transport {
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		clone := t.Clone()
		clone.Proxy = nil
		return clone
	}
	return &http.Transport{Proxy: nil}
}

func parseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid ghidra URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("ghidra URL scheme %q is not allowed (only http and https)", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("ghidra URL must include a host")
	}
	if u.User != nil {
		return nil, errors.New("ghidra URL must not contain embedded credentials; use ARTEX_GHIDRA_API_KEY")
	}
	return u, nil
}

func sameOriginURL(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

// New builds a client for baseURL. An empty baseURL yields a disabled client
// whose every call returns ErrNotConfigured.
func New(baseURL, apiKey string) *Client {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	c := &Client{
		baseURL:        trimmed,
		apiKey:         strings.TrimSpace(apiKey),
		maxUploadBytes: DefaultMaxUploadBytes,
	}
	if trimmed != "" {
		c.baseParsed, c.baseErr = parseBaseURL(trimmed)
	}
	// No client-wide timeout: analysis is asynchronous, but a single decompile
	// of a large function can still run for minutes. Callers pass a context
	// with the deadline they can afford. Proxy is disabled and cross-host
	// redirects are refused so requests and bearer tokens never leave the
	// configured sidecar origin.
	c.http = &http.Client{
		Transport: ghidraTransport(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("ghidra: stopped after 5 redirects")
			}
			if !sameOriginURL(c.baseParsed, req.URL) {
				return fmt.Errorf("ghidra: refusing redirect to different host %s", req.URL.Host)
			}
			return nil
		},
	}
	return c
}

// Configured reports whether a base URL is set.
func (c *Client) Configured() bool { return c != nil && c.baseURL != "" }

// BaseURL is the configured endpoint, for diagnostics.
func (c *Client) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.baseURL
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body io.Reader, contentType string) (json.RawMessage, error) {
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, fmt.Errorf("build ghidra request: %w", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ghidra request failed: %w", err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read ghidra response: %w", err)
	}
	if len(payload) > maxResponseBytes {
		return nil, fmt.Errorf("ghidra response exceeds %d bytes", maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("ghidra returned HTTP %d: %s", resp.StatusCode, trimMessage(payload))
	}
	return json.RawMessage(payload), nil
}

func trimMessage(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 400 {
		s = s[:400] + "..."
	}
	return s
}

// Health calls GET /v1/health.
func (c *Client) Health(ctx context.Context) (json.RawMessage, error) {
	return c.do(ctx, http.MethodGet, "/v1/health", nil, nil, "")
}

// Version calls GET /v1/version.
func (c *Client) Version(ctx context.Context) (json.RawMessage, error) {
	return c.do(ctx, http.MethodGet, "/v1/version", nil, nil, "")
}

// Capabilities calls GET /v1/capabilities so the agent can feature-detect.
func (c *Client) Capabilities(ctx context.Context) (json.RawMessage, error) {
	return c.do(ctx, http.MethodGet, "/v1/capabilities", nil, nil, "")
}

// Upload streams a binary as multipart/form-data to POST /v1/jobs and returns
// the job descriptor. The caller owns the reader and the context deadline.
func (c *Client) Upload(ctx context.Context, filename string, r io.Reader) (json.RawMessage, error) {
	if !c.Configured() {
		return nil, ErrNotConfigured
	}
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	if strings.TrimSpace(filename) == "" {
		return nil, errors.New("filename is required")
	}
	limit := c.maxUploadBytes
	if limit <= 0 {
		limit = DefaultMaxUploadBytes
	}
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		part, err := mw.CreateFormFile("file", filename)
		if err == nil {
			n, copyErr := io.Copy(part, io.LimitReader(r, limit+1))
			if copyErr != nil {
				err = copyErr
			} else if n > limit {
				err = fmt.Errorf("upload exceeds maximum client limit of %d bytes", limit)
			}
		}
		if err == nil {
			err = mw.Close()
		}
		pw.CloseWithError(err)
	}()
	defer pr.Close()
	raw, err := c.do(ctx, http.MethodPost, "/v1/jobs", nil, pr, mw.FormDataContentType())
	if err != nil {
		return nil, err
	}
	return normalizeUpload(raw)
}

// normalizeUpload rewrites the one response shape that omits job_id. The sidecar
// deduplicates by SHA-256, so re-uploading a known binary answers
// {"status":"done","cache_hit":true,"reused_job_id":"..."} without starting a
// job; without this the caller would have to know both key names.
func normalizeUpload(raw json.RawMessage) (json.RawMessage, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return raw, nil
	}
	if _, ok := m["job_id"]; ok {
		return raw, nil
	}
	if reused, ok := m["reused_job_id"].(string); ok && reused != "" {
		m["job_id"] = reused
		return json.Marshal(m)
	}
	return raw, nil
}

// Job calls GET /v1/jobs/{id}.
func (c *Client) Job(ctx context.Context, id string) (json.RawMessage, error) {
	cleanID, err := validID(id)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(cleanID), nil, nil, "")
}

// Jobs calls GET /v1/jobs.
func (c *Client) Jobs(ctx context.Context, limit int) (json.RawMessage, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	return c.do(ctx, http.MethodGet, "/v1/jobs", q, nil, "")
}

// Cancel calls POST /v1/jobs/{id}/cancel.
func (c *Client) Cancel(ctx context.Context, id string) (json.RawMessage, error) {
	cleanID, err := validID(id)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(cleanID)+"/cancel", nil, bytes.NewReader(nil), "application/json")
}

// Summary calls GET /v1/results/{id}/summary.
func (c *Client) Summary(ctx context.Context, id string) (json.RawMessage, error) {
	cleanID, err := validID(id)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, http.MethodGet, "/v1/results/"+url.PathEscape(cleanID)+"/summary", nil, nil, "")
}

// Functions calls GET /v1/results/{id}/functions with an optional name search.
func (c *Client) Functions(ctx context.Context, id, search string, offset, limit int) (json.RawMessage, error) {
	cleanID, err := validID(id)
	if err != nil {
		return nil, err
	}
	q := pageQuery(offset, limit)
	if strings.TrimSpace(search) != "" {
		q.Set("q", search)
	}
	return c.do(ctx, http.MethodGet, "/v1/results/"+url.PathEscape(cleanID)+"/functions", q, nil, "")
}

// Decompile calls GET /v1/results/{id}/function/{addr}/decompile.
func (c *Client) Decompile(ctx context.Context, id, addr string) (json.RawMessage, error) {
	cleanID, err := validID(id)
	if err != nil {
		return nil, err
	}
	cleanAddr, err := validAddr(addr)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, http.MethodGet, "/v1/results/"+url.PathEscape(cleanID)+"/function/"+url.PathEscape(cleanAddr)+"/decompile", nil, nil, "")
}

// Xrefs calls GET /v1/results/{id}/xrefs/{addr}.
func (c *Client) Xrefs(ctx context.Context, id, addr string) (json.RawMessage, error) {
	cleanID, err := validID(id)
	if err != nil {
		return nil, err
	}
	cleanAddr, err := validAddr(addr)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, http.MethodGet, "/v1/results/"+url.PathEscape(cleanID)+"/xrefs/"+url.PathEscape(cleanAddr), nil, nil, "")
}

// Strings calls GET /v1/results/{id}/strings.
func (c *Client) Strings(ctx context.Context, id string, minLength, offset, limit int) (json.RawMessage, error) {
	cleanID, err := validID(id)
	if err != nil {
		return nil, err
	}
	q := pageQuery(offset, limit)
	if minLength > 0 {
		q.Set("min_length", strconv.Itoa(minLength))
	}
	return c.do(ctx, http.MethodGet, "/v1/results/"+url.PathEscape(cleanID)+"/strings", q, nil, "")
}

// Imports calls GET /v1/results/{id}/imports.
func (c *Client) Imports(ctx context.Context, id string, offset, limit int) (json.RawMessage, error) {
	cleanID, err := validID(id)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, http.MethodGet, "/v1/results/"+url.PathEscape(cleanID)+"/imports", pageQuery(offset, limit), nil, "")
}

// SecurityFunctions calls GET /v1/results/{id}/security/functions, the
// deterministic attack-surface ranking. It is a review prior, not a verdict.
func (c *Client) SecurityFunctions(ctx context.Context, id, band, category, search string, minScore, offset, limit int) (json.RawMessage, error) {
	cleanID, err := validID(id)
	if err != nil {
		return nil, err
	}
	q := pageQuery(offset, limit)
	if band != "" {
		q.Set("band", band)
	}
	if category != "" {
		q.Set("category", category)
	}
	if strings.TrimSpace(search) != "" {
		q.Set("q", search)
	}
	if minScore > 0 {
		q.Set("min_score", strconv.Itoa(minScore))
	}
	return c.do(ctx, http.MethodGet, "/v1/results/"+url.PathEscape(cleanID)+"/security/functions", q, nil, "")
}

func pageQuery(offset, limit int) url.Values {
	q := url.Values{}
	if offset > 0 {
		q.Set("offset", strconv.Itoa(offset))
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	return q
}

// validID accepts the job identifiers the sidecar issues: short opaque tokens
// without path separators. Rejecting anything else keeps a model-supplied
// string from reshaping the request path.
func validID(id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", errors.New("job id is required")
	}
	if len(id) > 128 {
		return "", errors.New("job id is too long")
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return "", errors.New("job id contains invalid characters")
		}
	}
	return id, nil
}

// validAddr accepts a hex/symbolic function address without path separators,
// traversal segments, query characters, or whitespace.
func validAddr(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", errors.New("addr is required")
	}
	if len(addr) > 64 {
		return "", errors.New("addr is too long")
	}
	if strings.Contains(addr, "..") {
		return "", errors.New("addr contains invalid path traversal sequence")
	}
	for _, r := range addr {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F', r == 'x', r == 'X', r == ':', r == '_':
		default:
			return "", errors.New("addr contains invalid characters")
		}
	}
	return addr, nil
}

// UploadTimeout is the deadline a tool should give a single upload.
const UploadTimeout = 5 * time.Minute
