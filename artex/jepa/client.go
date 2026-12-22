package jepa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// WireVersion is the version of the JSON exchanged with the service.
const WireVersion = 1

const (
	maxBatch        = 32      // items of one call
	maxResponseBody = 1 << 20 // bytes read of one answer
	maxScore        = 1e6     // largest shift, uncertainty or surprise taken from the service
)

// errUnavailable is returned, without calling the service, while its circuit
// breaker is open.
var errUnavailable = errors.New("jepa: service unavailable")

var errTooLarge = errors.New("jepa: answer too large")

// Score is what the model predicts of one action before it runs: how far the
// answer will move from what the cell showed, how much its heads disagree,
// and the odds that the target refuses the request or that nothing changes.
// Shift and Uncertainty are scaled by the service against the transitions
// its checkpoint was validated on: 1 is the usual value.
type Score struct {
	Shift       float32 `json:"shift"`
	Uncertainty float32 `json:"uncertainty"`
	PBlock      float32 `json:"p_block"`
	PNoop       float32 `json:"p_noop"`
}

// Outcome is what the model says of one transition once it ran: what it had
// predicted, and how far the answer was from that prediction. Surprise is
// scaled like Shift: 1 is where the most surprising twentieth of the
// validation transitions starts.
type Outcome struct {
	Score
	Surprise float32 `json:"surprise"`
}

// ModelInfo names the checkpoint the service answered with. A service
// without a checkpoint answers with Trained false: its numbers mean nothing
// and nothing acts on them.
type ModelInfo struct {
	Model   string `json:"model"`
	Trained bool   `json:"trained"`
}

type scoreItem struct {
	Obs Observation `json:"obs"`
	Act Action      `json:"act"`
}

type observeItem struct {
	Obs  Observation `json:"obs"`
	Act  Action      `json:"act"`
	Next Observation `json:"next"`
}

type scoreRequest struct {
	V     int         `json:"v"`
	Items []scoreItem `json:"items"`
}

type scoreResponse struct {
	V int `json:"v"`
	ModelInfo
	Scores []Score `json:"scores"`
}

type observeRequest struct {
	V     int           `json:"v"`
	Items []observeItem `json:"items"`
}

type observeResponse struct {
	V int `json:"v"`
	ModelInfo
	Results []Outcome `json:"results"`
}

type healthResponse struct {
	V int `json:"v"`
	ModelInfo
}

// breaker stops calls to the service after breakerFailureThreshold consecutive
// real failures and lets a single probe through once the pause is over. A
// success clears the consecutive-failure count.
const breakerFailureThreshold int64 = 3

type breaker struct {
	mu          sync.Mutex // serializes allow/succeed/fail/probeAborted/state transitions
	pause       time.Duration
	openedAt    atomic.Int64 // unix nanoseconds of the failure that opened it, 0 when closed
	probing     atomic.Bool  // a probe is in flight
	failures    atomic.Int64
	consecutive atomic.Int64
}

func (b *breaker) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	opened := b.openedAt.Load()
	if opened == 0 {
		return true
	}
	if now.UnixNano()-opened < int64(b.pause) {
		return false
	}
	return b.probing.CompareAndSwap(false, true)
}

func (b *breaker) succeed() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.consecutive.Store(0)
	b.openedAt.Store(0)
	b.probing.Store(false)
}

func (b *breaker) fail(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures.Add(1)
	if b.consecutive.Add(1) < breakerFailureThreshold {
		return
	}
	b.openedAt.Store(now.UnixNano())
	b.probing.Store(false)
}

func (b *breaker) probeAborted() {
	b.mu.Lock()
	b.probing.Store(false)
	b.mu.Unlock()
}

func (b *breaker) state(now time.Time) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch opened := b.openedAt.Load(); {
	case opened == 0:
		return "closed"
	case now.UnixNano()-opened < int64(b.pause):
		return "open"
	}
	return "half_open"
}

// client calls the service. Every call carries the bearer token, has its
// own short deadline and goes through the breaker.
type client struct {
	base     string
	token    string
	hc       *http.Client
	timeout  time.Duration
	br       breaker
	stateMu  sync.Mutex // serializes lastErr with breaker transitions
	info     atomic.Pointer[ModelInfo]
	lastErr  atomic.Pointer[string]
	now      func() time.Time
	failures atomic.Int64
	timeouts atomic.Int64
}

// stats returns actual client-call failures and timeouts, including decode
// rejections, so dropped observations are never silent.
func (c *client) stats() (failures, timeouts int64) {
	if c == nil {
		return 0, 0
	}
	return c.failures.Load(), c.timeouts.Load()
}

// newClient builds a client for http://host:port, https://host:port or
// unix:///path/to/socket. Proxies are never used and redirects never
// followed: the token goes to the configured address only.
func newClient(rawURL, token string, timeout, pause time.Duration) (*client, error) {
	if token == "" {
		return nil, errors.New("jepa: a token is required")
	}
	base, socket, err := serviceAddr(rawURL)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		Proxy:               nil,
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true,
	}
	if socket != "" {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}
	}
	return &client{
		base:    base,
		token:   token,
		timeout: timeout,
		br:      breaker{pause: pause},
		now:     time.Now,
		hc: &http.Client{
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// serviceAddr reads the address of the service: the base URL its paths are
// appended to, and the socket to dial when the address is a unix one. Its
// errors are fixed texts: none repeats the address.
func serviceAddr(rawURL string) (base, socket string, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", "", errors.New("jepa: the service URL does not parse")
	}
	switch u.Scheme {
	case "unix":
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") || u.RawQuery != "" {
			return "", "", errors.New("jepa: a unix service URL is unix:///absolute/path")
		}
		return "http://jepa", u.Path, nil
	case "http", "https":
		if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
			return "", "", errors.New("jepa: the service URL is scheme://host:port, without credentials, path or query")
		}
		return u.Scheme + "://" + u.Host, "", nil
	}
	return "", "", errors.New("jepa: the service URL must be http, https or unix")
}

func (c *client) close() {
	c.hc.CloseIdleConnections()
}

func (c *client) markSuccess() {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.br.succeed()
	c.lastErr.Store(nil)
}

func (c *client) recordFailure(code string) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.lastErr.Store(&code)
	c.br.fail(c.now())
}

func (c *client) snapshot(now time.Time) (service, lastErr string) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	service = c.br.state(now)
	if code := c.lastErr.Load(); code != nil {
		lastErr = *code
	}
	return service, lastErr
}

func (c *client) scoreBatch(ctx context.Context, items []scoreItem) ([]Score, ModelInfo, error) {
	var out scoreResponse
	if err := c.call(ctx, http.MethodPost, "/v1/score_batch", scoreRequest{V: WireVersion, Items: items}, &out); err != nil {
		return nil, ModelInfo{}, err
	}
	if out.V != WireVersion || len(out.Scores) != len(items) {
		return nil, ModelInfo{}, c.reject()
	}
	for _, s := range out.Scores {
		if !s.valid() {
			return nil, ModelInfo{}, c.reject()
		}
	}
	c.markSuccess()
	return out.Scores, c.remember(out.ModelInfo), nil
}

func (c *client) observe(ctx context.Context, items []observeItem) ([]Outcome, ModelInfo, error) {
	var out observeResponse
	if err := c.call(ctx, http.MethodPost, "/v1/observe", observeRequest{V: WireVersion, Items: items}, &out); err != nil {
		return nil, ModelInfo{}, err
	}
	if out.V != WireVersion || len(out.Results) != len(items) {
		return nil, ModelInfo{}, c.reject()
	}
	for _, r := range out.Results {
		if !r.valid() || !within(r.Surprise, maxScore) {
			return nil, ModelInfo{}, c.reject()
		}
	}
	c.markSuccess()
	return out.Results, c.remember(out.ModelInfo), nil
}

func (c *client) health(ctx context.Context) error {
	var out healthResponse
	if err := c.call(ctx, http.MethodGet, "/v1/health", nil, &out); err != nil {
		return err
	}
	if out.V != WireVersion {
		return c.reject()
	}
	c.markSuccess()
	c.remember(out.ModelInfo)
	return nil
}

// remember keeps what the service last said of its checkpoint. The name is
// cut down to an identifier before anything shows it.
func (c *client) remember(info ModelInfo) ModelInfo {
	info.Model = plain(info.Model, 64)
	c.info.Store(&info)
	return info
}

// reject counts an answer of the wrong shape as a failure of the service.
func (c *client) reject() error {
	c.failures.Add(1)
	c.recordFailure("decode")
	return errors.New("jepa: unexpected answer")
}

// valid reports whether a score holds numbers the model can have produced.
// An answer outside these ranges comes from a broken service: it is refused
// whole, since a number bent back into range would be acted on.
func (s Score) valid() bool {
	return within(s.Shift, maxScore) && within(s.Uncertainty, maxScore) && within(s.PBlock, 1) && within(s.PNoop, 1)
}

func within(x, hi float32) bool {
	return x >= 0 && x <= hi
}

func (c *client) call(ctx context.Context, method, path string, in, out any) error {
	if !c.br.allow(c.now()) {
		return errUnavailable
	}
	err := c.do(ctx, method, path, in, out)
	if err != nil && ctx.Err() == nil {
		c.failures.Add(1)
		if isTimeoutError(err) {
			c.timeouts.Add(1)
		}
	}
	switch {
	case err == nil:
		// The caller records success once it validates the answer shape.
	case ctx.Err() != nil:
		// The caller gave up: that says nothing about the service.
		c.br.probeAborted()
	default:
		c.recordFailure(errorCode(err))
	}
	return err
}

func (c *client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusError(resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return err
	}
	if len(raw) > maxResponseBody {
		return errTooLarge
	}
	return json.Unmarshal(raw, out)
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

type statusError int

func (e statusError) Error() string { return fmt.Sprintf("jepa: status %d", int(e)) }

// errorCode names a failure with a fixed word, for the status page: an error
// text could carry an address.
func errorCode(err error) string {
	var status statusError
	var netErr net.Error
	var syntax *json.SyntaxError
	var mistyped *json.UnmarshalTypeError
	switch {
	case errors.As(err, &status):
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return "unauthorized"
		}
		return "status"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &syntax), errors.As(err, &mistyped), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, errTooLarge):
		return "decode"
	}
	return "network"
}

// plain keeps the characters of an identifier and drops the rest, so that a
// string that came from outside can be stored or shown as a plain name.
func plain(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= n {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._:-[]", r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}
