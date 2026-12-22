package rawhttp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Safety ceilings. A Client only ever talks to the one host it was scope-checked
// against (the per-host limit), and no single race run may plan more than
// MaxTotalRequests wire requests. These are hard refusals, not throttles: the
// engine is for authorized smuggling/race verification, never load generation.
const (
	// MaxTotalRequests caps the total wire requests a single race run may send.
	MaxTotalRequests = 256
	// MaxRounds caps the number of race rounds.
	MaxRounds = 25
	// defaultTimeout is the per-request read deadline.
	defaultTimeout = 15 * time.Second
	// defaultDialTimeout bounds connection setup.
	defaultDialTimeout = 10 * time.Second
	// defaultMaxBody caps how much response body is read per request.
	defaultMaxBody = 64 * 1024
)

// ScopeChecker reports whether a host may receive requests. It must return
// allowed=false for anything not confirmed in scope; detail explains the
// verdict (e.g. "out", "paused", "unknown") for the caller's message.
type ScopeChecker func(host string) (allowed bool, detail string)

// ScopeError is returned by NewClient when the target host is not in scope.
type ScopeError struct {
	Host   string
	Detail string
}

func (e *ScopeError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("refused: %s is not in scope", e.Host)
	}
	return fmt.Sprintf("refused: %s is not in scope (%s)", e.Host, e.Detail)
}

// ClientOptions tunes timeouts and the response-body cap. Zero values fall back
// to the package defaults.
type ClientOptions struct {
	Timeout      time.Duration
	DialTimeout  time.Duration
	MaxBodyBytes int
	// DialControl, when set, sees every address before it is connected to
	// (net.Dialer.Control) and can refuse it.
	DialControl func(network, address string, c syscall.RawConn) error
}

func (o ClientOptions) withDefaults() ClientOptions {
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = defaultDialTimeout
	}
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = defaultMaxBody
	}
	return o
}

// Client is bound to a single scope-checked target. All requests it sends go to
// that host:port, which is the engine's per-host safety boundary.
type Client struct {
	scheme      string
	host        string // hostname, no port
	port        string
	addr        string // host:port used for dialing
	defaultPath string
	tls         bool
	opts        ClientOptions
}

// NewClient parses target, verifies it is in scope and returns a Client bound to
// it. target accepts "host", "host:port" or a full URL; a missing scheme is
// treated as http. A nil checker, or a host the checker rejects, is refused
// before any connection is made.
func NewClient(target string, checker ScopeChecker, opts ClientOptions) (*Client, error) {
	if checker == nil {
		return nil, errors.New("rawhttp: a scope checker is required")
	}
	scheme, host, port, path, err := parseTarget(target)
	if err != nil {
		return nil, err
	}
	if allowed, detail := checker(host); !allowed {
		return nil, &ScopeError{Host: host, Detail: detail}
	}
	return &Client{
		scheme:      scheme,
		host:        host,
		port:        port,
		addr:        net.JoinHostPort(host, port),
		defaultPath: path,
		tls:         scheme == "https",
		opts:        opts.withDefaults(),
	}, nil
}

// Host returns the scope-checked hostname this client targets.
func (c *Client) Host() string { return c.host }

// Scheme returns "http" or "https".
func (c *Client) Scheme() string { return c.scheme }

// Addr returns the host:port the client dials.
func (c *Client) Addr() string { return c.addr }

// DefaultPath is the request-target parsed from the target URL (or "/").
func (c *Client) DefaultPath() string { return c.defaultPath }

// parseTarget splits a target into scheme, host, port and request path, applying
// default ports for http/https.
func parseTarget(target string) (scheme, host, port, path string, err error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", "", "", errors.New("rawhttp: empty target")
	}
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, perr := url.Parse(target)
	if perr != nil {
		return "", "", "", "", fmt.Errorf("rawhttp: bad target: %w", perr)
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", "", "", fmt.Errorf("rawhttp: unsupported scheme %q (http/https only)", scheme)
	}
	host = u.Hostname()
	if host == "" {
		return "", "", "", "", errors.New("rawhttp: target has no host")
	}
	port = u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	path = u.RequestURI()
	if path == "" {
		path = "/"
	}
	return scheme, host, port, path, nil
}

// dial opens a raw TCP (or TLS) connection to the bound address.
func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: c.opts.DialTimeout, Control: c.opts.DialControl}
	conn, err := d.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, err
	}
	if !c.tls {
		return conn, nil
	}
	// InsecureSkipVerify: this tool tests the server, it does not authenticate
	// to it; a self-signed or mismatched certificate must not abort a probe.
	// SNI is still set so name-based virtual hosts resolve.
	tconn := tls.Client(conn, &tls.Config{ServerName: c.host, InsecureSkipVerify: true}) //nolint:gosec
	if err := tconn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tconn, nil
}

// Send writes one raw request on a fresh connection and reads the response. A
// read that hits the deadline is reported as TimedOut rather than an error, so
// callers can treat a hang as the signal it is.
func (c *Client) Send(ctx context.Context, req *RawRequest) (*RawResponse, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return c.exchange(conn, req)
}

// exchange runs a single write/read on an already-dialed connection. It is the
// shared core of Send and the race engine (which pre-dials to synchronize).
func (c *Client) exchange(conn net.Conn, req *RawRequest) (*RawResponse, error) {
	_ = conn.SetDeadline(time.Now().Add(c.opts.Timeout))
	start := time.Now()
	if _, err := conn.Write(req.Encode()); err != nil {
		return &RawResponse{Elapsed: time.Since(start), Err: err.Error()}, err
	}
	br := bufio.NewReader(conn)
	resp, rerr := readRawResponse(br, c.opts.MaxBodyBytes)
	resp.Elapsed = time.Since(start)
	if rerr != nil && !isCleanEOF(rerr, resp) {
		if isTimeout(rerr) {
			resp.TimedOut = true
		}
		resp.Err = rerr.Error()
	}
	return resp, nil
}

// isCleanEOF reports whether err is the ordinary end-of-connection that follows
// a complete response (Connection: close), which is not a failure.
func isCleanEOF(err error, resp *RawResponse) bool {
	if err == nil {
		return true
	}
	if isTimeout(err) {
		return false
	}
	// A parsed status line means we read a response; the trailing EOF is just
	// the server closing the connection.
	return resp.StatusLine != ""
}

func isTimeout(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) {
		return ne.Timeout()
	}
	return false
}
