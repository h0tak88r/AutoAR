package traffic

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	browserProxyMaxHead       = 64 << 10
	browserProxyDialTimeout   = 15 * time.Second
	browserProxyHeaderTimeout = 30 * time.Second
)

// BrowserProxyConfig configures one task-scoped loopback proxy transport for a
// headless browser. When Traffic is set, every connection is pinned to Traffic
// with TaskID and the supplied policy dial so Chromium's navigation, fetch/XHR
// and WebSocket connections are checked and recorded under that task without
// exposing the recording proxy or its credentials to the page. When Traffic is
// nil and Dial is set, BrowserProxy runs in policy-only (non-recording) mode,
// checking every CONNECT tunnel and plain-HTTP request directly through Dial.
type BrowserProxyConfig struct {
	Traffic *Traffic
	TaskID  string
	// Dial is the upstream decision for every target opened for this browser.
	// When Traffic is set and Dial is nil, the recording proxy opens the target
	// through its normal upstream (global egress proxy when configured). When
	// Traffic is nil, Dial is required.
	Dial PinDial
	// UpstreamOpen opens the policy-approved address in policy-only mode
	// (Traffic == nil). Nil dials directly with net.Dialer.
	UpstreamOpen DialFunc
	// NoiseFilter reports Chromium-internal background requests that must not
	// reach the recording proxy, egress denials or passive signals. Nil uses
	// IsChromiumBackgroundNoise.
	NoiseFilter func(host, path string) bool
	// NoiseFilterContext is the context-aware form of NoiseFilter. When set, it
	// takes precedence over NoiseFilter and receives a context canceled when
	// the proxy closes or the policy deadline expires.
	NoiseFilterContext func(ctx context.Context, host, path string) bool
	// AllowUnauthenticated permits a bare loopback client with no
	// Proxy-Authorization when it targets this task-dedicated listener. This is
	// required only for direct Chromium launches (Chromium rejects proxy URL
	// userinfo); Playwright MCP clients should use AuthURL and leave this false.
	AllowUnauthenticated bool
}

// BrowserProxy is a loopback HTTP proxy dedicated to one task's browser
// session. Use URL for direct Chromium --proxy-server launches and AuthURL for
// Playwright MCP's --proxy-server, whose credentials travel in the URL userinfo
// (Playwright handles proxy authentication; direct Chromium does not).
type BrowserProxy struct {
	t             *Traffic
	taskID        string
	dial          PinDial
	upstreamOpen  DialFunc
	localAuthPass string
	ln            net.Listener
	url           string
	authURL       string
	noise         func(ctx context.Context, host, path string) bool
	allowUnauth   bool

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
	once   sync.Once
	done   chan struct{}
}

// StartBrowserProxy binds a loopback listener for one task's browser session.
func StartBrowserProxy(cfg BrowserProxyConfig) (*BrowserProxy, error) {
	if cfg.Traffic == nil && cfg.Dial == nil {
		return nil, errors.New("browser proxy requires a traffic recorder or policy dial")
	}
	taskID := strings.TrimSpace(cfg.TaskID)
	if taskID == "" || taskID == "0" || !validCaptureTaskID(taskID) {
		return nil, fmt.Errorf("browser proxy requires a valid task id (got %q)", cfg.TaskID)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("browser proxy listen: %w", err)
	}
	base := "http://" + ln.Addr().String()
	var authURL, localAuthPass string
	if cfg.Traffic != nil {
		authURL = cfg.Traffic.TaskProxyURL(base, taskID, false)
	} else {
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("browser proxy auth secret: %w", err)
		}
		localAuthPass = taskID + "." + hex.EncodeToString(secret[:])
		u, err := url.Parse(base)
		if err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("browser proxy auth url: %w", err)
		}
		u.User = url.UserPassword(TaskMarkerUser, localAuthPass)
		authURL = u.String()
	}
	var noise func(ctx context.Context, host, path string) bool
	switch {
	case cfg.NoiseFilterContext != nil:
		noise = cfg.NoiseFilterContext
	case cfg.NoiseFilter != nil:
		fn := cfg.NoiseFilter
		noise = func(_ context.Context, host, path string) bool {
			return fn(host, path)
		}
	default:
		noise = func(_ context.Context, host, path string) bool {
			return IsChromiumBackgroundNoise(host, path)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &BrowserProxy{
		t:             cfg.Traffic,
		taskID:        taskID,
		dial:          cfg.Dial,
		upstreamOpen:  cfg.UpstreamOpen,
		localAuthPass: localAuthPass,
		ln:            ln,
		url:           base,
		authURL:       authURL,
		noise:         noise,
		allowUnauth:   cfg.AllowUnauthenticated,
		ctx:           ctx,
		cancel:        cancel,
		conns:         map[net.Conn]struct{}{},
		done:          make(chan struct{}),
	}
	go b.acceptLoop()
	return b, nil
}

// Recording reports whether this proxy routes through a Traffic recorder
// (true) or enforces policy directly without traffic recording (false).
func (b *BrowserProxy) Recording() bool {
	return b != nil && b.t != nil
}

// URL returns the bare loopback proxy URL for direct Chromium launches (which
// reject userinfo in --proxy-server). The listener is dedicated to this task.
func (b *BrowserProxy) URL() string {
	if b == nil {
		return ""
	}
	return b.url
}

// AuthURL returns the same task-scoped proxy URL with the signed TaskProxyURL
// credentials. Playwright MCP accepts authenticated HTTP proxy URLs and sends
// the credentials as Proxy-Authorization, which this proxy verifies and strips
// before the request reaches the recording proxy.
func (b *BrowserProxy) AuthURL() string {
	if b == nil {
		return ""
	}
	return b.authURL
}

// Addr returns the loopback host:port the proxy listens on.
func (b *BrowserProxy) Addr() string {
	if b == nil || b.ln == nil {
		return ""
	}
	return b.ln.Addr().String()
}

// Close closes the listener and every active client/upstream relay.
func (b *BrowserProxy) Close() error {
	if b == nil {
		return nil
	}
	var err error
	b.once.Do(func() {
		if b.cancel != nil {
			b.cancel()
		}
		err = b.ln.Close()
		b.mu.Lock()
		b.closed = true
		for c := range b.conns {
			_ = c.Close()
		}
		b.mu.Unlock()
		<-b.done
		b.wg.Wait()
	})
	return err
}

func (b *BrowserProxy) acceptLoop() {
	defer close(b.done)
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}
		if !b.track(conn) {
			_ = conn.Close()
			return
		}
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			defer b.untrack(conn)
			defer conn.Close()
			b.handle(conn)
		}()
	}
}

func (b *BrowserProxy) track(conn net.Conn) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return false
	}
	b.conns[conn] = struct{}{}
	return true
}

func (b *BrowserProxy) untrack(conn net.Conn) {
	b.mu.Lock()
	delete(b.conns, conn)
	b.mu.Unlock()
}

type browserProxyRequest struct {
	method     string
	scheme     string
	host       string
	port       int
	path       string
	head       []byte
	originHead []byte
	auth       string
	hasAuth    bool
}

func (b *BrowserProxy) verifyAuth(header string) bool {
	if b.t != nil {
		taskID, _ := b.t.verifyTaskAttribution(header)
		return taskID != "" && taskID == b.taskID
	}
	user, pass, ok := basicCredentials(header)
	if !ok || user != TaskMarkerUser || b.localAuthPass == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pass), []byte(b.localAuthPass)) == 1
}

func (b *BrowserProxy) handle(client net.Conn) {
	_ = client.SetReadDeadline(time.Now().Add(browserProxyHeaderTimeout))
	br := bufio.NewReader(client)
	req, err := readBrowserProxyRequest(br)
	if err != nil {
		writeBrowserProxyStatus(client, 400, "Bad Request")
		return
	}
	_ = client.SetReadDeadline(time.Time{})
	if req.hasAuth {
		if !b.verifyAuth(req.auth) {
			writeBrowserProxyStatus(client, 407, "Proxy Authentication Required")
			return
		}
	} else if !b.allowUnauth {
		writeBrowserProxyStatus(client, 407, "Proxy Authentication Required")
		return
	}
	noiseCtx, cancelNoise := context.WithTimeout(b.ctx, browserProxyDialTimeout)
	isNoise := b.noise(noiseCtx, req.host, req.path)
	cancelNoise()
	if isNoise {
		writeBrowserProxyStatus(client, 403, "Forbidden")
		return
	}
	if b.t == nil {
		b.handlePolicyOnly(client, br, req)
		return
	}
	upstream, err := b.openPinned()
	if err != nil {
		writeBrowserProxyStatus(client, 502, "Bad Gateway")
		return
	}
	if !b.track(upstream) {
		_ = upstream.Close()
		return
	}
	defer b.untrack(upstream)
	defer upstream.Close()
	if _, err := upstream.Write(req.head); err != nil {
		return
	}
	b.relay(client, br, upstream)
}

func (b *BrowserProxy) handlePolicyOnly(client net.Conn, br *bufio.Reader, req *browserProxyRequest) {
	if req.method != "CONNECT" && req.scheme == "https" {
		writeBrowserProxyStatus(client, 400, "Bad Request")
		return
	}
	upstream, denied, err := b.openPolicyOnly(req.host, req.port)
	if err != nil {
		if denied {
			writeBrowserProxyStatus(client, 403, "Forbidden")
		} else {
			writeBrowserProxyStatus(client, 502, "Bad Gateway")
		}
		return
	}
	if !b.track(upstream) {
		_ = upstream.Close()
		return
	}
	defer b.untrack(upstream)
	defer upstream.Close()
	if req.method == "CONNECT" {
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
	} else {
		if _, err := upstream.Write(req.originHead); err != nil {
			return
		}
	}
	b.relay(client, br, upstream)
}

func (b *BrowserProxy) openPolicyOnly(host string, port int) (conn net.Conn, denied bool, err error) {
	baseOpen := b.upstreamOpen
	if baseOpen == nil {
		d := &net.Dialer{Timeout: browserProxyDialTimeout}
		baseOpen = d.DialContext
	}
	var openCalled atomic.Bool
	open := func(ctx context.Context, network, addr string) (net.Conn, error) {
		openCalled.Store(true)
		return baseOpen(ctx, network, addr)
	}
	dialCtx, cancel := context.WithTimeout(b.ctx, browserProxyDialTimeout)
	defer cancel()
	target := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err = b.dial(dialCtx, "tcp", target, open)
	if err != nil {
		return nil, !openCalled.Load(), err
	}
	if conn == nil {
		return nil, true, errors.New("browser proxy policy dial returned nil connection")
	}
	return conn, false, nil
}

func (b *BrowserProxy) relay(client net.Conn, br *bufio.Reader, upstream net.Conn) {
	// Relay the rest of the client stream (request body, tunnel bytes,
	// WebSocket frames) and the proxy/upstream stream unchanged. Closing both
	// sides when either copy ends prevents a half-closed client from holding a
	// pinned upstream connection in the recording proxy.
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, br)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		done <- struct{}{}
	}()
	<-done
	_ = upstream.Close()
	_ = client.Close()
	<-done
}

func (b *BrowserProxy) openPinned() (net.Conn, error) {
	addr := strings.TrimPrefix(b.t.ProxyAddr(), "http://")
	if u, err := url.Parse(b.t.ProxyAddr()); err == nil && u.Host != "" {
		addr = u.Host
	}
	conn, err := (&net.Dialer{Timeout: browserProxyDialTimeout}).DialContext(b.ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("recording proxy dial: %w", err)
	}
	dial := b.dial
	if dial == nil {
		dial = func(ctx context.Context, network, target string, open DialFunc) (net.Conn, error) {
			return open(ctx, network, target)
		}
	}
	release, err := b.t.PinUpstream(b.ctx, conn.LocalAddr(), b.taskID, dial)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("pin recording proxy connection: %w", err)
	}
	pinned := &browserPinnedConn{Conn: conn, release: release}
	return pinned, nil
}

type browserPinnedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *browserPinnedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func readBrowserProxyRequest(br *bufio.Reader) (*browserProxyRequest, error) {
	var rawLines []string
	total := 0
	for {
		var lineBuf []byte
		var line string
		for {
			chunk, err := br.ReadSlice('\n')
			total += len(chunk)
			if total > browserProxyMaxHead {
				return nil, errors.New("proxy request head too large")
			}
			if err == bufio.ErrBufferFull {
				lineBuf = append(lineBuf, chunk...)
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("read proxy request head: %w", err)
			}
			if len(lineBuf) > 0 {
				lineBuf = append(lineBuf, chunk...)
				line = string(lineBuf)
			} else {
				line = string(chunk)
			}
			break
		}
		rawLines = append(rawLines, line)
		if strings.TrimRight(line, "\r\n") == "" {
			break
		}
	}
	if len(rawLines) < 2 {
		return nil, errors.New("missing proxy request line")
	}
	first := strings.TrimRight(rawLines[0], "\r\n")
	fields := strings.Fields(first)
	if len(fields) != 3 || !strings.HasPrefix(strings.ToUpper(fields[2]), "HTTP/") {
		return nil, errors.New("malformed proxy request line")
	}
	method := strings.ToUpper(fields[0])
	target := fields[1]
	version := fields[2]
	var hostHeader string
	var auth string
	var sawHost bool
	var sawAuth bool
	hostLineIdx := -1
	var headerLines []string
	blank := "\r\n"
	upgrade := false
	connectionUpgrade := false
	for _, raw := range rawLines[1:] {
		trimmed := strings.TrimRight(raw, "\r\n")
		if trimmed == "" {
			break
		}
		name, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			return nil, errors.New("malformed proxy header")
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "upgrade":
			if strings.TrimSpace(value) != "" {
				upgrade = true
			}
		case "connection":
			for _, token := range strings.Split(value, ",") {
				if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
					connectionUpgrade = true
				}
			}
		}
	}
	upgradeRequested := upgrade && connectionUpgrade
	for _, raw := range rawLines[1:] {
		trimmed := strings.TrimRight(raw, "\r\n")
		if trimmed == "" {
			blank = raw
			break
		}
		name, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			return nil, errors.New("malformed proxy header")
		}
		lower := strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		switch lower {
		case "proxy-authorization":
			if sawAuth {
				return nil, errors.New("duplicate proxy authorization header")
			}
			sawAuth = true
			auth = value
			// Never forward the internal task token to the recorder or target.
			continue
		case "host":
			if sawHost {
				return nil, errors.New("duplicate host header")
			}
			sawHost = true
			hostHeader = value
			if method != "CONNECT" {
				hostLineIdx = len(headerLines)
			}
		case "proxy-connection":
			continue
		case "keep-alive":
			if method != "CONNECT" {
				continue
			}
		case "connection":
			if method != "CONNECT" {
				// Stripped here and re-emitted below as a single canonical
				// Connection: Upgrade (when a real upgrade handshake was
				// requested) or Connection: close (otherwise).
				continue
			}
		case "upgrade":
			if method != "CONNECT" && !upgradeRequested {
				// Drop bare Upgrade headers without Connection: upgrade so they
				// cannot suppress Connection: close or confuse upstream servers.
				continue
			}
		}
		headerLines = append(headerLines, raw)
	}
	scheme, host, port, path, urlHost, absoluteForm, err := browserProxyTarget(method, target, hostHeader)
	if err != nil {
		return nil, err
	}
	var forward strings.Builder
	forward.WriteString(rawLines[0])
	for _, line := range headerLines {
		forward.WriteString(line)
	}
	if method != "CONNECT" {
		if upgradeRequested {
			forward.WriteString("Connection: Upgrade\r\n")
		} else {
			// One proxy request per connection keeps a reused plain HTTP proxy
			// connection from carrying Proxy-Authorization or bypassing per-request
			// inspection; the next Chromium request opens a fresh connection.
			forward.WriteString("Connection: close\r\n")
		}
	}
	forward.WriteString(blank)

	var originHead []byte
	if method != "CONNECT" {
		var origin strings.Builder
		origin.WriteString(method)
		origin.WriteByte(' ')
		origin.WriteString(path)
		origin.WriteByte(' ')
		origin.WriteString(version)
		origin.WriteString("\r\n")
		if absoluteForm {
			origin.WriteString("Host: ")
			origin.WriteString(urlHost)
			origin.WriteString("\r\n")
		}
		for i, line := range headerLines {
			if absoluteForm && i == hostLineIdx {
				continue
			}
			origin.WriteString(line)
		}
		if upgradeRequested {
			origin.WriteString("Connection: Upgrade\r\n")
		} else {
			origin.WriteString("Connection: close\r\n")
		}
		origin.WriteString(blank)
		originHead = []byte(origin.String())
	}

	req := &browserProxyRequest{
		method:     method,
		scheme:     scheme,
		host:       host,
		port:       port,
		path:       path,
		head:       []byte(forward.String()),
		originHead: originHead,
		auth:       auth,
		hasAuth:    sawAuth,
	}
	return req, nil
}

func browserProxyTarget(method, target, hostHeader string) (scheme, host string, port int, path, urlHost string, absoluteForm bool, err error) {
	if method == "CONNECT" {
		host, port, err = splitBrowserTarget(target, 443)
		if err != nil {
			return "", "", 0, "", "", false, err
		}
		return "", host, port, "", "", false, nil
	}
	if target == "*" || strings.HasPrefix(target, "/") {
		host, port, err = splitBrowserTarget(hostHeader, 80)
		if err != nil {
			return "", "", 0, "", "", false, err
		}
		return "http", host, port, target, hostHeader, false, nil
	}
	lowTarget := strings.ToLower(target)
	if strings.HasPrefix(lowTarget, "http://") || strings.HasPrefix(lowTarget, "https://") {
		u, perr := url.Parse(target)
		if perr != nil || u.Hostname() == "" {
			return "", "", 0, "", "", false, errors.New("invalid proxy request URL")
		}
		scheme = strings.ToLower(u.Scheme)
		port = 80
		if scheme == "https" {
			port = 443
		}
		if p := u.Port(); p != "" {
			n, perr := strconv.Atoi(p)
			if perr != nil || n < 1 || n > 65535 {
				return "", "", 0, "", "", false, errors.New("invalid proxy request port")
			}
			port = n
		}
		return scheme, u.Hostname(), port, u.RequestURI(), u.Host, true, nil
	}
	if strings.Contains(target, "://") || strings.Contains(target, ":") {
		return "", "", 0, "", "", false, errors.New("unsupported proxy request scheme")
	}
	return "", "", 0, "", "", false, errors.New("invalid proxy request target")
}

func splitBrowserTarget(raw string, defaultPort int) (string, int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, errors.New("empty proxy target")
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		if strings.Contains(raw, ":") && !(strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]")) {
			return "", 0, fmt.Errorf("invalid proxy target %q", raw)
		}
		host, portStr = strings.Trim(raw, "[]"), strconv.Itoa(defaultPort)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || host == "" {
		return "", 0, fmt.Errorf("invalid proxy target %q", raw)
	}
	return host, port, nil
}

func writeBrowserProxyStatus(conn net.Conn, status int, text string) {
	body := text + "\n"
	_, _ = io.WriteString(conn, fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, text, len(body), body))
}

// IsChromiumBackgroundNoise reports requests Chromium makes for its own
// background services rather than the page being explored. These are dropped
// before the recording proxy so they cannot consume task egress denials or
// pollute passive signals; real target traffic, including OAuth/OIDC redirects,
// is never matched.
func IsChromiumBackgroundNoise(host, path string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	p := strings.ToLower(strings.TrimSpace(path))
	switch h {
	case "clients2.google.com":
		return strings.HasPrefix(p, "/time/")
	case "redirector.gvt1.com", "update.googleapis.com",
		"optimizationguide-pa.googleapis.com", "safebrowsing.googleapis.com":
		return true
	case "www.google.com":
		// A proxy CONNECT carries no path; Chromium uses www.google.com for its
		// own connectivity probes. A task whose scope explicitly names the host
		// can override this in its BrowserProxy noise filter.
		return p == "" || p == "/gen_204" || p == "/generate_204" ||
			strings.HasPrefix(p, "/gen_204?") || strings.HasPrefix(p, "/generate_204?")
	case "connectivitycheck.gstatic.com", "www.gstatic.com":
		return p == "/gen_204" || p == "/generate_204" ||
			strings.HasPrefix(p, "/gen_204?") || strings.HasPrefix(p, "/generate_204?")
	}
	return false
}
