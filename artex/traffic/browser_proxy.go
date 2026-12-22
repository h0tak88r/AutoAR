package traffic

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	browserProxyMaxHead       = 64 << 10
	browserProxyDialTimeout   = 15 * time.Second
	browserProxyHeaderTimeout = 30 * time.Second
)

// BrowserProxyConfig configures one task-scoped loopback proxy transport for a
// headless browser. Every connection is pinned to Traffic with TaskID and the
// supplied policy dial, so Chromium's navigation, fetch/XHR and WebSocket
// connections are checked and recorded under that task without exposing the
// recording proxy or its credentials to the page.
type BrowserProxyConfig struct {
	Traffic *Traffic
	TaskID  string
	// Dial is the upstream decision for every target the recording proxy opens
	// for this browser. Nil opens the validated target through the recording
	// proxy's normal upstream (global egress proxy when configured).
	Dial PinDial
	// NoiseFilter reports Chromium-internal background requests that must not
	// reach the recording proxy, egress denials or passive signals. Nil uses
	// IsChromiumBackgroundNoise.
	NoiseFilter func(host, path string) bool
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
	t           *Traffic
	taskID      string
	dial        PinDial
	ln          net.Listener
	url         string
	authURL     string
	noise       func(host, path string) bool
	allowUnauth bool

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
	once   sync.Once
	done   chan struct{}
}

// StartBrowserProxy binds a loopback listener for one task's browser session.
func StartBrowserProxy(cfg BrowserProxyConfig) (*BrowserProxy, error) {
	if cfg.Traffic == nil {
		return nil, errors.New("browser proxy requires a traffic recorder")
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
	noise := cfg.NoiseFilter
	if noise == nil {
		noise = IsChromiumBackgroundNoise
	}
	b := &BrowserProxy{
		t: cfg.Traffic, taskID: taskID, dial: cfg.Dial,
		ln: ln, url: base, authURL: cfg.Traffic.TaskProxyURL(base, taskID, false), noise: noise,
		allowUnauth: cfg.AllowUnauthenticated,
		conns:       map[net.Conn]struct{}{}, done: make(chan struct{}),
	}
	go b.acceptLoop()
	return b, nil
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
	host string
	path string
	head []byte
	auth string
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
	if req.auth != "" {
		taskID, _ := b.t.verifyTaskAttribution(req.auth)
		if taskID == "" || taskID != b.taskID {
			writeBrowserProxyStatus(client, 407, "Proxy Authentication Required")
			return
		}
	} else if !b.allowUnauth {
		writeBrowserProxyStatus(client, 407, "Proxy Authentication Required")
		return
	}
	if b.noise(req.host, req.path) {
		writeBrowserProxyStatus(client, 403, "Forbidden")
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
	conn, err := (&net.Dialer{Timeout: browserProxyDialTimeout}).DialContext(context.Background(), "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("recording proxy dial: %w", err)
	}
	dial := b.dial
	if dial == nil {
		dial = func(ctx context.Context, network, target string, open DialFunc) (net.Conn, error) {
			return open(ctx, network, target)
		}
	}
	release, err := b.t.PinUpstream(context.Background(), conn.LocalAddr(), b.taskID, dial)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("pin recording proxy connection: %w", err)
	}
	return &browserPinnedConn{Conn: conn, release: release}, nil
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
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read proxy request head: %w", err)
		}
		total += len(line)
		if total > browserProxyMaxHead {
			return nil, errors.New("proxy request head too large")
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
	if len(fields) < 3 {
		return nil, errors.New("malformed proxy request line")
	}
	method := strings.ToUpper(fields[0])
	var target string
	target = fields[1]
	var hostHeader string
	var auth string
	var kept []string
	kept = append(kept, rawLines[0])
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
			upgrade = true
		case "connection":
			for _, token := range strings.Split(value, ",") {
				if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
					connectionUpgrade = true
				}
			}
		}
	}
	upgradeRequested := upgrade && connectionUpgrade
	upgrade = false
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
			auth = value
			// Never forward the internal task token to the recorder or target.
			continue
		case "host":
			hostHeader = value
		case "proxy-connection":
			continue
		case "connection":
			if method != "CONNECT" && !upgradeRequested {
				continue
			}
		case "upgrade":
			upgrade = true
		}
		kept = append(kept, raw)
	}
	var forward strings.Builder
	for _, line := range kept {
		forward.WriteString(line)
	}
	if method != "CONNECT" && !upgrade {
		// One proxy request per connection keeps a reused plain HTTP proxy
		// connection from carrying Proxy-Authorization on later requests; the
		// next Chromium request opens a fresh connection whose head is stripped.
		forward.WriteString("Connection: close\r\n")
	}
	forward.WriteString(blank)
	host, _, path, err := browserProxyTarget(method, target, hostHeader)
	if err != nil {
		return nil, err
	}
	return &browserProxyRequest{host: host, path: path, head: []byte(forward.String()), auth: auth}, nil
}

func browserProxyTarget(method, target, hostHeader string) (host string, port int, path string, err error) {
	if method == "CONNECT" {
		host, port, err = splitBrowserTarget(target, 443)
		if err != nil {
			return "", 0, "", err
		}
		return host, port, "", nil
	}
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		u, perr := url.Parse(target)
		if perr != nil || u.Hostname() == "" {
			return "", 0, "", errors.New("invalid proxy request URL")
		}
		port = 80
		if strings.EqualFold(u.Scheme, "https") {
			port = 443
		}
		if p := u.Port(); p != "" {
			n, perr := strconv.Atoi(p)
			if perr != nil || n < 1 || n > 65535 {
				return "", 0, "", errors.New("invalid proxy request port")
			}
			port = n
		}
		return u.Hostname(), port, u.RequestURI(), nil
	}
	host, port, err = splitBrowserTarget(hostHeader, 80)
	if err != nil {
		return "", 0, "", err
	}
	path = target
	if !strings.HasPrefix(path, "/") {
		path = "/"
	}
	return host, port, path, nil
}

func splitBrowserTarget(raw string, defaultPort int) (string, int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, errors.New("empty proxy target")
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		if strings.Contains(raw, ":") && !strings.HasPrefix(raw, "[") {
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
