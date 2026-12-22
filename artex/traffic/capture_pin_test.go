package traffic

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
)

// releasingConn ends a pin when the pinned connection closes, as the sandbox
// dialer's connection does.
type releasingConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *releasingConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// pinRoutes is a pin's dial for tests: it records every address it is asked
// for and opens the ones in routes (name:port to a test server's address).
type pinRoutes struct {
	mu     sync.Mutex
	routes map[string]string
	dialed []string
}

func (p *pinRoutes) dial(ctx context.Context, network, addr string, open DialFunc) (net.Conn, error) {
	p.mu.Lock()
	p.dialed = append(p.dialed, addr)
	real, ok := p.routes[addr]
	p.mu.Unlock()
	if !ok {
		return nil, errors.New("egress denied: " + addr)
	}
	return open(ctx, network, real)
}

// pinnedClient is proxyClient with every connection to the proxy pinned to pin.
func pinnedClient(t *testing.T, tr *Traffic, proxyURL string, pin *pinRoutes) *http.Client {
	t.Helper()
	client := proxyClient(t, tr, proxyURL)
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		release, err := tr.PinUpstream(ctx, conn.LocalAddr(), pin.dial)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return &releasingConn{Conn: conn, release: release}, nil
	}
	return client
}

func (p *pinRoutes) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.dialed)
}

// For a pinned client connection the recording proxy dials no target itself:
// every upstream connection (a plain-HTTP request, one for another host on
// the same connection, a CONNECT tunnel) is opened by the pin's dial, which
// also refuses. None of the names resolves, so only the pin reaches a server.
func TestPinUpstreamOpensEveryUpstreamConnection(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "plain %s %s", r.Host, r.URL.Path)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "secure %s %s", r.Host, r.URL.Path)
	}))
	defer secure.Close()
	pin := &pinRoutes{routes: map[string]string{
		"pinned.example:80":  strings.TrimPrefix(plain.URL, "http://"),
		"other.example:80":   strings.TrimPrefix(plain.URL, "http://"),
		"pinned.example:443": strings.TrimPrefix(secure.URL, "https://"),
	}}

	tr, _, proxyURL := startProxy(t)
	client := pinnedClient(t, tr, proxyURL, pin)
	for _, tc := range []struct{ url, want string }{
		{"http://pinned.example/p", "plain pinned.example /p"},
		{"http://other.example/o", "plain other.example /o"},
		{"https://pinned.example/s", "secure pinned.example /s"},
	} {
		resp, err := client.Get(tc.url)
		if err != nil {
			t.Fatalf("%s: %v", tc.url, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != tc.want {
			t.Fatalf("%s: %d %q, want %q", tc.url, resp.StatusCode, body, tc.want)
		}
	}
	if resp, err := client.Get("http://refused.example/"); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("a target the pin refuses answered 200")
		}
	}
	want := []string{"pinned.example:80", "other.example:80", "pinned.example:443", "refused.example:80"}
	if got := pin.seen(); !slices.Equal(got, want) {
		t.Fatalf("the pin dialled %q, want %q", got, want)
	}

	// A connection that is not pinned is served as before, without the pin.
	direct := proxyClient(t, tr, proxyURL)
	resp, err := direct.Get(plain.URL + "/direct")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !slices.Equal(pin.seen(), want) {
		t.Fatalf("unpinned connection: status %d, pin dialled %q", resp.StatusCode, pin.seen())
	}
}

// The pin changes who checks the target, not the way out of this host: with a
// global egress proxy set, the address the pin approves is opened through it,
// as every other connection of the recording proxy is, so a target never sees
// the panel's own address.
func TestPinUpstreamOpensThroughTheGlobalProxy(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "plain %s", r.Host)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "secure %s", r.Host)
	}))
	defer secure.Close()
	plainAddr, secureAddr := strings.TrimPrefix(plain.URL, "http://"), strings.TrimPrefix(secure.URL, "https://")

	// The global egress proxy: it records each CONNECT and tunnels it.
	var mu sync.Mutex
	var connects []string
	global := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		connects = append(connects, r.Host+" "+r.Header.Get("Proxy-Authorization"))
		mu.Unlock()
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer up.Close()
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(up, client) }()
		_, _ = io.Copy(client, up)
	}))
	defer global.Close()

	tr, _, proxyURL := startProxy(t)
	gu, _ := url.Parse(global.URL)
	gu.User = url.UserPassword("u", "p")
	if err := tr.SetUpstreamProxy(gu.String()); err != nil {
		t.Fatal(err)
	}
	pin := &pinRoutes{routes: map[string]string{"pinned.example:80": plainAddr, "pinned.example:443": secureAddr}}
	client := pinnedClient(t, tr, proxyURL, pin)
	for _, tc := range []struct{ url, want string }{
		{"http://pinned.example/", "plain pinned.example"},
		{"https://pinned.example/", "secure pinned.example"},
	} {
		resp, err := client.Get(tc.url)
		if err != nil {
			t.Fatalf("%s: %v", tc.url, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != tc.want {
			t.Fatalf("%s: %d %q, want %q", tc.url, resp.StatusCode, body, tc.want)
		}
	}
	// "dTpw" is base64("u:p"): the proxy's own credentials, and the address
	// the pin approved, not the name the client asked for.
	mu.Lock()
	got := slices.Clone(connects)
	mu.Unlock()
	if want := []string{plainAddr + " Basic dTpw", secureAddr + " Basic dTpw"}; !slices.Equal(got, want) {
		t.Fatalf("the global egress proxy saw %q, want %q", got, want)
	}
}

// Once released, a pin opens nothing more: a connection that was pinned does
// not fall back to the recording proxy's own dial.
func TestPinUpstreamReleasedPinOpensNothing(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer plain.Close()
	addr := strings.TrimPrefix(plain.URL, "http://")
	pin := &pinRoutes{routes: map[string]string{"pinned.example:80": addr, "other.example:80": addr}}

	tr, _, proxyURL := startProxy(t)
	u, _ := url.Parse(proxyURL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	release, err := tr.PinUpstream(context.Background(), c.LocalAddr(), pin.dial)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	get := func(host string) (int, error) {
		if _, err := fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host); err != nil {
			return 0, err
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return 0, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	if got, err := get("pinned.example"); err != nil || got != http.StatusOK {
		t.Fatalf("pinned request: status %d, %v", got, err)
	}
	release()
	// The proxy answers with an error or closes the connection first.
	if got, err := get("other.example"); err == nil && got == http.StatusOK {
		t.Fatal("a request after the release was served")
	}
	if got := pin.seen(); !slices.Equal(got, []string{"pinned.example:80"}) {
		t.Fatalf("the pin dialled %q, want only the request before the release", got)
	}
}

// A pin for a connection the recording proxy does not know is an error: its
// first request would be served unpinned.
func TestPinUpstreamUnknownConnection(t *testing.T) {
	tr, _, _ := startProxy(t)
	dial := func(context.Context, string, string, DialFunc) (net.Conn, error) { return nil, errors.New("unused") }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := tr.PinUpstream(ctx, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, dial); err == nil {
		t.Fatal("pinned a connection the recording proxy never accepted")
	}
	if _, err := tr.PinUpstream(context.Background(), nil, dial); err == nil {
		t.Fatal("pinned without a connection")
	}
	if _, err := tr.PinUpstream(context.Background(), &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, nil); err == nil {
		t.Fatal("pinned without a dialer")
	}
	// Nothing is left behind for a later connection from that address.
	if _, ok := tr.pinned.Load("127.0.0.1:9"); ok {
		t.Fatal("a failed pin stayed registered")
	}
}
