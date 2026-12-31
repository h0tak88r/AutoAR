package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const checkSecret = "check-secret-0001"

// unusedAddr has no listener: nothing binds port 1 in the test environment,
// unlike a port released by a closed listener, which another test can take.
const unusedAddr = "127.0.0.1:1"

// testTLS returns a server config and the pool that trusts it. The
// certificate is httptest's: valid for example.com and 127.0.0.1.
func testTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &tls.Config{Certificates: srv.TLS.Certificates}, srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
}

// trustTestTLS makes the check trust pool for the rest of the test.
func trustTestTLS(t *testing.T, pool *x509.CertPool) {
	old := proxyCheckRootCAs
	proxyCheckRootCAs = pool
	t.Cleanup(func() { proxyCheckRootCAs = old })
}

// echoReply is what a fake echo host does with the request it gets: write the
// raw response bytes, then optionally stall.
type echoReply struct {
	raw   string
	stall bool
}

func ipReply(body string) echoReply {
	return echoReply{raw: "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body}
}

// serveEcho answers one HTTP request on c, over TLS when cfg is set. record,
// when set, gets the request line's target before the reply is written, so a
// test that has read the reply has also seen it recorded.
func serveEcho(c net.Conn, br *bufio.Reader, cfg *tls.Config, reply echoReply, record func(string)) {
	rd := br
	var w io.Writer = c
	if cfg != nil {
		tc := tls.Server(&bufferedConn{Conn: c, r: br}, cfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		rd, w = bufio.NewReader(tc), tc
	}
	req, err := http.ReadRequest(rd)
	if err != nil {
		return
	}
	if record != nil {
		record(req.RequestURI)
	}
	io.WriteString(w, reply.raw)
	if reply.stall {
		time.Sleep(5 * time.Second)
	}
}

// fakeSOCKS5 is a SOCKS5 proxy that answers the greeting with method, accepts
// only user:pass in the RFC 1929 exchange, and serves CONNECT as the echo
// host itself (over TLS when echoTLS is set). It records what it saw.
type fakeSOCKS5 struct {
	addr string

	mu      sync.Mutex
	offered [][]byte // methods offered, per connection
	targets []string // CONNECT targets
	paths   []string // echo request targets
}

func (f *fakeSOCKS5) seen() (offered [][]byte, targets, paths []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.offered...), append([]string(nil), f.targets...), append([]string(nil), f.paths...)
}

func newFakeSOCKS5(t *testing.T, method byte, user, pass string, echoTLS *tls.Config, reply echoReply) *fakeSOCKS5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeSOCKS5{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c, method, user, pass, echoTLS, reply)
		}
	}()
	return f
}

func (f *fakeSOCKS5) serve(c net.Conn, method byte, user, pass string, echoTLS *tls.Config, reply echoReply) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	f.mu.Lock()
	f.offered = append(f.offered, methods)
	f.mu.Unlock()
	c.Write([]byte{0x05, method})
	switch method {
	case 0x00:
	case 0x02:
		b := make([]byte, 2)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		name := make([]byte, b[1])
		io.ReadFull(br, name)
		pl, _ := br.ReadByte()
		pw := make([]byte, pl)
		io.ReadFull(br, pw)
		if string(name) != user || string(pw) != pass {
			c.Write([]byte{0x01, 0x01})
			return
		}
		c.Write([]byte{0x01, 0x00})
	default:
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x03:
		l, _ := br.ReadByte()
		h := make([]byte, l)
		io.ReadFull(br, h)
		host = string(h)
	case 0x01:
		h := make([]byte, 4)
		io.ReadFull(br, h)
		host = net.IP(h).String()
	default:
		return
	}
	pb := make([]byte, 2)
	io.ReadFull(br, pb)
	f.mu.Lock()
	f.targets = append(f.targets, net.JoinHostPort(host, strconv.Itoa(int(pb[0])<<8|int(pb[1]))))
	f.mu.Unlock()
	c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x30, 0x39})
	serveEcho(c, br, echoTLS, reply, func(path string) {
		f.mu.Lock()
		f.paths = append(f.paths, path)
		f.mu.Unlock()
	})
}

// fakeHTTPProxy is an HTTP proxy (TLS to the proxy when proxyTLS is set) that
// answers absolute-form requests as the echo host, and CONNECT by serving the
// echo itself through the tunnel (over TLS when echoTLS is set). It records
// the request lines and the Proxy-Authorization it saw.
type fakeHTTPProxy struct {
	addr string

	mu    sync.Mutex
	lines []string
	auth  []string
}

func (f *fakeHTTPProxy) seen() (lines, auth []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lines...), append([]string(nil), f.auth...)
}

func newFakeHTTPProxy(t *testing.T, proxyTLS, echoTLS *tls.Config, connectStatus int, reply echoReply) *fakeHTTPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeHTTPProxy{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				if proxyTLS != nil {
					tc := tls.Server(c, proxyTLS)
					if tc.Handshake() != nil {
						return
					}
					c = tc
				}
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				f.mu.Lock()
				f.lines = append(f.lines, req.Method+" "+req.RequestURI)
				f.auth = append(f.auth, req.Header.Get("Proxy-Authorization"))
				f.mu.Unlock()
				if req.Method != http.MethodConnect {
					io.WriteString(c, reply.raw)
					if reply.stall {
						time.Sleep(5 * time.Second)
					}
					return
				}
				if connectStatus != 200 {
					// The refusal promises a body it never sends: the check
					// must classify the status without waiting for it.
					io.WriteString(c, "HTTP/1.1 "+strconv.Itoa(connectStatus)+" Refused "+checkSecret+"\r\nContent-Length: 100\r\n\r\n")
					time.Sleep(5 * time.Second)
					return
				}
				io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				serveEcho(c, br, echoTLS, reply, nil)
			}(c)
		}
	}()
	return f
}

// replyListener accepts and writes reply (nil: nothing), then holds the
// connection open until the test ends.
func replyListener(t *testing.T, reply []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if reply != nil {
				c.Write(reply)
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	return ln.Addr().String()
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func probe(t *testing.T, proxy, echo string, timeout time.Duration) proxyCheckResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var e *url.URL
	if echo != "" {
		e = mustURL(t, echo)
	}
	r := probeProxy(ctx, mustURL(t, proxy), e)
	// No result may carry the address, its password, or remote text.
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "check-secret") || strings.Contains(string(b), "127.0.0.1") || strings.Contains(string(b), "Refused") {
		t.Fatalf("the result leaks the address or remote text: %s", b)
	}
	return r
}

func TestProxyCheckReachability(t *testing.T) {
	socksAuth := newFakeSOCKS5(t, 0x02, "u", checkSecret, nil, echoReply{})
	socksOpen := newFakeSOCKS5(t, 0x00, "", "", nil, echoReply{})
	socksRefuse := newFakeSOCKS5(t, 0xFF, "", "", nil, echoReply{})
	plain := replyListener(t, nil) // an http proxy is only dialed
	serverTLS, pool := testTLS(t)
	tlsProxy := newFakeHTTPProxy(t, serverTLS, nil, 200, echoReply{})

	cases := []struct {
		name, proxy    string
		ok             bool
		handshake, err string
	}{
		{"http dials", "http://u:" + checkSecret + "@" + plain, true, handshakeTCP, ""},
		{"http nothing listening", "http://u:" + checkSecret + "@" + unusedAddr, false, "", msgProxyCheckConnect},
		{"https untrusted certificate", "https://u:" + checkSecret + "@" + tlsProxy.addr, false, "", msgProxyCheckTLS},
		{"socks5 credentials accepted", "socks5://u:" + checkSecret + "@" + socksAuth.addr, true, handshakeSOCKS5Auth, ""},
		{"socks5 wrong password", "socks5://u:wrong-check-secret@" + socksAuth.addr, false, "", msgProxyCheckAuth},
		{"socks5 no auth", "socks5://" + socksOpen.addr, true, handshakeSOCKS5, ""},
		// Offered only user/pass, a proxy that wants no-auth must not pass:
		// the password would go unchecked.
		{"socks5 credentials offered, no-auth chosen", "socks5://u:" + checkSecret + "@" + socksOpen.addr, false, "", msgProxyCheckSOCKS5Meth},
		{"socks5 method refused", "socks5://" + socksRefuse.addr, false, "", msgProxyCheckSOCKS5Meth},
		{"socks5 empty password", "socks5://u:@" + socksAuth.addr, false, "", msgProxyCheckCredsLength},
		{"socks5 empty username", "socks5://:" + checkSecret + "@" + socksAuth.addr, false, "", msgProxyCheckCredsLength},
		{"socks5 not a socks proxy", "socks5://" + replyListener(t, []byte("HTTP/1.1 400 Bad Request\r\n\r\n")), false, "", msgProxyCheckSOCKS5},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := probe(t, c.proxy, "", 3*time.Second)
			if r.Mode != proxyCheckReachability || r.OK != c.ok || r.Handshake != c.handshake || r.Error != c.err {
				t.Fatalf("got %+v", r)
			}
		})
	}

	// The exact methods offered: only the one the entry uses.
	offered, _, _ := socksAuth.seen()
	if len(offered) == 0 {
		t.Fatal("the SOCKS5 proxy saw no greeting")
	}
	for _, m := range offered {
		if string(m) != "\x02" {
			t.Fatalf("offered %x to a proxy with credentials, want only 02", m)
		}
	}
	offered, _, _ = socksOpen.seen()
	if len(offered) != 2 || string(offered[0]) != "\x00" || string(offered[1]) != "\x02" {
		t.Fatalf("offered %x, want 00 without credentials and 02 with them", offered)
	}

	t.Run("https trusted certificate", func(t *testing.T) {
		trustTestTLS(t, pool)
		r := probe(t, "https://u:"+checkSecret+"@"+tlsProxy.addr, "", 3*time.Second)
		if !r.OK || r.Handshake != handshakeTLS {
			t.Fatalf("got %+v", r)
		}
	})
}

func TestProxyCheckTimeout(t *testing.T) {
	for _, echo := range []string{"", "http://echo.invalid/"} {
		start := time.Now()
		r := probe(t, "socks5://u:"+checkSecret+"@"+replyListener(t, nil), echo, 300*time.Millisecond)
		if r.OK || r.Error != msgProxyCheckTimeout {
			t.Fatalf("echo %q: got %+v", echo, r)
		}
		if time.Since(start) > 3*time.Second {
			t.Fatalf("echo %q: the check outlived its context: %v", echo, time.Since(start))
		}
	}
}

func TestProxyCheckEcho(t *testing.T) {
	serverTLS, pool := testTLS(t)
	trustTestTLS(t, pool)

	t.Run("http proxy, http echo: absolute form with credentials", func(t *testing.T) {
		p := newFakeHTTPProxy(t, nil, nil, 200, ipReply("203.0.113.7\n"))
		r := probe(t, "http://u:"+checkSecret+"@"+p.addr, "http://echo.invalid/ip", 3*time.Second)
		if !r.OK || r.Mode != proxyCheckEcho || r.EgressIP != "203.0.113.7" || r.Note != "" {
			t.Fatalf("got %+v", r)
		}
		lines, auth := p.seen()
		if len(lines) != 1 || lines[0] != "GET http://echo.invalid/ip" || !strings.HasPrefix(auth[0], "Basic ") {
			t.Fatalf("the proxy saw %q with auth %q", lines, auth)
		}
	})

	t.Run("https proxy, https echo: CONNECT, then TLS to the echo host", func(t *testing.T) {
		p := newFakeHTTPProxy(t, serverTLS, serverTLS, 200, ipReply("2001:db8::7"))
		r := probe(t, "https://u:"+checkSecret+"@"+p.addr, "https://example.com/ip", 3*time.Second)
		if !r.OK || r.EgressIP != "2001:db8::7" {
			t.Fatalf("got %+v", r)
		}
		lines, auth := p.seen()
		if len(lines) != 1 || lines[0] != "CONNECT example.com:443" || !strings.HasPrefix(auth[0], "Basic ") {
			t.Fatalf("the proxy saw %q with auth %q", lines, auth)
		}
	})

	t.Run("socks5 echo: credentials enforced, the name sent to the proxy", func(t *testing.T) {
		p := newFakeSOCKS5(t, 0x02, "u", checkSecret, serverTLS, ipReply("198.51.100.9"))
		r := probe(t, "socks5://u:"+checkSecret+"@"+p.addr, "https://example.com:8443/ip", 3*time.Second)
		if !r.OK || r.EgressIP != "198.51.100.9" {
			t.Fatalf("got %+v", r)
		}
		offered, targets, paths := p.seen()
		if len(offered) != 1 || string(offered[0]) != "\x02" || len(targets) != 1 || targets[0] != "example.com:8443" || len(paths) != 1 || paths[0] != "/ip" {
			t.Fatalf("offered %x, connect %q, path %q", offered, targets, paths)
		}
		if r := probe(t, "socks5://u:wrong-check-secret@"+p.addr, "https://example.com/ip", 3*time.Second); r.OK || r.Error != msgProxyCheckAuth {
			t.Fatalf("wrong password in echo mode: %+v", r)
		}
	})

	cases := []struct {
		name   string
		status int
		reply  echoReply
		ok     bool
		err    string
		note   string
	}{
		{"407 on the request", 200, echoReply{raw: "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"}, false, msgProxyCheckAuth, ""},
		{"407 on CONNECT", 407, echoReply{}, false, msgProxyCheckAuth, ""},
		{"CONNECT refused keeps its code", 403, echoReply{}, false, "the proxy refused the tunnel to the echo host (HTTP 403)", ""},
		{"redirect not followed", 200, echoReply{raw: "HTTP/1.1 302 Found\r\nLocation: https://example.com/elsewhere\r\nContent-Length: 0\r\n\r\n"}, false, "the echo URL answered HTTP 302", ""},
		{"reason phrase and body not echoed", 200, echoReply{raw: "HTTP/1.1 502 Upstream " + checkSecret + "\r\nContent-Length: 4\r\n\r\nnope"}, false, "the echo URL answered HTTP 502", ""},
		{"not an IP", 200, ipReply("<html>hello</html>"), true, "", msgProxyCheckNoIP},
		{"IPv6 zone refused", 200, ipReply("fe80::1%evil-text"), true, "", msgProxyCheckNoIP},
		{"truncated body", 200, echoReply{raw: "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n203.0"}, false, msgProxyCheckEchoReply, ""},
		{"stalled body", 200, echoReply{raw: "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n203.0", stall: true}, false, msgProxyCheckTimeout, ""},
		{"garbage instead of HTTP", 200, echoReply{raw: "\x00\x01junk " + checkSecret + "\r\n\r\n"}, false, msgProxyCheckEchoReply, ""},
		{"interim 1xx skipped", 200, echoReply{raw: "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n" + ipReply("203.0.113.8").raw}, true, "", ""},
		{"101 upgrade refused", 200, echoReply{raw: "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n203.0.113.8"}, false, msgProxyCheckEchoReply, ""},
		{"body past the limit", 200, ipReply("203.0.113.8" + strings.Repeat(" ", 80)), true, "", msgProxyCheckNoIP},
		{"oversized head", 200, echoReply{raw: "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("a", 80<<10) + "\r\nContent-Length: 11\r\n\r\n203.0.113.8"}, false, msgProxyCheckEchoReply, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := newFakeHTTPProxy(t, nil, serverTLS, c.status, c.reply)
			r := probe(t, "http://u:"+checkSecret+"@"+p.addr, "https://example.com/", time.Second)
			wantIP := ""
			if c.ok && c.note == "" {
				wantIP = "203.0.113.8"
			}
			if r.OK != c.ok || r.Error != c.err || r.Note != c.note || r.EgressIP != wantIP {
				t.Fatalf("got %+v", r)
			}
		})
	}

	if r := probe(t, "http://u:"+checkSecret+"@"+unusedAddr, "http://echo.invalid/", 3*time.Second); r.OK || r.Error != msgProxyCheckConnect {
		t.Fatalf("nothing listening: %+v", r)
	}
}

func TestValidateProxyCheckURL(t *testing.T) {
	t.Parallel()
	for raw, ok := range map[string]bool{
		"":                                  true,
		"  ":                                true,
		"https://echo.example/ip":           true,
		"http://10.0.0.5:8080/":             true,
		"https://echo.example/ip?token=abc": true,
		"ftp://echo.example/":               false,
		"echo.example/ip":                   false,
		"https://user:pw@echo.example/":     false,
		"https:///nohost":                   false,
		"https://echo.example:0/":           false,
		"https://echo.example:70000/":       false,
		"https://echo.example/" + strings.Repeat("a", 2048): false,
	} {
		_, err := validateProxyCheckURL(raw)
		if (err == nil) != ok {
			t.Errorf("%q: err %v, want ok=%t", raw, err, ok)
		}
		if err != nil && strings.Contains(err.Error(), "pw@") {
			t.Errorf("%q: the error quotes the value", raw)
		}
	}
}
