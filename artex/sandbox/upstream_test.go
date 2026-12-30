package sandbox

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	upstreamUser = "op@example"
	upstreamPass = "s3cr3t/pass:word"
)

// operatorProxy is a proxy as an operator runs it, HTTP CONNECT or SOCKS5, on
// loopback. It notes the connections it gets and the targets it is asked for.
type operatorProxy struct {
	scheme string
	auth   bool
	bound  string // SOCKS5 bound address: type, address, port
	addr   netip.AddrPort

	mu      sync.Mutex
	conns   int
	targets []string
}

// serveProxy accepts connections on loopback for handle until the test ends.
func serveProxy(t *testing.T, handle func(net.Conn)) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func newOperatorProxy(t *testing.T, scheme string, auth bool) *operatorProxy {
	o := &operatorProxy{scheme: scheme, auth: auth, bound: "\x01\x00\x00\x00\x00\x00\x00"}
	o.addr = serveProxy(t, o.handle)
	return o
}

func (o *operatorProxy) handle(c net.Conn) {
	o.mu.Lock()
	o.conns++
	o.mu.Unlock()
	br := bufio.NewReader(c)
	read := func(n int) string {
		b := make([]byte, n)
		_, _ = io.ReadFull(br, b)
		return string(b)
	}
	var target, opened string
	if o.scheme == "http" {
		r, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		want := ""
		if o.auth {
			want = "Basic " + base64.StdEncoding.EncodeToString([]byte(upstreamUser+":"+upstreamPass))
		}
		if r.Method != http.MethodConnect || r.Header.Get("Proxy-Authorization") != want || r.Host != r.RequestURI {
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
			return
		}
		target, opened = r.RequestURI, "HTTP/1.1 200 Connection established\r\n\r\n"
	} else {
		methods := read(int(read(2)[1]))
		if o.auth {
			if !strings.Contains(methods, "\x02") {
				return
			}
			_, _ = io.WriteString(c, "\x05\x02")
			user := read(int(read(2)[1]))
			ok := user == upstreamUser && read(int(read(1)[0])) == upstreamPass
			if _, _ = io.WriteString(c, map[bool]string{true: "\x01\x00", false: "\x01\x01"}[ok]); !ok {
				return
			}
		} else {
			_, _ = io.WriteString(c, "\x05\x00")
		}
		if read(4) != "\x05\x01\x00\x01" { // CONNECT to an IPv4 address, never a name
			return
		}
		ip, port := net.IP(read(4)), read(2)
		target = fmt.Sprintf("%s:%d", ip, int(port[0])<<8|int(port[1]))
		opened = "\x05\x00\x00" + o.bound
	}
	o.mu.Lock()
	o.targets = append(o.targets, target)
	o.mu.Unlock()
	up, err := net.Dial("tcp", target)
	if err != nil {
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, opened)
	relayBidirectional(c, br, up)
}

// asked returns how many connections the proxy got and their targets, in order.
func (o *operatorProxy) asked() (int, []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	slices.Sort(o.targets)
	return o.conns, slices.Clone(o.targets)
}

// throughUpstream sends pol through the proxy at addr and fails the test on any
// connection that pol opens to a target itself.
func throughUpstream(t *testing.T, pol *EgressPolicy, scheme string, addr netip.AddrPort, auth bool) {
	pol.upstream = &upstreamProxy{scheme: scheme, addr: addr, timeout: 10 * time.Second}
	if auth {
		pol.upstream.user = url.UserPassword(upstreamUser, upstreamPass)
	}
	pol.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		t.Errorf("direct connection to %s", addr)
		return nil, errors.New("direct connection")
	}
}

func serveSOCKS(t *testing.T, p *EgressProxy) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = p.ServeSOCKS5(context.Background(), ln) }()
	return ln.Addr().String()
}

// wireStatus sends raw to an HTTP proxy and returns the status and the body.
func wireStatus(t *testing.T, addr, raw string) (int, string) {
	t.Helper()
	c := dialWire(t, addr)
	_, _ = io.WriteString(c, raw)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("%q: %v", raw, err)
	}
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// Plain HTTP, CONNECT and SOCKS5, recorded or not, reach the target through the
// operator's proxy, which is asked for the pinned address and not for the name.
func TestUpstreamProxyCarriesEveryConnection(t *testing.T) {
	for _, c := range []struct {
		scheme, bound string
		auth          bool
	}{
		{"http", "", false},
		{"http", "", true},
		{"socks5", "\x01\x7f\x00\x00\x01\x04\x38", false},
		{"socks5", "\x03\x05proxy\x04\x38", true},
		{"socks5", "\x04" + strings.Repeat("\x00", 16) + "\x04\x38", true},
	} {
		t.Run(fmt.Sprintf("%s auth=%t bound=%d", c.scheme, c.auth, len(c.bound)), func(t *testing.T) {
			pol, logFile := captureTestPolicy(t)
			proxy := newOperatorProxy(t, c.scheme, c.auth)
			proxy.bound = c.bound
			throughUpstream(t, pol, c.scheme, proxy.addr, c.auth)
			origin, seen := wireOrigin(t)
			secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "tls-target")
			}))
			defer secure.Close()
			_, port, _ := net.SplitHostPort(origin)
			_, securePort, _ := net.SplitHostPort(secure.Listener.Addr().String())

			p := NewEgressProxy(pol)
			addr := serveWire(t, p)
			if code, _ := wireStatus(t, addr, "GET http://allowed.example:"+port+"/a HTTP/1.1\r\nHost: v.example\r\n\r\n"); code != 200 {
				t.Errorf("plain HTTP: status %d", code)
			} else if got := <-seen; got != "GET /a host=v.example body=0" {
				t.Errorf("the target got %q", got)
			}
			echo := serveProxy(t, func(c net.Conn) { _, _ = io.Copy(c, c) }).String()
			tunnel, br, resp := connect(t, addr, echo)
			if resp.StatusCode != 200 {
				t.Fatalf("CONNECT: %s", resp.Status)
			}
			echoes(t, tunnel, br)
			// The end of the client's data reaches the target: the echo ends too.
			conn, code := socksConnect(t, serveSOCKS(t, p), echo)
			if code != 0 {
				t.Fatalf("SOCKS5: reply %d", code)
			}
			echoes(t, conn, conn)
			_ = conn.(*net.TCPConn).CloseWrite()
			if rest, err := io.ReadAll(conn); err != nil || len(rest) != 0 {
				t.Errorf("after the client's end: %q, %v", rest, err)
			}

			client, rec, _ := captureChain(t, pol)
			for _, u := range []string{"http://allowed.example:" + port + "/b", "https://allowed.example:" + securePort + "/"} {
				resp, err := client.Get(u)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != 200 {
					t.Errorf("%s recorded: %s", u, resp.Status)
				}
			}
			if got, _ := rec.requests(); len(got) != 2 {
				t.Errorf("the recording proxy saw %v", got)
			}

			want := []string{origin, origin, echo, echo, secure.Listener.Addr().String()}
			slices.Sort(want)
			if n, got := proxy.asked(); n != len(want) || !slices.Equal(got, want) {
				t.Errorf("the operator's proxy got %d connections for %v, want %v", n, got, want)
			}
			hops := 0
			for _, e := range auditEntries(t, logFile) {
				if e.Decision == EgressDecisionUpstreamProxy {
					hops++
				} else if e.Decision != "allow" || e.ResolvedIP != "127.0.0.1" {
					t.Errorf("audit entry %+v", e)
				}
			}
			if hops != len(want) {
				t.Errorf("%d entries %s for %d connections", hops, EgressDecisionUpstreamProxy, len(want))
			}
		})
	}
}

// The scope, the block rules, the Host check and the never-list decide first: a
// refused target never becomes known to the operator's proxy.
func TestUpstreamProxyIsNotAskedForARefusedTarget(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	if err := pol.SetDeny([]DenyRule{{Kind: "exact_domain", Pattern: "admin.example"}}); err != nil {
		t.Fatal(err)
	}
	proxy := newOperatorProxy(t, "http", false)
	throughUpstream(t, pol, "http", proxy.addr, false)
	p := NewEgressProxy(pol)
	addr, socks := serveWire(t, p), serveSOCKS(t, p)
	for _, c := range []struct {
		request string
		status  int
	}{
		{"GET http://other.example/ HTTP/1.1\r\nHost: other.example\r\n\r\n", 403},
		{"GET http://127.0.0.2/ HTTP/1.1\r\nHost: 127.0.0.2\r\n\r\n", 403},
		{"GET http://rebind.allowed.example/ HTTP/1.1\r\nHost: rebind.allowed.example\r\n\r\n", 403},
		{"GET http://nowhere.allowed.example/ HTTP/1.1\r\nHost: nowhere.allowed.example\r\n\r\n", 502},
		{"GET http://allowed.example/ HTTP/1.1\r\nHost: admin.example\r\n\r\n", 403},
		{"GET http://allowed.example/ HTTP/1.1\r\nHost:\r\n\r\n", 400},
		{"CONNECT other.example:443 HTTP/1.1\r\nHost: other.example:443\r\n\r\n", 403},
		{"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n", 403},
	} {
		if code, _ := wireStatus(t, addr, c.request); code != c.status {
			t.Errorf("%q: status %d, want %d", c.request, code, c.status)
		}
	}
	if _, code := socksConnect(t, socks, "127.0.0.2:80"); code != 2 {
		t.Errorf("SOCKS5: reply %d, want 2", code)
	}
	client, _, _ := captureChain(t, pol)
	if resp, err := client.Get("http://other.example/"); err != nil || resp.StatusCode != 403 {
		t.Errorf("recorded: %v, %v", resp, err)
	}
	if n, targets := proxy.asked(); n != 0 {
		t.Errorf("the operator's proxy got %d connections for %v", n, targets)
	}
	for _, e := range auditEntries(t, logFile) {
		if e.Decision != "deny" && e.Decision != EgressDecisionResolveFailed {
			t.Errorf("audit entry %+v", e)
		}
	}
}

// Whatever goes wrong with the operator's proxy, no connection is made without
// it. The failure is reported as its own, without its credentials.
func TestUpstreamProxyFailsClosed(t *testing.T) {
	// scripted answers each message of the client with the next text, then
	// closes the connection.
	scripted := func(answers ...string) func(net.Conn) {
		return func(c net.Conn) {
			for _, a := range answers {
				if _, err := c.Read(make([]byte, 4096)); err != nil {
					return
				}
				_, _ = io.WriteString(c, a)
			}
		}
	}
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) }) // a defer would run before the parallel subtests
	leak := base64.StdEncoding.EncodeToString([]byte(upstreamUser + ":" + upstreamPass))
	for _, c := range []struct {
		name, scheme string
		handle       func(net.Conn)
		says         string // what the operator reads
	}{
		{"nothing listens", "http", nil, "cannot be reached"},
		{"nothing listens", "socks5", nil, "cannot be reached"},
		{"closes at once", "http", scripted(), ""}, // on the write or on the read
		{"closes at once", "socks5", scripted(), ""},
		{"says nothing", "http", func(net.Conn) { <-hang }, "gave no answer in time"},
		{"says nothing", "socks5", func(net.Conn) { <-hang }, "gave no answer in time"},
		{"another protocol", "http", scripted("SSH-2.0-OpenSSH_9.9\r\n"), "does not answer as an HTTP proxy"},
		{"another protocol", "socks5", scripted("HTTP/1.1 400 Bad Request\r\n\r\n"), "does not answer as a SOCKS5 proxy"},
		{"refuses the credentials", "http", scripted("HTTP/1.1 407 Basic " + leak + "\r\nX-Sent: " + leak + "\r\n\r\n" + leak), "answered CONNECT with status 407"},
		{"refuses the port", "http", scripted("HTTP/1.1 403 Forbidden\r\n\r\n"), "answered CONNECT with status 403"},
		{"cannot reach the target", "http", scripted("HTTP/1.1 503 connection refused\r\n\r\n"), "answered CONNECT with status 503"},
		{"no common method", "socks5", scripted("\x05\xff"), "asks for another authentication"},
		{"refuses the credentials", "socks5", scripted("\x05\x02", "\x01\x01"), "refused the user name or password"},
		{"general failure", "socks5", scripted("\x05\x00", "\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00"), "answered with SOCKS5 reply 1"},
		{"refuses the target", "socks5", scripted("\x05\x00", "\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00"), "answered with SOCKS5 reply 2"},
		{"stops inside the answer", "socks5", scripted("\x05\x00", "\x05\x00\x00\x01\x00"), "closed the connection without an answer"},
	} {
		t.Run(c.scheme+" "+c.name, func(t *testing.T) {
			t.Parallel()
			pol, logFile := captureTestPolicy(t)
			addr := netip.MustParseAddrPort("127.0.0.1:1")
			if c.handle != nil {
				addr = serveProxy(t, c.handle)
			}
			throughUpstream(t, pol, c.scheme, addr, true)
			start := time.Now()
			if c.name == "says nothing" {
				pol.upstream.timeout = 300 * time.Millisecond
			}
			target := serveProxy(t, func(net.Conn) { t.Error("the target was reached") }).String()
			_, port, _ := net.SplitHostPort(target)

			p := NewEgressProxy(pol)
			proxy := serveWire(t, p)
			said := ""
			for _, request := range []string{
				"GET http://allowed.example:" + port + "/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
				"CONNECT allowed.example:" + port + " HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
			} {
				code, body := wireStatus(t, proxy, request)
				said += body
				if code != http.StatusBadGateway || !strings.Contains(body, EnvEgressUpstreamProxy) || !strings.Contains(body, c.says) {
					t.Errorf("%q: status %d %q, want 502 naming the setting, %q", request, code, body, c.says)
				}
			}
			// Not 5: nmap would report the port of the target as closed.
			if _, code := socksConnect(t, serveSOCKS(t, p), target); code != 1 {
				t.Errorf("SOCKS5: reply %d, want 1", code)
			}
			client, _, _ := captureChain(t, pol)
			if resp, err := client.Get("http://allowed.example:" + port + "/"); err != nil || resp.StatusCode != http.StatusBadGateway {
				t.Errorf("recorded plain HTTP: %v, %v", resp, err)
			}
			if _, err := client.Get("https://allowed.example:" + port + "/"); err == nil {
				t.Error("recorded CONNECT: no error")
			}

			if c.name == "says nothing" && time.Since(start) < 5*pol.upstream.timeout {
				t.Errorf("answered after %v, want the time limit", time.Since(start))
			}

			var own []string
			for _, e := range auditEntries(t, logFile) {
				if e.Decision == EgressDecisionUpstreamProxyError {
					own = append(own, e.Protocol)
				} else if e.Decision == EgressDecisionError {
					t.Errorf("logged as a failure of the target: %+v", e)
				}
			}
			slices.Sort(own)
			if want := []string{"capture-http", "capture-https-connect", "http", "https-connect", "socks5"}; !slices.Equal(own, want) {
				t.Errorf("%s logged for %v, want %v", EgressDecisionUpstreamProxyError, own, want)
			}
			raw, _ := os.ReadFile(logFile)
			for _, secret := range []string{upstreamUser, upstreamPass, leak, addr.String()} {
				if strings.Contains(said+string(raw), secret) {
					t.Errorf("%q in an answer or in the audit log:\n%s%s", secret, said, raw)
				}
			}
		})
	}
}

// What a SOCKS5 proxy says about the target reads as it does without a proxy, so
// that a port scan still tells a closed port from an unreachable host.
func TestUpstreamProxyKeepsTheAnswerOfTheTarget(t *testing.T) {
	for _, reply := range []byte{3, 4, 5, 6} {
		pol, logFile := captureTestPolicy(t)
		throughUpstream(t, pol, "socks5", serveProxy(t, func(c net.Conn) {
			b := make([]byte, 64)
			_, _ = c.Read(b)
			_, _ = c.Write([]byte{5, 0})
			_, _ = c.Read(b)
			_, _ = c.Write([]byte{5, reply, 0, 1, 0, 0, 0, 0, 0, 0})
		}), false)
		if _, code := socksConnect(t, serveSOCKS(t, NewEgressProxy(pol)), "127.0.0.1:81"); code != reply {
			t.Errorf("reply %d reaches the client as %d", reply, code)
		}
		if log := auditEntries(t, logFile); len(log) != 2 || log[0].Decision != EgressDecisionUpstreamProxy || log[1].Decision != EgressDecisionError {
			t.Errorf("reply %d: audit %+v, want %s and %s", reply, log, EgressDecisionUpstreamProxy, EgressDecisionError)
		}
	}
}

// The audit log names a connection before the operator's proxy hears of it.
func TestUpstreamProxyIsLoggedBeforeTheHop(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	before := make(chan []byte, 1)
	throughUpstream(t, pol, "http", serveProxy(t, func(net.Conn) {
		raw, _ := os.ReadFile(logFile)
		before <- raw
	}), false)
	_, _, err := pol.DialPinned(context.Background(), "allowed.example", 8443, "https-connect")
	if err == nil {
		t.Fatal("connected")
	}
	log := auditEntries(t, logFile)
	if len(log) != 2 || log[1].Decision != EgressDecisionUpstreamProxyError {
		t.Fatalf("audit %+v, want the hop and its failure", log)
	}
	e := log[0]
	e.TS = ""
	if want := (EgressLogEntry{TaskID: "cap-1", Host: "allowed.example", Port: 8443, ResolvedIP: "127.0.0.1", Protocol: "https-connect", Decision: EgressDecisionUpstreamProxy}); e != want {
		t.Errorf("entry %+v, want %+v", e, want)
	}
	if raw := string(<-before); strings.Count(raw, "\n") != 1 || !strings.Contains(raw, `"`+EgressDecisionUpstreamProxy+`"`) {
		t.Errorf("the log when the proxy got the connection: %q", raw)
	}
}

// The error of a tunnel that breaks after it was opened names the peer of the
// connection, which is the operator's proxy.
func TestUpstreamProxyAddressStaysOutOfABrokenTunnel(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	addr := serveProxy(t, func(c net.Conn) {
		b := make([]byte, 4096)
		_, _ = c.Read(b)
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		_, _ = c.Read(b)
		_ = c.(*net.TCPConn).SetLinger(0) // reset
	})
	throughUpstream(t, pol, "http", addr, false)
	code, body := wireStatus(t, serveWire(t, NewEgressProxy(pol)), "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n")
	if code != http.StatusBadGateway || !strings.Contains(body, "reset") {
		t.Errorf("%d %q, want a 502 for the reset", code, body)
	}
	if strings.Contains(body, addr.Addr().String()) || strings.Contains(body, fmt.Sprint(addr.Port())) {
		t.Errorf("%q names the proxy at %s", body, addr)
	}
}

// The direct leg answers the recording proxy with the name of the setting, and not
// before the last byte of the request.
func TestUpstreamProxyFailureIsMarkedForTheRecorder(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	throughUpstream(t, pol, "http", netip.MustParseAddrPort("127.0.0.1:1"), false)
	leg := NewEgressProxy(pol)
	leg.FromRecorder = true
	leg.CaptureDirectToken = testCaptureToken
	addr := serveWire(t, leg)
	// The direct leg requires the capture token on every request, so each carries
	// it (the recording proxy does the same); the third also overrides the Host.
	tokenAuth := directLegAuth("", testCaptureToken)
	overrideAuth := directLegAuth("v.example", testCaptureToken)
	for _, request := range []string{
		"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\nProxy-Authorization: " + tokenAuth + "\r\n\r\n",
		"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nProxy-Authorization: " + tokenAuth + "\r\n\r\n",
		"POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nProxy-Authorization: " + overrideAuth +
			"\r\nContent-Length: 1000000\r\n\r\n" + strings.Repeat("x", 1000000),
	} {
		c := dialWire(t, addr)
		last := len(request) - 1
		_, _ = io.WriteString(c, request[:last])
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, err := c.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%.40q: answered before its last byte (%v)", request, err)
			continue
		}
		_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
		_, _ = io.WriteString(c, request[last:])
		if got, err := io.ReadAll(c); err != nil || string(got) != EnvEgressUpstreamProxy+"\r\n\r\n" {
			t.Errorf("%.40q: answer %q, %v", request, got, err)
		}
	}
}

// The header of the answer to CONNECT is bounded, the tunnel after it is not, and
// interim answers are not the final one.
func TestUpstreamProxyConnectAnswer(t *testing.T) {
	answering := func(answer string) *upstreamProxy {
		return &upstreamProxy{scheme: "http", timeout: 5 * time.Second, addr: serveProxy(t, func(c net.Conn) {
			_, _ = c.Read(make([]byte, 4096))
			_, _ = io.WriteString(c, answer)
			_, _ = io.Copy(io.Discard, c)
		})}
	}
	ctx := context.Background()
	conn, err := answering("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\n\r\nSSH-2.0-x\r\n").dial(ctx, "tcp", "127.0.0.1:22")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	// A target that speaks first: its bytes came with the answer.
	if got, err := bufio.NewReader(conn).ReadString('\n'); got != "SSH-2.0-x\r\n" {
		t.Errorf("after the answer: %q, %v", got, err)
	}
	if _, err := answering("HTTP/1.1 101 Switching Protocols\r\n\r\n").dial(ctx, "tcp", "127.0.0.1:22"); err == nil || !strings.Contains(err.Error(), "status 101") {
		t.Errorf("101: %v", err)
	}

	endless := &upstreamProxy{scheme: "http", timeout: 5 * time.Second, addr: serveProxy(t, func(c net.Conn) {
		_, err := io.WriteString(c, "HTTP/1.1 200 OK\r\n")
		for line := "X-Fill: " + strings.Repeat("x", 1000) + "\r\n"; err == nil; time.Sleep(time.Millisecond) {
			_, err = io.WriteString(c, line)
		}
	})}
	start := time.Now()
	if _, err := endless.dial(ctx, "tcp", "127.0.0.1:22"); !errors.Is(err, errUpstreamProxy) || time.Since(start) > 3*time.Second {
		t.Errorf("endless header: %v after %v, want a failure before the time limit", err, time.Since(start))
	}

	pol, _ := captureTestPolicy(t)
	throughUpstream(t, pol, "http", newOperatorProxy(t, "http", false).addr, false)
	echo := serveProxy(t, func(c net.Conn) { _, _ = io.Copy(c, c) }).String()
	c, code := socksConnect(t, serveSOCKS(t, NewEgressProxy(pol)), echo)
	if code != 0 {
		t.Fatalf("reply %d", code)
	}
	sent := strings.Repeat("0123456789abcdef", 5*upstreamProxyMaxHead/16)
	go func() {
		_, _ = io.WriteString(c, sent)
		_ = c.(*net.TCPConn).CloseWrite()
	}()
	if got, err := io.ReadAll(c); string(got) != sent {
		t.Errorf("%d of %d bytes came back: %v", len(got), len(sent), err)
	}
}

// Only a peer that does not speak SOCKS5 is called one: ssh -D closes the
// connection when it cannot reach the target.
func TestUpstreamProxySOCKS5ClosesWithoutAnAnswer(t *testing.T) {
	for answer, want := range map[string]string{
		"":         "does not answer as a SOCKS5 proxy",
		"SSH-2.0":  "does not answer as a SOCKS5 proxy",
		"\x05\x00": "closed the connection without an answer",
	} {
		u := &upstreamProxy{scheme: "socks5", timeout: 5 * time.Second, addr: serveProxy(t, func(c net.Conn) {
			_, _ = c.Read(make([]byte, 64))
			_, _ = io.WriteString(c, answer)
			_, _ = c.Read(make([]byte, 64))
		})}
		if answer == "" {
			u.addr = serveProxy(t, func(c net.Conn) { _, _ = c.Read(make([]byte, 64)) })
		}
		if _, err := u.dial(context.Background(), "tcp", "127.0.0.1:81"); !errors.Is(err, errUpstreamProxy) || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("%q: %v, want %q", answer, err, want)
		}
	}
}

// The bytes that name an IPv6 target, and the Host of CONNECT that an HTTP/1.1
// proxy requires.
func TestUpstreamProxyRequestForAnIPv6Target(t *testing.T) {
	const target = "[2001:db8::7]:443"
	ip := netip.MustParseAddr("2001:db8::7").As16()
	for scheme, c := range map[string]struct{ first, opened, want string }{
		"http":   {"", "HTTP/1.1 200 OK\r\n\r\n", "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"},
		"socks5": {"\x05\x00", "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00", "\x05\x01\x00\x04" + string(ip[:]) + "\x01\xbb"},
	} {
		got := make(chan string, 1)
		u := &upstreamProxy{scheme: scheme, timeout: 5 * time.Second, addr: serveProxy(t, func(c2 net.Conn) {
			b := make([]byte, 4096)
			if c.first != "" {
				_, _ = c2.Read(b)
				_, _ = io.WriteString(c2, c.first)
			}
			n, _ := c2.Read(b)
			got <- string(b[:n])
			_, _ = io.WriteString(c2, c.opened)
		})}
		conn, err := u.dial(context.Background(), "tcp", target)
		if err != nil {
			t.Fatalf("%s: %v", scheme, err)
		}
		conn.Close()
		if s := <-got; s != c.want {
			t.Errorf("%s: the proxy got %q, want %q", scheme, s, c.want)
		}
	}
}

// The operator's ADB server is on a local network and is not a target. Only the
// SOCKS5 path that filters its protocol goes to it directly.
func TestUpstreamProxyLeavesTheADBEndpointDirect(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	proxy := newOperatorProxy(t, "http", false)
	throughUpstream(t, pol, "http", proxy.addr, false)
	target := serveProxy(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	pol.ADBEndpoints, pol.ADBSerial = []netip.AddrPort{target}, "emulator-5554"
	var direct []string
	pol.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		direct = append(direct, addr)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	for _, protocol := range []string{"socks5", "http"} {
		conn, _, err := pol.DialPinned(context.Background(), target.Addr().String(), int(target.Port()), protocol)
		if err != nil {
			t.Fatalf("%s: %v", protocol, err)
		}
		conn.Close()
	}
	if _, got := proxy.asked(); len(direct) != 1 || !slices.Equal(got, []string{target.String()}) {
		t.Errorf("direct %v, through the proxy %v, want one each", direct, got)
	}
}

// A reloaded policy keeps the proxy: without it the next connection would be direct.
func TestUpstreamProxySurvivesAPolicyReload(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	proxy := newOperatorProxy(t, "socks5", false)
	fresh := *pol
	throughUpstream(t, pol, "socks5", proxy.addr, false)
	pol.Reload = func(context.Context) (*EgressPolicy, error) { return &fresh, nil }
	echo := serveProxy(t, func(c net.Conn) { _, _ = io.Copy(c, c) }).String()
	conn, code := socksConnect(t, serveSOCKS(t, NewEgressProxy(pol)), echo)
	if code != 0 {
		t.Fatalf("reply %d", code)
	}
	echoes(t, conn, conn)
	if n, _ := proxy.asked(); n != 1 {
		t.Errorf("the operator's proxy got %d connections, want 1", n)
	}
}

func TestParseUpstreamProxy(t *testing.T) {
	for _, good := range []string{
		"http://proxy.example:3128", " http://10.0.0.5:8080/ ", "https://proxy.example:8443", "HTTPS://u:p%40ss@proxy.example:8443",
		"socks5://203.0.113.7:1080", "HTTP://gost:3128",
		"http://user:p%40ss%2Fword@proxy.example:3128", "socks5://user@proxy.example:1080", "http://[2001:db8::7]:3128",
	} {
		if u, err := ParseUpstreamProxy(good); err != nil || u.Hostname() == "" {
			t.Errorf("%q refused: %v", good, err)
		}
	}
	long := strings.Repeat("s3cr3t", 50)
	for _, bad := range []string{
		"proxy.example:3128", "203.0.113.7:3128", "//proxy.example:3128", "http:proxy.example:3128", "http://:3128",
		"ftp://u:s3cr3t@proxy.example:3128", "socks5h://u:s3cr3t@proxy.example:1080", "socks4://proxy.example:1080",
		"http://u:s3cr3t@proxy.example", "http://u:s3cr3t@proxy.example:", "http://u:s3cr3t@proxy.example:0",
		"http://u:s3cr3t@proxy.example:65536", "http://u:s3cr3t@proxy.example:31x8",
		"http://u:s3cr3t@proxy.example:3128/path", "http://u:s3cr3t@proxy.example:3128?q", "http://u:s3cr3t@proxy.example:3128?q=1",
		"http://u:s3cr3t@proxy.example:3128#f", "http://u:s3cr3t/x@proxy.example:3128", "http://u:s3cr3t%zz@proxy.example:3128",
		"http://u:s3cr3t\n@proxy.example:3128", "http://u:s3cr3t@proxy.example:3128, http://b.example:3128",
		"http://127.0.0.1:3128", "http://[::1]:3128", "http://0.0.0.0:3128", "socks5://169.254.169.254:1080",
		"http://[::ffff:127.0.0.1]:3128", "http://100.64.0.9:3128", "http://[fe80::1%25eth0]:3128", "http://[fd00::1%25eth0]:3128",
		"http://224.0.0.1:3128",
		"socks5://:s3cr3t@proxy.example:1080", "socks5://" + long + "@proxy.example:1080", "socks5://u:" + long + "@proxy.example:1080",
	} {
		_, err := ParseUpstreamProxy(bad)
		if err == nil {
			t.Errorf("%q accepted", bad)
		} else if strings.Contains(err.Error(), "s3cr3t") || !strings.Contains(err.Error(), EnvEgressUpstreamProxy) {
			t.Errorf("%q: error %q shows the value or does not name the setting", bad, err)
		}
	}
}

// The name of the operator's proxy is resolved once, and none of its addresses
// is reachable as a target, however wide the scope is.
func TestUseUpstreamProxy(t *testing.T) {
	names := map[string][]netip.Addr{
		"proxy.example": {netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("::ffff:203.0.113.7"), netip.MustParseAddr("203.0.113.8")},
		"mixed.example": {netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("169.254.169.254")},
		"empty.example": nil,
	}
	lookups := 0
	policy := func() *EgressPolicy {
		pol, err := NewEgressPolicy("t", nil, []string{"0.0.0.0/0", "::/0"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
			lookups++
			if addrs, ok := names[host]; ok {
				return slices.Clone(addrs), nil
			}
			return nil, errors.New("no such host s3cr3t")
		}
		return pol
	}
	ctx := context.Background()
	for _, bad := range []string{"http://mixed.example:3128", "http://empty.example:3128", "http://unknown.example:3128", "ftp://proxy.example:3128"} {
		pol := policy()
		if err := pol.UseUpstreamProxy(ctx, bad); err == nil || strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	pol := policy()
	if _, err := pol.Check(ctx, "203.0.113.7", 3128, "socks5"); err != nil {
		t.Fatalf("before: %v", err)
	}
	lookups = 0
	if err := pol.UseUpstreamProxy(ctx, "socks5://"+url.UserPassword(upstreamUser, upstreamPass).String()+"@proxy.example:1080"); err != nil {
		t.Fatal(err)
	}
	pass, _ := pol.upstream.user.Password()
	if got := pol.upstream; got.scheme != "socks5" || got.addr.String() != "203.0.113.7:1080" || got.timeout != upstreamProxyTimeout ||
		got.user.Username() != upstreamUser || pass != upstreamPass || lookups != 1 {
		t.Errorf("upstream %+v after %d lookups", got, lookups)
	}
	for _, addr := range []string{"203.0.113.7", "203.0.113.8", "2001:db8::7", "::ffff:203.0.113.7", "64:ff9b::cb00:7107"} {
		if _, err := pol.Check(ctx, addr, 1080, "socks5"); !errors.Is(err, ErrEgressDenied) {
			t.Errorf("target %s: %v, want a refusal", addr, err)
		}
	}
	if _, err := pol.Check(ctx, "203.0.113.9", 1080, "socks5"); err != nil {
		t.Errorf("a neighbour of the proxy: %v", err)
	}
}

// The setting goes to the task's egress proxy only, and only when it is set. An
// image that does not know it gets an entry it refuses to start with.
func TestDockerProxyUpstreamProxyEnv(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	var direct []string
	const value = "http://user:s3cr3t@proxy.example:3128"
	for _, set := range []string{"", value} {
		b, f := newFakeProxyDocker(t)
		b.cfg.EgressUpstreamProxy = set
		if _, err := b.Exec(context.Background(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeCIDRs: []string{"203.0.113.0/24"}}); err != nil {
			t.Fatalf("Exec: %v", err)
		}
		if got := f.envValue(EnvEgressUpstreamProxy); got != set {
			t.Errorf("proxy %s = %q, want %q", EnvEgressUpstreamProxy, got, set)
		}
		has := func(kv string) bool { return strings.HasPrefix(kv, EnvEgressUpstreamProxy) }
		if set == "" && slices.ContainsFunc(f.env, has) {
			t.Errorf("%s is present without a value", EnvEgressUpstreamProxy)
		}
		if len(f.workerEnv) == 0 || strings.Contains(strings.Join(f.workerEnv, "\n"), "s3cr3t") || slices.ContainsFunc(f.workerEnv, has) {
			t.Errorf("worker environment: %v", f.workerEnv)
		}
		if set == "" {
			direct = f.env
			if got := f.envValue("ARTEX_SCOPE_CIDRS"); got != "203.0.113.0/24" {
				t.Errorf("scope %q without a value", got)
			}
			continue
		}
		// This is all that an image from before the setting does with the entry.
		if _, err := NewEgressPolicy("n1", nil, ParseCSV(f.envValue("ARTEX_SCOPE_CIDRS")), nil); err == nil || !strings.Contains(err.Error(), EgressNeedsUpstream) {
			t.Errorf("the scope of an older image: %v, want an error that shows the entry", err)
		}
		tokA := ""
		for _, kv := range direct {
			if strings.HasPrefix(kv, EnvPanelDialToken+"=") {
				tokA = strings.TrimPrefix(kv, EnvPanelDialToken+"=")
			}
		}
		tokB := f.envValue(EnvPanelDialToken)
		if !IsValidPanelDialToken(tokA) || !IsValidPanelDialToken(tokB) || tokA == tokB {
			t.Errorf("panel dial tokens should be valid and unique per proxy: %q vs %q", tokA, tokB)
		}
		want := slices.Clone(direct)
		for i, kv := range want {
			if strings.HasPrefix(kv, "ARTEX_SCOPE_CIDRS=") {
				want[i] = kv + "," + EgressNeedsUpstream
			}
			if strings.HasPrefix(kv, EnvPanelDialToken+"=") {
				want[i] = EnvPanelDialToken + "=" + tokB
			}
		}
		if want = append(want, EnvEgressUpstreamProxy+"="+value); !slices.Equal(f.env, want) {
			t.Errorf("proxy environment\n%q, want\n%q", f.env, want)
		}
	}
}

// A proxy container that outlives the start of the runner may have been started
// without the setting, so Recover reports it. Without the setting it stays a line
// in the log.
func TestDockerRecoverReportsAKeptProxy(t *testing.T) {
	for _, set := range []string{"", "http://proxy.example:3128"} {
		root := t.TempDir()
		b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root, EgressUpstreamProxy: set})
		fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method + " " + r.URL.Path {
			case "GET /containers/json":
				list := []any{}
				for _, id := range []string{"t1", "t2", "t3"} {
					list = append(list, map[string]any{"Id": "proxy-" + id, "Labels": map[string]string{
						LabelManagedBy: ManagedByRunner, LabelTask: id, LabelComponent: ComponentProxy}})
				}
				_ = json.NewEncoder(w).Encode(list)
			case "GET /networks":
				_, _ = w.Write([]byte("[]"))
			case "DELETE /containers/proxy-t2":
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusInternalServerError)
			}
		}))
		t.Cleanup(fake.Close)
		transport := b.http.Transport.(*http.Transport)
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", fake.Listener.Addr().String())
		}
		t.Cleanup(transport.CloseIdleConnections)
		n, err := b.Recover(context.Background())
		if n != 3 || (err != nil) != (set != "") {
			t.Errorf("setting %q: Recover = %d, %v", set, n, err)
		}
		if err != nil && (!strings.Contains(err.Error(), "proxy-t1") || strings.Contains(err.Error(), "proxy-t2") || !strings.Contains(err.Error(), "proxy-t3")) {
			t.Errorf("Recover: %v, want the two proxies that are left", err)
		}
	}
}

func TestComposeEgressUpstreamProxy(t *testing.T) {
	for _, file := range []string{"docker-compose.yml", "docker-compose.ghcr.yml", "docker-compose.sandbox.yml"} {
		raw, err := os.ReadFile("../" + file)
		if err != nil {
			t.Fatal(err)
		}
		var project struct {
			Services map[string]struct{ Environment map[string]string }
		}
		if err := yaml.Unmarshal(raw, &project); err != nil {
			t.Fatal(err)
		}
		for name, svc := range project.Services {
			got, ok := svc.Environment[EnvEgressUpstreamProxy]
			if ok != (name == "artex-runner") || ok && got != "${ARTEX_EGRESS_UPSTREAM_PROXY:-}" {
				t.Errorf("%s: %s on %s = %q", file, EnvEgressUpstreamProxy, name, got)
			}
		}
	}
}

// TestHealthReportsUpstreamProxyConfiguredWithoutLeakingURL verifies that
// GET /v1/health reports whether ARTEX_EGRESS_UPSTREAM_PROXY is set (and
// infrastructure never_cidrs) without ever exposing the proxy host, URL, or
// credentials.
func TestHealthReportsUpstreamProxyConfiguredWithoutLeakingURL(t *testing.T) {
	const secretProxy = "https://opuser:s3cr3tpass@jump.corp.invalid:8443"
	for _, tc := range []struct {
		name      string
		proxy     string
		wantField bool
	}{
		{"configured", secretProxy, true},
		{"unconfigured", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := newFakeProxyDocker(t)
			b.cfg.EgressUpstreamProxy = tc.proxy
			rs, err := NewRunnerServer("tok-upstream-health", "test", b)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
			req.Header.Set("Authorization", "Bearer tok-upstream-health")
			rec := httptest.NewRecorder()
			rs.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
			}
			raw := rec.Body.String()
			for _, secret := range []string{"opuser", "s3cr3tpass", "jump.corp.invalid", "8443"} {
				if strings.Contains(raw, secret) {
					t.Fatalf("health response leaked %q: %s", secret, raw)
				}
			}
			var got HealthResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.EgressUpstreamProxyConfigured != tc.wantField {
				t.Fatalf("EgressUpstreamProxyConfigured = %v, want %v (body=%s)", got.EgressUpstreamProxyConfigured, tc.wantField, raw)
			}
			if got.NeverCIDRsUnavailable {
				t.Fatalf("NeverCIDRsUnavailable = true on healthy /networks, want false (body=%s)", raw)
			}
			if !slices.Contains(got.NeverCIDRs, "172.18.0.0/16") || !slices.Contains(got.NeverCIDRs, "64:ff9b:1::/48") {
				t.Fatalf("NeverCIDRs missing infrastructure/hard-deny prefixes: %v", got.NeverCIDRs)
			}
		})
	}
}

// TestUpstreamProxyHTTPSVerifiesTLSByDefault verifies that https:// upstream
// proxies establish TLS 1.2+ with certificate verification against system roots
// by default (failing closed on untrusted certs without leaking credentials or
// falling back to direct connections) and tunnel traffic when trusted.
func TestUpstreamProxyHTTPSVerifiesTLSByDefault(t *testing.T) {
	// Generate a self-signed certificate for 127.0.0.1 via httptest.
	certSrc := httptest.NewTLSServer(nil)
	leaf := certSrc.Certificate()
	tlsCert := certSrc.TLS.Certificates[0]
	certSrc.Close()

	o := &operatorProxy{scheme: "http", auth: true}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); o.handle(c) }()
		}
	}()
	proxyAddr := netip.MustParseAddrPort(ln.Addr().String())
	echo := serveProxy(t, func(c net.Conn) { _, _ = io.Copy(c, c) }).String()
	_, echoPort, _ := net.SplitHostPort(echo)

	// 1. Default TLS config (system roots): untrusted self-signed cert fails closed.
	polUntrusted, logUntrusted := captureTestPolicy(t)
	polUntrusted.upstream = &upstreamProxy{
		scheme:     "https",
		serverName: "127.0.0.1",
		user:       url.UserPassword(upstreamUser, upstreamPass),
		addr:       proxyAddr,
		timeout:    5 * time.Second,
	}
	polUntrusted.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		t.Errorf("untrusted https proxy fell back to direct connection to %s", addr)
		return nil, errors.New("direct dial forbidden")
	}
	pUntrusted := NewEgressProxy(polUntrusted)
	code, body := wireStatus(t, serveWire(t, pUntrusted), "CONNECT allowed.example:"+echoPort+" HTTP/1.1\r\nHost: allowed.example:"+echoPort+"\r\n\r\n")
	if code != http.StatusBadGateway || !strings.Contains(body, "failed the TLS handshake") {
		t.Fatalf("untrusted https proxy: status=%d body=%q, want 502 TLS handshake failure", code, body)
	}
	rawLog, _ := os.ReadFile(logUntrusted)
	for _, secret := range []string{upstreamUser, upstreamPass, proxyAddr.String()} {
		if strings.Contains(body+string(rawLog), secret) {
			t.Fatalf("untrusted https proxy error/log leaked %q", secret)
		}
	}

	// 2. Trusted CA pool with wrong ServerName still fails closed (hostname verification).
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	polWrongHost, _ := captureTestPolicy(t)
	polWrongHost.upstream = &upstreamProxy{
		scheme:     "https",
		serverName: "wrong.example",
		user:       url.UserPassword(upstreamUser, upstreamPass),
		addr:       proxyAddr,
		timeout:    5 * time.Second,
		tlsConfig:  &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	polWrongHost.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		t.Errorf("wrong-host https proxy fell back to direct connection to %s", addr)
		return nil, errors.New("direct dial forbidden")
	}
	if _, _, err := polWrongHost.DialPinned(context.Background(), "allowed.example", int(netip.MustParseAddrPort(echo).Port()), "https-connect"); !errors.Is(err, errUpstreamProxy) {
		t.Fatalf("wrong ServerName: err = %v, want errUpstreamProxy", err)
	}

	// 3. Trusted CA pool with matching ServerName tunnels traffic to the pinned address.
	polTrusted, _ := captureTestPolicy(t)
	polTrusted.upstream = &upstreamProxy{
		scheme:     "https",
		serverName: "127.0.0.1",
		user:       url.UserPassword(upstreamUser, upstreamPass),
		addr:       proxyAddr,
		timeout:    5 * time.Second,
		tlsConfig:  &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	polTrusted.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		t.Errorf("trusted https proxy fell back to direct connection to %s", addr)
		return nil, errors.New("direct dial forbidden")
	}
	pTrusted := NewEgressProxy(polTrusted)
	tunnel, br, resp := connect(t, serveWire(t, pTrusted), echo)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("trusted https CONNECT: %s", resp.Status)
	}
	echoes(t, tunnel, br)
	if _, got := o.asked(); !slices.Contains(got, echo) {
		t.Fatalf("trusted https proxy asked targets = %v, want %s", got, echo)
	}
}

// TestHealthBoundsStalledNeverCIDRsLookup verifies that a stalled Docker
// /networks response cannot consume GET /v1/health's caller deadline.
func TestHealthBoundsStalledNeverCIDRsLookup(t *testing.T) {
	networksStalled := make(chan struct{})
	b := newFakeDockerBackendWithConfig(t, DockerConfig{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_ping":
			_, _ = w.Write([]byte("OK"))
		case "/networks":
			select {
			case <-networksStalled:
			default:
				close(networksStalled)
			}
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	rs, err := NewRunnerServer("tok-health-bound", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer tok-health-bound")
	rec := httptest.NewRecorder()
	start := time.Now()
	rs.Handler().ServeHTTP(rec, req)
	elapsed := time.Since(start)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s, want 200", rec.Code, rec.Body.String())
	}
	if ctx.Err() != nil {
		t.Fatalf("caller health context expired (elapsed=%v): %v", elapsed, ctx.Err())
	}
	var got HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.OK || !got.Docker {
		t.Fatalf("health response = %+v, want OK=true Docker=true", got)
	}
	if !got.NeverCIDRsUnavailable {
		t.Fatalf("expected NeverCIDRsUnavailable=true on stalled /networks, got %+v", got)
	}
	if len(got.NeverCIDRs) != 0 {
		t.Fatalf("expected empty NeverCIDRs on stalled /networks, got %v", got.NeverCIDRs)
	}
}

// TestUpstreamProxyHTTPSUnicodeIDNAServerName verifies that UseUpstreamProxy
// normalizes Unicode DNS hostnames to IDNA ASCII for TLS certificate
// verification while preserving IP literals unchanged.
func TestUpstreamProxyHTTPSUnicodeIDNAServerName(t *testing.T) {
	const unicodeHost = "bücher.example"
	const asciiHost = "xn--bcher-kva.example"

	// 1. Check UseUpstreamProxy normalization for Unicode DNS name and IP literals.
	var resolvedHost string
	pol := &EgressPolicy{
		Resolver: func(_ context.Context, host string) ([]netip.Addr, error) {
			resolvedHost = host
			addrs := []netip.Addr{netip.MustParseAddr("198.51.100.10")}
			return addrs, nil
		},
	}
	if err := pol.UseUpstreamProxy(context.Background(), "https://"+unicodeHost+":8443"); err != nil {
		t.Fatalf("UseUpstreamProxy(%s): %v", unicodeHost, err)
	}
	if resolvedHost != asciiHost {
		t.Fatalf("resolved host = %q, want %q", resolvedHost, asciiHost)
	}
	if pol.upstream.serverName != asciiHost {
		t.Fatalf("upstream serverName = %q, want %q", pol.upstream.serverName, asciiHost)
	}

	for _, ipTC := range []struct {
		raw  string
		want string
	}{
		{"https://198.51.100.10:8443", "198.51.100.10"},
		{"https://[2001:db8::1]:8443", "2001:db8::1"},
	} {
		ipPol := &EgressPolicy{
			Resolver: func(_ context.Context, host string) ([]netip.Addr, error) {
				addrs := []netip.Addr{netip.MustParseAddr(host)}
				return addrs, nil
			},
		}
		if err := ipPol.UseUpstreamProxy(context.Background(), ipTC.raw); err != nil {
			t.Fatalf("UseUpstreamProxy(%s): %v", ipTC.raw, err)
		}
		if ipPol.upstream.serverName != ipTC.want {
			t.Fatalf("UseUpstreamProxy(%s) serverName = %q, want %q", ipTC.raw, ipPol.upstream.serverName, ipTC.want)
		}
	}

	// 2. Verify end-to-end TLS handshake succeeds against a cert with DNS SAN xn--bcher-kva.example.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: asciiHost},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{asciiHost},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname(unicodeHost); err == nil {
		t.Fatalf("expected raw Unicode name %q to fail VerifyHostname against %q SAN", unicodeHost, asciiHost)
	}
	if err := leaf.VerifyHostname(pol.upstream.serverName); err != nil {
		t.Fatalf("normalized serverName %q failed VerifyHostname: %v", pol.upstream.serverName, err)
	}

	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	o := &operatorProxy{scheme: "http"}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); o.handle(c) }()
		}
	}()

	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	echo := serveProxy(t, func(c net.Conn) { _, _ = io.Copy(c, c) }).String()
	polLive, _ := captureTestPolicy(t)
	polLive.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		addrs := []netip.Addr{netip.MustParseAddr("198.51.100.10")}
		return addrs, nil
	}
	if err := polLive.UseUpstreamProxy(context.Background(), "https://"+unicodeHost+":8443"); err != nil {
		t.Fatal(err)
	}
	// Redirect the pinned dial address to the local TLS listener while preserving
	// the normalized serverName populated by UseUpstreamProxy.
	polLive.upstream.addr = netip.MustParseAddrPort(ln.Addr().String())
	polLive.upstream.tlsConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}

	pLive := NewEgressProxy(polLive)
	tunnel, br, resp := connect(t, serveWire(t, pLive), echo)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Unicode IDNA https CONNECT: %s", resp.Status)
	}
	echoes(t, tunnel, br)
}
