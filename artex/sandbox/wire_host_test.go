package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// wireOrigin is a target that notes the head and the body of each request as it
// got them. Its answers do not close the connection of the client, so a test can
// send several requests over one.
func wireOrigin(t *testing.T) (addr string, seen chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	seen = make(chan string, 32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				body, _ := io.ReadAll(r.Body)
				seen <- fmt.Sprintf("%s %s host=%s body=%d", r.Method, r.RequestURI, r.Host, len(body))
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}()
		}
	}()
	return ln.Addr().String(), seen
}

// serveWire serves p as ListenAndServe does, on a free port.
func serveWire(t *testing.T, p *EgressProxy) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.httpServer.Serve(wireListener{ln}) }()
	t.Cleanup(func() { _ = p.Close() })
	return ln.Addr().String()
}

func dialWire(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

// The Host a client sends reaches the target whatever came before it on the
// connection, and however its bytes arrive.
func TestPlainHTTPKeepsTheHostHeader(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	origin, seen := wireOrigin(t)
	u := "http://" + origin
	decoy := strings.Repeat("x", 20000) + "\r\n\r\nGET " + u + "/decoy HTTP/1.1\r\nHost: decoy.example\r\n\r\n"
	steps := []struct {
		send   string
		status int
		want   string
	}{
		{"GET " + u + "/a HTTP/1.1\r\nHost: a.example\r\n\r\n", 200, "GET /a host=a.example body=0"},
		{"POST " + u + "/b HTTP/1.1\r\nhost:   b.example:81  \r\nContent-Length: " + fmt.Sprint(len(decoy)) + "\r\n\r\n" + decoy, 200,
			fmt.Sprintf("POST /b host=b.example:81 body=%d", len(decoy))},
		// The line end that an old client adds after a POST body.
		{"\r\nGET " + u + "/c HTTP/1.1\r\nX-Note: one\r\n two\r\nHost: C.Example\r\n\r\n", 200, "GET /c host=C.Example body=0"},
		{"GET http://192.0.2.1/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n", 403, ""},
		{"OPTIONS * HTTP/1.1\r\nHost: a.example\r\n\r\n", 400, ""},
		{"GET " + u + "/d HTTP/1.1\r\nHost: " + origin + "\r\n\r\n", 200, "GET /d host=" + origin + " body=0"},
		{"GET " + u + "/e HTTP/1.1\nHost: e.example\n\n", 200, "GET /e host=e.example body=0"},
		{"POST " + u + "/f HTTP/1.1\r\nHost: f.example\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", 200, "POST /f host=f.example body=3"},
	}
	var all strings.Builder
	for _, s := range steps {
		all.WriteString(s.send)
	}
	for _, mode := range []string{"one by one", "pipelined", "small pieces"} {
		t.Run(mode, func(t *testing.T) {
			c := dialWire(t, serveWire(t, NewEgressProxy(pol)))
			switch mode {
			case "pipelined":
				go func() { _, _ = io.WriteString(c, all.String()) }()
			case "small pieces":
				go func() {
					for s := all.String(); s != ""; {
						n := min(7, len(s))
						if _, err := io.WriteString(c, s[:n]); err != nil {
							return
						}
						s = s[n:]
					}
				}()
			}
			br := bufio.NewReader(c)
			for i, s := range steps {
				if mode == "one by one" {
					if _, err := io.WriteString(c, s.send); err != nil {
						t.Fatalf("step %d: %v", i, err)
					}
				}
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatalf("step %d: %v", i, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				if resp.StatusCode != s.status {
					t.Fatalf("step %d: status %d, want %d", i, resp.StatusCode, s.status)
				}
				got := ""
				if s.want != "" {
					got = <-seen
				}
				if got != s.want {
					t.Fatalf("step %d: the target got %q, want %q", i, got, s.want)
				}
				if last := i == len(steps)-1; resp.Close != last {
					t.Fatalf("step %d: connection closed = %v, want %v", i, resp.Close, last)
				}
			}
			if n, err := br.ReadByte(); err != io.EOF {
				t.Fatalf("after a chunked body: %v %v, want the connection closed", n, err)
			}
			if len(seen) != 0 {
				t.Fatalf("the target got one more request: %q", <-seen)
			}
		})
	}
}

// A Host that cannot be sent as it is refuses the request; an HTTP/1.0 request
// without one keeps the host of its URL.
func TestPlainHTTPHostRefusals(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	origin, seen := wireOrigin(t)
	addr := serveWire(t, NewEgressProxy(pol))
	for _, c := range []struct {
		name, head string
		status     int
	}{
		{"empty", "HTTP/1.1\r\nHost:\r\n", 400},
		{"missing", "HTTP/1.1\r\n", 400},
		{"twice", "HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n", 400},
		{"not a host", "HTTP/1.1\r\nHost: a example\r\n", 400},
		{"HTTP/1.0 without one", "HTTP/1.0\r\n", 200},
	} {
		conn := dialWire(t, addr)
		_, _ = io.WriteString(conn, "GET http://"+origin+"/ "+c.head+"\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if resp.StatusCode != c.status {
			t.Errorf("%s: status %d, want %d", c.name, resp.StatusCode, c.status)
		}
		if c.status == 200 {
			if got := <-seen; got != "GET / host="+origin+" body=0" {
				t.Errorf("%s: the target got %q", c.name, got)
			}
		} else if len(seen) != 0 {
			t.Errorf("%s: the target got %q", c.name, <-seen)
		}
	}
}

// The policy, the address and the audit log follow the URL. The Host opens
// nothing: an allowed name does not carry a request to a refused address, and a
// blocked name is refused at an allowed one.
func TestHostOverrideDoesNotWidenTheScope(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	if err := pol.SetDeny([]DenyRule{{Kind: "exact_domain", Pattern: "admin.example"}}); err != nil {
		t.Fatal(err)
	}
	origin, seen := wireOrigin(t)
	_, port, _ := net.SplitHostPort(origin)
	addr := serveWire(t, NewEgressProxy(pol))
	for _, c := range []struct {
		url, host    string
		status       int
		log, decided string
	}{
		{origin, "evil.example", 200, "127.0.0.1", "allow"},
		{"127.0.0.2:" + port, "allowed.example", 403, "127.0.0.2", "deny"},
		{"169.254.169.254", "allowed.example", 403, "169.254.169.254", "deny"},
		{"evil.example", "allowed.example", 403, "evil.example", "deny"},
		{origin, "Admin.example.:" + port, 403, "Admin.example.", "deny"},
		{origin, "admin.example:x", 403, "admin.example", "deny"},
	} {
		conn := dialWire(t, addr)
		fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", c.url, c.host)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s: %v", c.url, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != c.status {
			t.Errorf("%s as %s: status %d, want %d", c.url, c.host, resp.StatusCode, c.status)
		}
		if got := len(seen) != 0; got != (c.status == 200) {
			t.Errorf("%s as %s: target reached = %v", c.url, c.host, got)
		}
		for len(seen) != 0 {
			<-seen
		}
		log := auditEntries(t, logFile)
		if last := log[len(log)-1]; last.Host != c.log || last.Decision != c.decided {
			t.Errorf("%s as %s: audit entry %+v, want %s %s", c.url, c.host, last, c.decided, c.log)
		}
	}
}

// The start of a second request on a kept connection starts the header timeout,
// as it does without the copy: a client that stops, or sends one byte at a time,
// does not hold the connection for the idle timeout.
func TestPartialHeadOnAKeptConnectionTimesOut(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	origin, seen := wireOrigin(t)
	for _, c := range []struct{ name, start, drip string }{
		{"stops", "GET http://", ""},
		{"stops in the Host line", "GET http://" + origin + "/ HTTP/1.1\r\nHost: b.exam", ""},
		{"drips", "GET http://" + origin + "/ HTTP/1.1\r\n", "X-Slow: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := NewEgressProxy(pol)
			if p.httpServer.ReadHeaderTimeout != 15*time.Second || p.httpServer.IdleTimeout != clientIdleTimeout {
				t.Fatalf("timeouts %v %v", p.httpServer.ReadHeaderTimeout, p.httpServer.IdleTimeout)
			}
			p.httpServer.ReadHeaderTimeout = 400 * time.Millisecond
			conn := dialWire(t, serveWire(t, p))
			br := bufio.NewReader(conn)
			fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: a.example\r\n\r\n", origin)
			resp, err := http.ReadResponse(br, nil)
			if err != nil || resp.StatusCode != 200 || resp.Close {
				t.Fatalf("first request: %+v %v", resp, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			<-seen
			start := time.Now()
			_, _ = io.WriteString(conn, c.start)
			if c.drip != "" {
				go func() {
					for range 200 {
						if _, err := io.WriteString(conn, c.drip+"1\r\n"); err != nil {
							return
						}
						time.Sleep(50 * time.Millisecond)
					}
				}()
			}
			_, _ = io.Copy(io.Discard, br) // until the proxy closes
			if took := time.Since(start); took < 300*time.Millisecond || took > 5*time.Second {
				t.Fatalf("the connection closed after %v, want about 400ms", took)
			}
			if len(seen) != 0 {
				t.Fatalf("the target got %q", <-seen)
			}
		})
	}
}

// A tunnel is still relayed, and half-closed, through the wrapped connection.
func TestConnectThroughAWireConn(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	early := strings.Repeat("early ", 20000)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "hello")
		_ = c.(*net.TCPConn).CloseWrite()
		b, _ := io.ReadAll(c)
		got <- string(b)
	}()
	wires := make(chan *wireConn, 2)
	p := NewEgressProxy(pol)
	p.httpServer.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		wires <- c.(*wireConn)
		return withWireConn(ctx, c)
	}
	addr := serveWire(t, p)
	// A refused CONNECT ends its connection: nothing follows it unread.
	refused := dialWire(t, addr)
	_, _ = io.WriteString(refused, "CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: allowed.example\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(refused), nil); err != nil || resp.StatusCode != 403 || !resp.Close {
		t.Fatalf("refused CONNECT: %+v %v", resp, err)
	}
	<-wires
	conn := dialWire(t, addr)
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n%s", ln.Addr(), ln.Addr(), early)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %+v %v", resp, err)
	}
	// The target's end arrives while the client's side is still open.
	if b, err := io.ReadAll(br); err != nil || string(b) != "hello" {
		t.Fatalf("tunnel answered %q %v", b, err)
	}
	_, _ = io.WriteString(conn, "late")
	_ = conn.(*net.TCPConn).CloseWrite()
	if b := <-got; b != early+"late" {
		t.Fatalf("the target got %d bytes, want %d", len(b), len(early)+4)
	}
	wc := <-wires
	wc.mu.Lock()
	defer wc.mu.Unlock()
	if len(wc.head) != 0 {
		t.Fatalf("%d bytes of the tunnel were kept", len(wc.head))
	}
}

// The copy of the bytes does not grow with a body, and ends with the tunnel.
func TestWireConnStaysSmall(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	c := &wireConn{Conn: server}
	head := "POST http://a.example/ HTTP/1.1\r\nHost: b.example\r\n\r\n"
	go func() { _, _ = io.WriteString(client, head+"12"); _, _ = client.Write(make([]byte, 1<<20)) }()
	buf := make([]byte, 4096)
	if _, err := io.ReadFull(c, buf[:len(head)+2]); err != nil {
		t.Fatal(err)
	}
	r, _ := http.ReadRequest(bufio.NewReader(strings.NewReader(head)))
	r.ContentLength = 2 + 1<<20 - 5
	if host, last, err := c.next(r); err != nil || last || len(host) != 1 || host[0] != "b.example" {
		t.Fatalf("next = %q %v %v", host, last, err)
	}
	if _, err := io.CopyN(io.Discard, struct{ io.Reader }{c}, 1<<20); err != nil {
		t.Fatal(err)
	}
	if len(c.head) != 5 || c.skip != 0 {
		t.Fatalf("kept %d bytes, %d to skip", len(c.head), c.skip)
	}
	// The bytes that follow are not the request the server says it has.
	if _, last, err := c.next(r); err == nil || !last {
		t.Fatalf("another request was accepted: %v %v", last, err)
	}
	c = &wireConn{Conn: server}
	c.stop()
	go func() { _, _ = io.WriteString(client, "tunnel") }()
	if _, err := io.ReadFull(c, buf[:6]); err != nil || len(c.head) != 0 {
		t.Fatalf("a tunnel kept %d bytes (%v)", len(c.head), err)
	}
}

func TestCaptureMarkerNamesTheHost(t *testing.T) {
	tok := strings.Repeat("ab", 8)
	for _, c := range []struct{ task, call, host, want string }{
		{"42", tok, "", "3129:tok:42:" + tok},
		{"42", tok, "app.example:81", "3129:tok:42:" + tok + ":YXBwLmV4YW1wbGU6ODE"},
		{"42", "", "app.example:81", "3129:tok:42::YXBwLmV4YW1wbGU6ODE"},
		{"", "", "app.example:81", "3129:tok:::YXBwLmV4YW1wbGU6ODE"},
	} {
		chain := &CaptureChain{Upstream: "artex:8788", DirectPort: 3129, Token: "tok", TaskID: c.task}
		if got, _ := chain.proxyURLFor(c.call, c.host).User.Password(); got != c.want {
			t.Errorf("task %q call %q host %q: marker %q, want %q", c.task, c.call, c.host, got, c.want)
		}
	}
}

// The recording proxy gets the Host only when it is not the host of the URL.
func TestChainedRequestCarriesTheHostInItsMarker(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	seen := make(chan string, 1)
	recorder := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, enc, _ := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
		dec, _ := base64.StdEncoding.DecodeString(enc)
		seen <- r.RequestURI + " " + r.Host + " " + string(dec)
	}))
	defer recorder.Close()
	p := NewEgressProxy(pol)
	p.Capture = &CaptureChain{Upstream: strings.TrimPrefix(recorder.URL, "http://"), DirectPort: 3129, Token: "tok", TaskID: "42"}
	addr := serveWire(t, p)
	for host, want := range map[string]string{
		"127.0.0.1:81": "artex-capture:3129:tok:42",
		"app.example":  "artex-capture:3129:tok:42::YXBwLmV4YW1wbGU",
	} {
		conn := dialWire(t, addr)
		fmt.Fprintf(conn, "GET http://127.0.0.1:81/x HTTP/1.1\r\nHost: %s\r\n\r\n", host)
		if resp, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %+v %v", host, resp, err)
		}
		if got := <-seen; got != "http://127.0.0.1:81/x 127.0.0.1:81 "+want {
			t.Errorf("%s: the recording proxy got %q", host, got)
		}
	}
}

// When the proxy closes the connection it says so once, whatever the target said.
func TestClosingAnswerHasOneConnectionHeader(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		c, err := origin.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if r, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
			_, _ = io.Copy(io.Discard, r.Body)
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n")
	}()
	conn := dialWire(t, serveWire(t, NewEgressProxy(pol)))
	fmt.Fprintf(conn, "POST http://%s/ HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", origin.Addr())
	raw, err := io.ReadAll(conn)
	if err != nil || !strings.HasPrefix(string(raw), "HTTP/1.1 200 ") || strings.Count(string(raw), "Connection: ") != 1 || !strings.Contains(string(raw), "\r\nConnection: close\r\n") {
		t.Fatalf("%q %v", raw, err)
	}
}

// Only the direct leg reads a Host from the credentials of a request, and an
// error there closes the connection: the recording proxy would store an answer
// as the target's.
func TestDirectLegTakesTheHostFromTheRecorder(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	origin, seen := wireOrigin(t)
	b64 := func(host string) string { return base64.RawURLEncoding.EncodeToString([]byte(host)) }
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	send := func(fromRecorder bool, target, auth string) (*http.Response, error) {
		p := NewEgressProxy(pol)
		p.FromRecorder = fromRecorder
		if fromRecorder {
			p.CaptureDirectToken = testCaptureToken
		}
		conn := dialWire(t, serveWire(t, p))
		if auth == "" {
			fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		} else {
			fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target, auth)
		}
		return http.ReadResponse(bufio.NewReader(conn), nil)
	}
	nothingReached := func(name string) {
		select {
		case got := <-seen:
			t.Errorf("%s: the target was reached: %q", name, got)
		default:
		}
	}

	// Valid token with a Host override: the direct leg takes the override and
	// reaches the target, which gets that Host.
	if resp, err := send(true, origin, directLegAuth("app.example:81", testCaptureToken)); err != nil || resp.StatusCode != 200 || !resp.Close {
		t.Fatalf("valid token with a Host override: %+v %v", resp, err)
	}
	if got := <-seen; got != "GET / host=app.example:81 body=0" {
		t.Errorf("Host override: the target got %q", got)
	}
	// Valid token, no override: the target gets the URL host.
	if resp, err := send(true, origin, directLegAuth("", testCaptureToken)); err != nil || resp.StatusCode != 200 {
		t.Fatalf("valid token, no override: %+v %v", resp, err)
	}
	if got := <-seen; got != "GET / host="+origin+" body=0" {
		t.Errorf("no override: the target got %q", got)
	}
	// Not the direct leg (not FromRecorder): the marker is ignored and no token
	// is required; the target gets the URL host.
	if resp, err := send(false, origin, basic(HostOverrideUser+":"+b64("app.example")+":"+testCaptureToken)); err != nil || resp.StatusCode != 200 {
		t.Fatalf("worker's leg: %+v %v", resp, err)
	}
	if got := <-seen; got != "GET / host="+origin+" body=0" {
		t.Errorf("worker's leg: the target got %q", got)
	}
	if HostOverrideUser != "artex-host" {
		t.Error("the direct-leg marker user changed")
	}

	// A request to the direct leg without the valid token is refused before the
	// target is dialled, so the target is never reached.
	for _, c := range []struct{ name, auth string }{
		{"no token", ""},
		{"wrong token", directLegAuth("", "WRONGTOKEN0000000")},
		{"wrong user", basic("artex-call:" + b64("") + ":" + testCaptureToken)},
		{"other scheme", "Bearer x"},
		{"not base64", "Basic !"},
	} {
		resp, err := send(true, origin, c.auth)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: %+v %v, want 403", c.name, resp, err)
		}
		nothingReached(c.name)
	}
}

// ListenAndServe is what the egress proxy runs.
func TestListenAndServeKeepsTheHostHeader(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	origin, seen := wireOrigin(t)
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := free.Addr().String()
	_ = free.Close()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- NewEgressProxy(pol).ListenAndServe(ctx, addr, "") }()
	defer func() { stop(); <-done }()
	var conn net.Conn
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if conn, err = net.Dial("tcp", addr); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: app.example\r\n\r\n", origin)
	select {
	case got := <-seen:
		if got != "GET / host=app.example body=0" {
			t.Fatalf("the target got %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not reach the target")
	}
}
