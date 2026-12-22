package scopeguard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// sink is a server for any protocol: it keeps what it gets and answers "ok".
type sink struct {
	mu  sync.Mutex
	got bytes.Buffer
}

func (k *sink) String() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.got.String()
}

// addSink puts a sink with a greeting on port 9000 of shop.test and lets the slot
// know the address by name, as after a DNS lookup.
func addSink(t *testing.T, s *slot, w *world, greeting string) *sink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	k := &sink{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.WriteString(c, greeting)
				b := make([]byte, 64<<10)
				for {
					n, err := c.Read(b)
					k.mu.Lock()
					k.got.Write(b[:n])
					k.mu.Unlock()
					if err != nil {
						return
					}
					_, _ = io.WriteString(c, "ok")
				}
			}()
		}
	}()
	w.mu.Lock()
	w.listen["203.0.113.10:9000"] = ln.Addr().String()
	w.mu.Unlock()
	s.remember("shop.test", []netip.Addr{netip.MustParseAddr("203.0.113.10")})
	return k
}

// clientHello is what a TLS client sends first.
func clientHello(sni string) []byte {
	a, b := net.Pipe()
	defer a.Close()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: sni, InsecureSkipVerify: true}).Handshake() }()
	buf := make([]byte, 16<<10)
	n, _ := b.Read(buf)
	return buf[:n]
}

// One address serves many hosts, so no bytes sent to it may name one out of
// scope, whether or not they are proper HTTP or TLS.
func TestNoStreamNamesAnotherHost(t *testing.T) {
	hello := clientHello("outside.test")
	tiny := append([]byte{0x16, 3, 1, 0, 1, hello[5], 0x16, 3, 1, hello[3], hello[4] - 1}, hello[6:]...)
	if hello[4] == 0 {
		t.Fatal("pick another way to cut the handshake")
	}
	old := append([]byte{0x80, 0x2e, 1, 3, 1, 0, 21, 0, 0, 0, 16}, make([]byte, 37)...)
	const req = "GET /x HTTP/1.1\r\nHost: outside.test\r\n\r\n"
	for _, c := range []struct {
		name, greeting string
		send           []string // with a pause between them
	}{
		{"empty line first", "", []string{"\r\n" + req}},
		{"malformed header", "", []string{"GET /x HTTP/1.1\r\nHost: outside.test\r\nno colon\r\n\r\n"}},
		{"malformed header first", "", []string{"GET /x HTTP/1.1\r\nno colon\r\nhOST :\toutside.test\r\n\r\n"}},
		{"folded header", "", []string{"GET /x HTTP/1.1\r\nno colon\r\nHost:\r\n outside.test\r\n\r\n"}},
		{"request line", "", []string{"GET http://u@outside.test:80/x HTTP/1.1\r\nno colon\r\n\r\n"}},
		{"no version", "", []string{"\nGET http://outside.test/x\r\n"}},
		{"CONNECT", "", []string{"CONNECT outside.test:443 HTTP/1.1\r\nno colon\r\n\r\n"}},
		{"in pieces", "", []string{"\r\nGET /x HTTP/1.1\r\nHo", "st: outside.te", "st\r\n\r\n"}},
		{"second request", "", []string{"GET /x HTTP/1.1\r\nHost: shop.test\r\nno colon\r\n\r\n", req}},
		{"HTTP/2", "", []string{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"}},
		{"after silence", "", []string{"", req}},
		{"after a greeting", "220 mail\r\n", []string{"EHLO x\r\n", req}},
		{"TLS after silence", "", []string{"", string(hello)}},
		{"TLS after a greeting", "220 mail\r\n", []string{"STARTTLS\r\n" + string(hello)}},
		{"TLS record version", "", []string{"\x16\x03\x04" + string(hello[3:])}},
		{"TLS alert first", "", []string{"\x15\x03\x01\x00\x02\x01\x5a" + string(hello)}},
		{"TLS cut into tiny records", "220 mail\r\n", []string{"STARTTLS\r\n", string(tiny)}},
		{"TLS header in pieces", "220 mail\r\n", []string{"STARTTLS\r\n", string(hello[:3]), string(hello[3:])}},
		{"TLS handshake too large", "", []string{"\x16\x03\x01\x40\x00\x01\x00\xf0\x00\x03\x03" + strings.Repeat("x", 40<<10)}},
		{"old TLS handshake", "", []string{string(old)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s, w := newSlot(t, true)
			k := addSink(t, s, w, c.greeting)
			conn := connect(t, s, "203.0.113.10:9000")
			for i, b := range c.send {
				if i > 0 {
					time.Sleep(greeting + 500*time.Millisecond)
				}
				_, _ = io.WriteString(conn, b)
			}
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, _ = io.Copy(io.Discard, conn)
			got := k.String()
			if strings.Contains(got, "outside.test") || strings.Contains(got, "outside.te") && strings.Contains(got, "st\r\n") ||
				strings.Contains(got, "PRI ") || len(got)-strings.LastIndex(got+"\x16\x03", "\x16\x03") > 5 || strings.Contains(got, "\x01\x03") {
				t.Errorf("the address in scope got %.120q", got)
			}
			if len(s.refusalsSince(time.Time{})) == 0 {
				t.Error("nothing was refused")
			}
		})
	}
}

// What is in scope passes unchanged, proper or not.
func TestStreamsInScope(t *testing.T) {
	random := make([]byte, 1<<20)
	for i := range random { // any bytes, the same every time
		random[i] = byte(i * i >> 7 * 31)
	}
	for _, c := range []struct{ name, greeting, send string }{
		{"binary", "", "\x00\x01\x02" + string(random)},
		{"SSH", "SSH-2.0-x\r\n", "SSH-2.0-y\r\n" + string(random)},
		{"mail", "220 mail\r\n", "EHLO me\r\nMAIL FROM:<a@outside.test>\r\nSubject: see http://outside.test/ now\r\n"},
		{"malformed HTTP", "", "GET /x HTTP/1.1\r\nHost: shop.test\r\nno colon\r\n\r\n"},
		{"smuggling test", "", "\r\nPOST /x HTTP/1.1\r\nHost: shop.test:9000\r\nContent-Length: 4\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n"},
		{"TLS after STARTTLS", "220 mail\r\n", "STARTTLS\r\n" + string(clientHello("shop.test")) + string(random)},
		{"PostgreSQL", "", "\x00\x00\x00\x08\x04\xd2\x16\x2f"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s, w := newSlot(t, true)
			k := addSink(t, s, w, c.greeting)
			conn := connect(t, s, "203.0.113.10:9000")
			go func() { _, _ = io.WriteString(conn, c.send) }()
			go func() { _, _ = io.Copy(io.Discard, conn) }()
			for range 100 {
				if len(k.String()) >= len(c.send) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if got := k.String(); got != c.send {
				t.Errorf("%d bytes arrived, want %d: %.80q (refused: %v)", len(got), len(c.send), got, s.refusalsSince(time.Time{}))
			}
		})
	}
}

// Every request on a connection is checked, however large the first one is.
func TestEveryRequestOfAPlainConnection(t *testing.T) {
	for _, record := range []bool{true, false} {
		s, w := newSlot(t, record)
		c := connect(t, s, "203.0.113.10:80")
		br := bufio.NewReader(c)
		ask := func(host, path, more string) string {
			fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", path, host, more)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				return err.Error()
			}
			b, _ := io.ReadAll(resp.Body)
			return fmt.Sprintf("%d %s", resp.StatusCode, b)
		}
		if got := ask("shop.test", "/large-head", "Cookie: "+strings.Repeat("a", 6000)+"\r\n"); got != "200 hello from the target" {
			t.Errorf("record=%v: a large request: %q", record, got)
		}
		if got := ask("api.wild.test", "/vhost", ""); got != "200 hello from the target" {
			t.Errorf("record=%v: another host in scope at the same address: %q", record, got)
		}
		if got := ask("outside.test", "/second", ""); !strings.HasPrefix(got, "403 REFUSED: outside.test") {
			t.Errorf("record=%v: the second request: %q", record, got)
		}
		if got := fmt.Sprint(w.requests()); got != "[shop.test/large-head api.wild.test/vhost]" {
			t.Errorf("record=%v: the target got %s", record, got)
		}
		if w.paced != 3 && w.paced != 2 {
			t.Errorf("record=%v: %d turns for two requests", record, w.paced)
		}
	}
}

// A CONNECT inside an allowed connection asks the target to go elsewhere.
func TestConnectInsideATunnel(t *testing.T) {
	s, w := newSlot(t, true)
	c := connect(t, s, "203.0.113.10:443")
	tc := tls.Client(c, &tls.Config{ServerName: "shop.test", InsecureSkipVerify: true})
	fmt.Fprint(tc, "CONNECT outside.test:443 HTTP/1.1\r\nHost: outside.test:443\r\n\r\n")
	if got := response(tc); !strings.HasPrefix(got, "403 REFUSED: outside.test") {
		t.Errorf("over TLS: %q", got)
	}
	c = connect(t, s, "203.0.113.10:80")
	fmt.Fprint(c, "GET /one HTTP/1.1\r\nHost: shop.test\r\n\r\nCONNECT outside.test:443 HTTP/1.1\r\nHost: outside.test:443\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.Copy(io.Discard, c)
	if got := fmt.Sprint(w.requests()); got != "[shop.test/one]" {
		t.Errorf("the target got %s", got)
	}
}

// The recording proxy sends the handshake of a WebSocket on without its body, so the
// delete rule must not wait for one.
func TestWebSocketWithABodyDeletesNothing(t *testing.T) {
	s, w := newSlot(t, true)
	tc := tls.Client(connect(t, s, "203.0.113.10:443"), &tls.Config{ServerName: "shop.test", InsecureSkipVerify: true})
	fmt.Fprint(tc, "GET /items/5/delete HTTP/1.1\r\nHost: shop.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nContent-Length: 1\r\n\r\nx")
	if got := response(tc); !strings.HasPrefix(got, "403 REFUSED by the hunt engine") || len(w.requests()) != 0 {
		t.Errorf("the target got %s, the client %q", w.requests(), got)
	}
}

func TestPlainWebSocket(t *testing.T) {
	s, w := newSlot(t, true)
	intercept.SetIdentify(func(_ context.Context, _ string, _ int64, h http.Header) error {
		h.Set("X-Bug-Bounty", "me")
		return nil
	})
	t.Cleanup(func() { intercept.SetIdentify(nil) })
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			c, err := up.Upgrade(rw, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			kind, b, _ := c.ReadMessage()
			h := r.Header
			_ = c.WriteMessage(kind, fmt.Appendf(nil, "echo %s %s %s %q", b, h.Get("Cookie"), h.Get("X-Bug-Bounty"), h.Values("User-Agent")))
		}))
	}()
	w.listen["203.0.113.10:8080"] = ln.Addr().String()
	open := func(host, path string) (string, error) {
		d := websocket.Dialer{NetDial: func(_, _ string) (net.Conn, error) { return connect(t, s, "203.0.113.10:8080"), nil }}
		c, resp, err := d.Dial("ws://"+host+":8080"+path, http.Header{"Cookie": {"a=b"}, "User-Agent": {"curl"}})
		if resp != nil && err != nil {
			b, _ := io.ReadAll(resp.Body)
			return string(b), err
		}
		if err != nil {
			return "", err
		}
		defer c.Close()
		_ = c.WriteMessage(websocket.TextMessage, []byte("hi"))
		_, b, err := c.ReadMessage()
		return string(b), err
	}
	if got, err := open("shop.test", "/ws"); got != `echo hi a=b me ["curl"]` {
		t.Errorf("in scope: %q, %v", got, err)
	}
	if got, err := open("outside.test", "/ws"); err == nil {
		t.Errorf("out of scope: %q", got)
	}
	if got, err := open("shop.test", "/items/5/delete"); err == nil || !strings.Contains(got, "REFUSED by the hunt engine") {
		t.Errorf("a handshake that deletes: %q, %v", got, err)
	}
}

// Pausing or ending a hunt, or taking a host out of its scope, ends what is open.
func TestOpenConnectionsEndWithTheScope(t *testing.T) {
	s, w := newSlot(t, true)
	k := addSink(t, s, w, "hello\r\n")
	c := connect(t, s, "203.0.113.10:9000")
	b := make([]byte, 100)
	if n, err := c.Read(b); err != nil || n == 0 {
		t.Fatalf("greeting: %d, %v", n, err)
	}
	policy := s.hooks.Policy
	s.mu.Lock()
	s.hooks.Policy = func(Owner) (*sandbox.EgressPolicy, error) { return nil, errors.New("this hunt is paused") }
	s.mu.Unlock()
	_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
	if _, err := io.Copy(io.Discard, c); err != nil && strings.Contains(err.Error(), "timeout") {
		t.Fatal("the connection is still open six seconds after the pause")
	}
	time.Sleep(100 * time.Millisecond)
	_, _ = io.WriteString(c, "late")
	time.Sleep(200 * time.Millisecond)
	if strings.Contains(k.String(), "late") {
		t.Error("the host got data after the pause")
	}
	s.mu.Lock()
	s.hooks.Policy, s.policy = policy, nil
	s.mu.Unlock()
	if n, err := connect(t, s, "203.0.113.10:9000").Read(b); err != nil || n == 0 {
		t.Errorf("after going on: %d, %v", n, err)
	}
}

func TestOneTurnQueuePerHost(t *testing.T) {
	s, _ := newSlot(t, false)
	var asked []string
	s.hooks.Pace = func(_ context.Context, host string) error { asked = append(asked, host); return nil }
	for _, h := range []string{"shop.test", "SHOP.test", "shop.test."} {
		_ = s.pace(context.Background(), h)
	}
	if fmt.Sprint(asked) != "[shop.test shop.test shop.test]" {
		t.Errorf("queues: %v", asked)
	}
}

// A port nobody listens on must not look like a server that answers 502. curl shows
// nothing but that status when it asked for a tunnel, so the agent hears it as a note.
func TestUnreachableHostIsNamed(t *testing.T) {
	s, _ := newSlot(t, true)
	start := time.Now()
	got := proxied(t, s, "http://shop.test:9/")
	if !strings.HasPrefix(got, "502 ") || !strings.Contains(got, "shop.test:9 is in scope but could not be reached") {
		t.Errorf("got %q", got)
	}
	if rs := s.refusalsSince(start); len(rs) != 1 || !rs[0].Unreached || rs[0].Host != "shop.test" || rs[0].Port != 9 || rs[0].Reason == "" {
		t.Errorf("for the note: %+v", rs)
	}
}

// A host can also take the connection and stay silent. "Connection Established" and a
// timeout look like a broken proxy then.
func TestSilentHostIsNamed(t *testing.T) {
	defer func(d time.Duration) { silentAfter = d }(silentAfter)
	silentAfter = 300 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	s, w := newSlot(t, true)
	w.listen["203.0.113.10:8443"] = ln.Addr().String()
	named := func(since time.Time) bool {
		rs := s.refusalsSince(since)
		return len(rs) == 1 && rs[0].Unreached && rs[0].Host == "shop.test" && rs[0].Port == 8443 && strings.Contains(rs[0].Reason, "sent nothing back")
	}
	start := time.Now()
	c := connect(t, s, s.g.cfg.ProxyAddr.String())
	fmt.Fprint(c, "CONNECT shop.test:8443 HTTP/1.1\r\nHost: shop.test:8443\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	gaveUp := make(chan struct{})
	go func() {
		defer close(gaveUp)
		_ = c.SetDeadline(time.Now().Add(700 * time.Millisecond))
		_ = tls.Client(c, &tls.Config{ServerName: "shop.test", InsecureSkipVerify: true}).Handshake()
		c.Close()
	}()
	time.Sleep(100 * time.Millisecond)
	if rs := s.refusalsSince(start); len(rs) != 0 {
		t.Errorf("a host that may still answer: %+v", rs)
	}
	time.Sleep(400 * time.Millisecond)
	if !named(start) {
		t.Errorf("while the connection is open: %+v", s.refusalsSince(start))
	}
	<-gaveUp
	time.Sleep(200 * time.Millisecond)
	if !named(start) {
		t.Errorf("after the program gave up: %+v", s.refusalsSince(start))
	}
	// One that answers is not named.
	start = time.Now()
	if got := tunnelTLS(t, s, "shop.test:443", "shop.test", "shop.test", "/"); !strings.HasPrefix(got, "200 ") {
		t.Fatalf("got %q", got)
	}
	time.Sleep(400 * time.Millisecond)
	for _, r := range s.refusalsSince(start) {
		if r.Port == 443 {
			t.Errorf("a host that answers: %+v", r)
		}
	}
}
