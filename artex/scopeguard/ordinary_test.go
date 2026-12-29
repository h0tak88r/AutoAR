package scopeguard

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// serveOn puts a server on addr of the small internet; the slot knows it as shop.test.
func serveOn(t *testing.T, s *slot, w *world, addr string, handle func(net.Conn)) {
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
			go handle(c)
		}
	}()
	w.mu.Lock()
	w.listen[addr] = ln.Addr().String()
	w.mu.Unlock()
	s.remember("shop.test", []netip.Addr{netip.MustParseAddr("203.0.113.10")})
}

// exchange sends once and returns the first answer.
func exchange(t *testing.T, s *slot, dst, send string) (string, time.Duration) {
	t.Helper()
	start := time.Now()
	c := connect(t, s, dst)
	_, _ = io.WriteString(c, send)
	b := make([]byte, 4096)
	n, _ := c.Read(b)
	return string(b[:n]), time.Since(start)
}

// net/http answers some requests by itself. Its answer must not pass for one of
// the target.
func TestOddRequestsReachTheTarget(t *testing.T) {
	for _, req := range []string{
		"GET /x HTTP/1.1\r\n\r\n",
		"GET /x HTTP/1.1\r\nHost: \r\n\r\n",
		"GET /x HTTP/1.1\r\nHost: shop.test\r\nX A: b\r\n\r\n",
		"GET /x HTTP/1.1\r\nHost: shop.test\r\nExpect: x\r\n\r\n",
		"GET /x HTTP/2.0\r\nHost: shop.test\r\n\r\n",
	} {
		s, w := newSlot(t, true)
		k := addSink(t, s, w, "")
		if got, _ := exchange(t, s, "203.0.113.10:9000", req); got != "ok" || k.String() != req {
			t.Errorf("%q: the target got %q, the client %q", req, k.String(), got)
		}
	}
}

// They reach it as they are, but not to delete a thing or for an address the
// program excludes.
func TestOddRequestsKeepToTheRules(t *testing.T) {
	const deletes, excluded = "REFUSED by the hunt engine", "is excluded"
	for _, c := range []struct{ send, want string }{
		{"DELETE /users/me HTTP/1.1\r\n\r\n", deletes},
		{"DELETE /users/me HTTP/1.1\r\nHost: shop.test\r\nX A: b\r\n\r\n", deletes},
		{"DELETE /users/me HTTP/2.0\r\nHost: shop.test\r\n\r\n", deletes},
		{"DELETE http://shop.test:9000/users/me?a=%zz HTTP/1.1\r\nX A: b\r\n\r\n", deletes},
		{"GET /account/delete HTTP/1.1\r\nHost: shop.test\r\nExpect: x\r\n\r\n", deletes},
		{"GET /account/delete\r\n", deletes},
		{"GET /x HTTP/1.1\r\nHost: shop.test\r\nX A: b\r\n\r\nDELETE /users/me HTTP/1.1\r\nHost: shop.test\r\n\r\n", deletes},
		{"GET /x HTTP/1.1\r\nHost: shop.test\r\nX A: b\r\n\r\nGET /y HTTP/1.1\r\nHost: outside.test\r\n\r\n", "REFUSED: outside.test"},
		{"GET http://shop.test/legal/terms HTTP/1.1\r\nHost: shop.test\r\nX A: b\r\n\r\n", excluded},
		{"GET /x HTTP/1.1\r\nno colon\r\nHost:" + strings.Repeat(" ", 7000) + "outside.test\r\n\r\n", "REFUSED: outside.test"},
		{"GET /x HTTP/1.1\r\nno colon\r\n\r\nDELETE /users/me?" + strings.Repeat("a", 7000) + " HTTP/1.1\r\nHost: shop.test\r\n\r\n", deletes},
	} {
		s, w := newSlot(t, true)
		k := addSink(t, s, w, "")
		conn := connect(t, s, "203.0.113.10:9000")
		_, _ = io.WriteString(conn, c.send)
		got, _ := io.ReadAll(conn)
		if !strings.Contains(string(got), c.want) || !strings.HasPrefix(string(got), "HTTP/1.1 403") || k.String() != "" {
			t.Errorf("%q: the target got %q, the client %q", c.send, k.String(), got)
		}
		if refused := len(s.refusalsSince(time.Time{})); (c.want == deletes) != (refused == 0) {
			t.Errorf("%q: %d refusals of the scope", c.send, refused)
		}
	}
}

// Clients of these protocols speak first, begin with letters and wait.
func TestQueueProtocolsPassAtOnce(t *testing.T) {
	for _, send := range []string{"AMQP\x00\x00\x09\x01", "JRMI\x00\x02K", "l\x00\x00\x00\x01\x00\x00\x00",
		"CONNECT {\"verbose\":false}\r\nPING\r\n", "CONNECT\naccept-version:1.2\nhost:/\n\n\x00"} {
		s, w := newSlot(t, true)
		addSink(t, s, w, "")
		got, took := exchange(t, s, "203.0.113.10:9000", send)
		if got != "ok" || took > 3*time.Second {
			t.Errorf("%q: got %q after %v, refused: %v", send, got, took, s.refusalsSince(time.Time{}))
		}
	}
	// The first line opens no way to another host.
	for _, send := range []string{"CONNECT\nGET /x HTTP/1.1\r\nHost: outside.test\r\n\r\n", "CONNECT {\r\nGET /x HTTP/1.1\r\nHost: outside.test\r\n\r\n",
		"GET /\x00", "GET /\x00 HTTP/1.1\r\nHost: outside.test\r\n\r\n"} {
		s, w := newSlot(t, true)
		k := addSink(t, s, w, "")
		c := connect(t, s, "203.0.113.10:9000")
		_, _ = io.WriteString(c, send)
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(c, " HTTP/1.1\r\nHost: outside.test\r\n\r\n")
		_, _ = io.Copy(io.Discard, c)
		if strings.Contains(k.String(), "outside.test") || len(s.refusalsSince(time.Time{})) == 0 {
			t.Errorf("%q: the target got %q", send, k.String())
		}
	}
}

// A mail server speaks first inside TLS too.
func TestMailOverTLS(t *testing.T) {
	for _, c := range []struct {
		sni  string
		want string
	}{{"shop.test", "* OK IMAP ready\r\n"}, {"outside.test", ""}} {
		s, w := newSlot(t, true)
		cert := httptest.NewTLSServer(nil)
		defer cert.Close()
		serveOn(t, s, w, "203.0.113.10:993", func(c net.Conn) {
			tc := tls.Server(c, &tls.Config{Certificates: cert.TLS.Certificates})
			defer tc.Close()
			_, _ = io.WriteString(tc, "* OK IMAP ready\r\n")
			_, _ = io.Copy(tc, tc)
		})
		tc := tls.Client(connect(t, s, "203.0.113.10:993"), &tls.Config{ServerName: c.sni, InsecureSkipVerify: true})
		_ = tc.SetDeadline(time.Now().Add(4 * time.Second))
		b := make([]byte, 100)
		n, err := tc.Read(b)
		if string(b[:n]) != c.want {
			t.Errorf("%s: got %q, %v", c.sni, b[:n], err)
		}
	}
}

// Capture can be switched off between the look at it and its use.
func TestCaptureTurnedOffMeanwhile(t *testing.T) {
	s, w := newSlot(t, true)
	on, calls := s.hooks.Recorder, 0
	s.hooks.Recorder = func() Recorder {
		if calls++; calls > 1 {
			return nil
		}
		return on()
	}
	s.remember("shop.test", []netip.Addr{netip.MustParseAddr("203.0.113.10")})
	if got := get(connect(t, s, "203.0.113.10:80"), "shop.test", "/"); !strings.Contains(got, "turned off") {
		t.Errorf("got %q", got)
	}
	time.Sleep(50 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.live) != 0 || len(w.requests()) != 0 {
		t.Errorf("%d connections stay open, requests %v", len(s.live), w.requests())
	}
}

// Agents are told to know the limit of their own hunt by the header.
func TestOwnRateLimitIsMarked(t *testing.T) {
	for _, req := range []string{"CONNECT shop.test:443 HTTP/1.1\r\nHost: shop.test:443\r\n\r\n", "GET http://shop.test/ HTTP/1.1\r\nHost: shop.test\r\n\r\n"} {
		for _, record := range []bool{true, false} {
			s, w := newSlot(t, record)
			w.refuse = true
			if got, _ := exchange(t, s, s.g.cfg.ProxyAddr.String(), req); !strings.HasPrefix(got, "HTTP/1.1 429") || !strings.Contains(got, "X-Artex-Refused: 1") {
				t.Errorf("recorded %v: got %q", record, got)
			}
		}
	}
}

// A pause says nothing about a host in scope.
func TestPauseIsNoVerdictOnTheHost(t *testing.T) {
	s, _ := newSlot(t, true)
	var told []Refusal
	s.hooks.Refused = func(_ Owner, r Refusal) { told = append(told, r) }
	policy := s.hooks.Policy
	s.hooks.Policy = func(Owner) (*sandbox.EgressPolicy, error) { return nil, errors.New("this hunt is paused") }
	if got := proxied(t, s, "http://shop.test/"); !strings.Contains(got, "this hunt is paused") || strings.Contains(got, "out of scope") {
		t.Errorf("got %q", got)
	}
	if rs := s.refusalsSince(time.Time{}); len(rs) != 1 || !rs[0].Unchecked || len(told) != 0 {
		t.Errorf("refusals %v, told %v", rs, told)
	}
	s.hooks.Policy = policy
	_ = proxied(t, s, "http://outside.test/")
	if rs := s.refusalsSince(time.Time{}); len(told) != 1 || told[0].Unchecked {
		t.Errorf("refusals %v, told %v", rs, told)
	}
}
