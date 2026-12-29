package scopeguard

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Autumn-27/artex/internal/managementnet"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

// world is a small internet: names, addresses and what listens there. Anything
// the guard dials is noted.
type world struct {
	mu      sync.Mutex
	dialed  []string
	seen    []string // Host and path of every request that arrived
	secrets string   // cookies and credentials that arrived
	listen  map[string]string
	silent  string // an address that does not answer at all
	paced   int
	refuse  bool // no more turns
}

func (w *world) requests() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.seen...)
}

func (w *world) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	w.mu.Lock()
	w.dialed = append(w.dialed, addr)
	to, ok := w.listen[addr]
	silent := addr == w.silent
	w.mu.Unlock()
	if silent {
		return nil, context.DeadlineExceeded
	}
	if !ok {
		return nil, errors.New("connection refused")
	}
	return (&net.Dialer{}).DialContext(ctx, network, to)
}

func freePort(t *testing.T) string {
	t.Helper()
	for range 50 { // a slot listens on TCP and UDP
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp", ln.Addr().String())
		ln.Close()
		if err == nil {
			pc.Close()
			return ln.Addr().String()
		}
	}
	t.Fatal("no free port")
	return ""
}

// newSlot is a slot in front of the real recording proxy (or none), with the
// scope of a program: shop.test alone, *.wild.test without admin.wild.test.
func newSlot(t *testing.T, record bool) (*slot, *world) {
	t.Helper()
	w := &world{}
	h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		w.seen = append(w.seen, r.Host+r.URL.Path)
		w.secrets += r.Header.Get("Cookie") + r.Header.Get("Authorization")
		w.mu.Unlock()
		if r.Method == http.MethodPost && r.URL.Path == "/notes" {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(rw, `{"id":5}`)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/notes/6" {
			rw.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(rw, `{"id":6,"owner":{"email":"victim@example.com"}}`)
			return
		}
		if r.URL.Path == "/big" {
			_, _ = rw.Write(make([]byte, traffic.MaxPagePart+1<<20))
			return
		}
		_, _ = io.WriteString(rw, "hello from the target"+r.Header.Get("X-Mark"))
	})
	plain, secure := httptest.NewServer(h), httptest.NewTLSServer(h)
	t.Cleanup(plain.Close)
	t.Cleanup(secure.Close)
	ssh, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ssh.Close() })
	go func() {
		for {
			c, err := ssh.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "SSH-2.0-test\r\n")
			c.Close()
		}
	}()
	w.listen = map[string]string{
		"203.0.113.10:80": plain.Listener.Addr().String(), "203.0.113.10:443": secure.Listener.Addr().String(),
		"203.0.113.10:22": ssh.Addr().String(), "203.0.113.20:443": secure.Listener.Addr().String(),
	}
	names := map[string]string{"shop.test": "203.0.113.10", "api.wild.test": "203.0.113.10", "inner.wild.test": "10.0.0.5",
		"cdn.test": "203.0.113.20", "inner.cdn.test": "10.0.0.6"}
	proxy := netip.MustParseAddrPort(freePort(t))
	var rec *traffic.Traffic
	if record {
		if rec, err = traffic.Open(t.TempDir(), proxy.String()); err != nil {
			t.Fatal(err)
		}
		go func() { _ = rec.Start() }()
		t.Cleanup(func() { _ = rec.Close() })
		for range 100 {
			if c, err := net.Dial("tcp", proxy.String()); err == nil {
				c.Close()
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	g := &Guard{cfg: Config{ProxyAddr: proxy}, slots: map[Owner]*slot{}}
	g.SetHooks(Hooks{
		Policy: func(Owner) (*sandbox.EgressPolicy, error) {
			p, err := sandbox.NewEgressPolicy("7", []string{"wild.test", "=shop.test"}, nil, nil)
			if err != nil {
				return nil, err
			}
			p.Never = Never()
			p.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
				if ip := names[host]; ip != "" {
					return []netip.Addr{netip.MustParseAddr(ip)}, nil
				}
				return nil, errors.New("no such host")
			}
			p.BlockedURL = func(raw string) (string, bool) {
				return "excluded", strings.Contains(raw, "shop.test/legal") || strings.Contains(raw, "cdn.test/legal")
			}
			return p, p.SetDeny([]sandbox.DenyRule{{Kind: "exact_domain", Pattern: "admin.wild.test"}})
		},
		Recorder: func() Recorder {
			if rec == nil {
				return nil
			}
			return rec
		},
		Dial: w.dial,
		Pace: func(context.Context, string) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.paced++
			if w.refuse {
				return errors.New("rate limit: too many requests are waiting")
			}
			return nil
		},
	})
	addr := netip.MustParseAddrPort(freePort(t))
	s, err := g.listen(Owner{TaskID: 7}, int(addr.Port()))
	if err != nil {
		t.Fatal(err)
	}
	g.slots[s.owner] = s
	return s, w
}

// connect is a connection of an agent process to dst, as the firewall hands it over.
func connect(t *testing.T, s *slot, dst string) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	in, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go s.serveTo(in, netip.MustParseAddrPort(dst))
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

// get sends one request over an open connection and returns status and body.
func get(c net.Conn, host, path string) string {
	if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host); err != nil {
		return "write: " + err.Error()
	}
	return response(c)
}

func response(c net.Conn) string {
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "no answer: " + err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return fmt.Sprintf("%d %s", resp.StatusCode, b)
}

func proxied(t *testing.T, s *slot, u string) string {
	t.Helper()
	p, _ := url.Parse(u)
	c := connect(t, s, s.g.cfg.ProxyAddr.String())
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", u, p.Host)
	return response(c)
}

// tunnelTLS is CONNECT to hostport, a TLS handshake for sni and a request for host.
func tunnelTLS(t *testing.T, s *slot, hostport, sni, host, path string) string {
	t.Helper()
	c := connect(t, s, s.g.cfg.ProxyAddr.String())
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hostport, hostport)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return "no answer: " + err.Error()
	}
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d %s", resp.StatusCode, b)
	}
	return overTLS(c, sni, host, path)
}

func overTLS(c net.Conn, sni, host, path string) string {
	tc := tls.Client(c, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		return "TLS: " + err.Error()
	}
	return get(tc, host, path)
}

func TestScopeOfEveryConnection(t *testing.T) {
	const ok = "200 hello from the target"
	for _, record := range []bool{true, false} {
		t.Run(fmt.Sprintf("record=%v", record), func(t *testing.T) {
			s, w := newSlot(t, record)
			direct := func(dst, host string) string { return get(connect(t, s, dst), host, "/x") }
			directTLS := func(dst, sni string) string { return overTLS(connect(t, s, dst), sni, sni, "/x") }
			for _, c := range []struct{ name, got, want string }{
				{"http", proxied(t, s, "http://shop.test/a"), ok},
				{"https", tunnelTLS(t, s, "shop.test:443", "shop.test", "shop.test", "/a"), ok},
				{"wildcard", proxied(t, s, "http://api.wild.test/a"), ok},
				{"direct http", direct("203.0.113.10:80", "shop.test"), ok},
				{"direct https", directTLS("203.0.113.10:443", "shop.test"), ok},
				{"other host", proxied(t, s, "http://outside.test/"), "403 REFUSED: outside.test is out of scope"},
				{"other host https", tunnelTLS(t, s, "outside.test:443", "", "", "/"), "403 REFUSED: outside.test is out of scope"},
				{"sub-domain of a single host", proxied(t, s, "http://www.shop.test/"), "403 REFUSED: www.shop.test"},
				{"excluded host", proxied(t, s, "http://admin.wild.test/"), "403 REFUSED: admin.wild.test"},
				{"address", proxied(t, s, "http://203.0.113.12/"), "403 REFUSED: 203.0.113.12"},
				{"private address behind a name", proxied(t, s, "http://inner.wild.test/"), "403 REFUSED: inner.wild.test"},
				{"TLS name of another host", tunnelTLS(t, s, "shop.test:443", "outside.test", "shop.test", "/"), "TLS: remote error: tls: access denied"},
				{"direct to another host", direct("203.0.113.12:80", "outside.test"), "403 REFUSED: outside.test"},
				{"direct with a borrowed name", direct("203.0.113.12:80", "shop.test"), "403 REFUSED: 203.0.113.12"},
				{"direct TLS with a borrowed name", directTLS("203.0.113.12:443", "shop.test"), "TLS: remote error: tls: access denied"},
				{"engine", direct("127.0.0.1:8787", "127.0.0.1"), "403 REFUSED: 127.0.0.1:8787"},
			} {
				if !strings.HasPrefix(c.got, c.want) {
					t.Errorf("%s: got %q, want %q", c.name, c.got, c.want)
				}
			}
			if record {
				// These need the requests inside TLS to be read.
				if got := tunnelTLS(t, s, "shop.test:443", "shop.test", "outside.test", "/"); !strings.HasPrefix(got, "403 REFUSED: outside.test") {
					t.Errorf("Host header of another host: %q", got)
				}
				if got := tunnelTLS(t, s, "shop.test:443", "shop.test", "shop.test", "/legal/x"); !strings.HasPrefix(got, "403 REFUSED: shop.test") {
					t.Errorf("excluded address: %q", got)
				}
			}
			for _, a := range w.dialed {
				if !strings.HasPrefix(a, "203.0.113.10:") {
					t.Errorf("the guard connected to %s", a)
				}
			}
			for _, r := range w.requests() {
				if strings.Contains(r, "outside") || strings.Contains(r, "legal") {
					t.Errorf("the target got the request %s", r)
				}
			}
			var hosts []string
			for _, r := range s.refusalsSince(time.Time{}) {
				hosts = append(hosts, r.Host)
			}
			if all := strings.Join(hosts, " "); !strings.Contains(all, "outside.test") || !strings.Contains(all, "admin.wild.test") {
				t.Errorf("refusals on record: %s", all)
			}
		})
	}
}

func TestOtherProtocols(t *testing.T) {
	s, w := newSlot(t, true)
	read := func(c net.Conn) string { b, err := io.ReadAll(c); return fmt.Sprint(string(b), err) }
	if got := read(connect(t, s, "203.0.113.10:22")); strings.Contains(got, "SSH") {
		t.Errorf("an address nobody resolved was reached: %q", got)
	}
	s.remember("shop.test", []netip.Addr{netip.MustParseAddr("203.0.113.10")})
	if got := read(connect(t, s, "203.0.113.10:22")); !strings.HasPrefix(got, "SSH-2.0-test") {
		t.Errorf("SSH banner of an allowed host: %q", got)
	}
	socks := func(host string, port uint16) (byte, net.Conn) {
		c := connect(t, s, s.g.cfg.ProxyAddr.String())
		_, _ = c.Write([]byte{5, 1, 0})
		_, _ = c.Write(append(append([]byte{5, 1, 0, 3, byte(len(host))}, host...), byte(port>>8), byte(port)))
		b := make([]byte, 12)
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		return b[3], c
	}
	if code, c := socks("shop.test", 22); code != 0 || !strings.HasPrefix(read(c), "SSH-2.0-test") {
		t.Errorf("SOCKS to an open port: %d", code)
	}
	if code, _ := socks("shop.test", 23); code != 5 {
		t.Errorf("SOCKS to a closed port: %d", code)
	}
	if code, _ := socks("outside.test", 22); code != 2 {
		t.Errorf("SOCKS to another host: %d", code)
	}
	// A port scan takes 5 for proof of a closed port.
	w.silent = "203.0.113.10:24"
	if code, _ := socks("shop.test", 24); code != 6 {
		t.Errorf("SOCKS to a port that does not answer: %d", code)
	}
	if code, _ := socks("gone.wild.test", 22); code != 4 {
		t.Errorf("SOCKS to a name without an address: %d", code)
	}
}

// A scope that lists whole networks opens private addresses, but no metadata service.
func TestNoScopeOpensMetadata(t *testing.T) {
	p, err := sandbox.NewEgressPolicy("7", nil, []string{"0.0.0.0/0", "::/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Never = Never()
	if err := p.CheckName(t.Context(), "10.0.0.5", 80); err != nil {
		t.Errorf("a private address of the scope: %v", err)
	}
	for _, a := range append(managementnet.MetadataEndpoints(), netip.MustParseAddr("2002:a9fe:a9fe::1")) {
		if p.CheckName(t.Context(), a.String(), 80) == nil {
			t.Errorf("%s is open", a)
		}
	}
}

func TestRateLimitSendsNothing(t *testing.T) {
	s, w := newSlot(t, true)
	if got := tunnelTLS(t, s, "shop.test:443", "shop.test", "shop.test", "/one"); !strings.HasPrefix(got, "200") {
		t.Fatal(got)
	}
	if w.paced != 1 {
		t.Errorf("one request took %d turns", w.paced)
	}
	w.mu.Lock()
	w.refuse = true
	w.mu.Unlock()
	for _, got := range []string{proxied(t, s, "http://shop.test/two"), get(connect(t, s, "203.0.113.10:80"), "shop.test", "/three")} {
		if !strings.HasPrefix(got, "429 rate limit") {
			t.Errorf("got %q", got)
		}
	}
	if n := len(w.requests()); n != 1 {
		t.Errorf("the target got %d requests, want 1", n)
	}
}

func TestDNS(t *testing.T) {
	s, _ := newSlot(t, false)
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	var mu sync.Mutex
	var asked []string
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := up.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil {
				continue
			}
			mu.Lock()
			asked = append(asked, m.Questions[0].Name.String())
			mu.Unlock()
			m.Response = true
			m.Answers = []dnsmessage.Resource{
				{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 10}}},
				{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{10, 0, 0, 5}}},
			}
			out, _ := m.Pack()
			_, _ = up.WriteTo(out, from)
		}
	}()
	s.g.cfg.Resolver = up.LocalAddr().String()
	// A slot of its own: the first one may read the setting already.
	if s, err = s.g.listen(Owner{TaskID: 8}, int(netip.MustParseAddrPort(freePort(t)).Port())); err != nil {
		t.Fatal(err)
	}
	ask := func(name string) dnsmessage.RCode {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: 9, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		q, _ := m.Pack()
		c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", fmt.Sprint(s.port)))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write(q)
		b := make([]byte, 1500)
		n, err := c.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		var a dnsmessage.Message
		if err := a.Unpack(b[:n]); err != nil {
			t.Fatal(err)
		}
		return a.RCode
	}
	if c := ask("Shop.test."); c != dnsmessage.RCodeSuccess {
		t.Errorf("name in scope: %v", c)
	}
	if c := ask("outside.test."); c != dnsmessage.RCodeRefused {
		t.Errorf("name out of scope: %v", c)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1 {
		t.Errorf("the name server was asked about %v", asked)
	}
	if s.nameOf(netip.MustParseAddr("203.0.113.10")) != "shop.test" || s.nameOf(netip.MustParseAddr("10.0.0.5")) != "" {
		t.Error("the slot must remember the public address and not the private one")
	}
}

func TestUnreadableScopeRefusesAll(t *testing.T) {
	s, w := newSlot(t, true)
	s.hooks.Policy = func(Owner) (*sandbox.EgressPolicy, error) { return nil, errors.New("this hunt is paused") }
	if got := proxied(t, s, "http://shop.test/"); !strings.Contains(got, "this hunt is paused") {
		t.Errorf("got %q", got)
	}
	if len(w.dialed) != 0 {
		t.Errorf("dialed %v", w.dialed)
	}
}

func TestOwnerGetsOneSlot(t *testing.T) {
	g := &Guard{slots: map[Owner]*slot{}, next: firstSlot, hooks: Hooks{Policy: func(Owner) (*sandbox.EgressPolicy, error) { return nil, nil }}}
	a, err := g.GID(Owner{TaskID: 1})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := g.GID(Owner{ConversationID: 1})
	again, _ := g.GID(Owner{TaskID: 1})
	if a == b || a != again {
		t.Errorf("slots %d, %d, %d", a, b, again)
	}
	if _, err := g.GID(Owner{}); err == nil {
		t.Error("a run without an owner got a slot")
	}
}

// A retest works with the records of the hunt that found the bug: it may delete what
// that hunt made but nothing of a stranger the hunt saw. Any other chat deletes nothing.
func TestRetestDeletesWhatItsHuntMade(t *testing.T) {
	hunt, w := newSlot(t, true)
	hunt.g.hooks.Hunt = func(o Owner) int64 {
		return map[Owner]int64{{TaskID: 7}: 7, {ConversationID: 9}: 7}[o]
	}
	chat := func(id int64) *slot {
		t.Helper()
		s, err := hunt.g.listen(Owner{ConversationID: id}, int(netip.MustParseAddrPort(freePort(t)).Port()))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	retest, other := chat(9), chat(10)
	send := func(s *slot, method, path string) string {
		c := connect(t, s, "203.0.113.10:80")
		defer c.Close()
		_, _ = io.WriteString(c, method+" "+path+" HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return response(c)
	}
	if got := send(hunt, "POST", "/notes"); !strings.Contains(got, `{"id":5}`) {
		t.Fatalf("create: %q", got)
	}
	if got := send(other, "DELETE", "/notes/5"); !strings.Contains(got, "REFUSED by the hunt engine") {
		t.Errorf("another chat deleted it: %q", got)
	}
	if got := send(hunt, "GET", "/notes/6"); !strings.Contains(got, "victim@example.com") {
		t.Fatalf("a stranger's note: %q", got)
	}
	if got := send(retest, "DELETE", "/notes/6"); !strings.Contains(got, "REFUSED by the hunt engine") {
		t.Errorf("the retest deleted a stranger's note: %q", got)
	}
	if got := send(retest, "DELETE", "/notes/5"); !strings.Contains(got, "hello from the target") {
		t.Errorf("the retest may not delete what its hunt made: %q", got)
	}
	if got := w.requests(); len(got) != 3 {
		t.Errorf("the target saw %q", got)
	}
}

// The recording proxy ends a command that repeats one request without an end. It
// knows the command by the sign-in in its proxy address, which the slot passes on.
func TestEndlessRequestsEndTheirCommand(t *testing.T) {
	t.Setenv(traffic.BashPreemptRepeatEnv, "3")
	for _, address := range []string{"http://shop.test/loop", "https://shop.test/loop"} {
		s, w := newSlot(t, true)
		rec := s.recorder().(*traffic.Traffic)
		command := func() (get func() int, ended *atomic.Int32) {
			ended = new(atomic.Int32)
			call := rec.BashLoopGuard().BeginBashCall("7", func() { ended.Add(1) })
			t.Cleanup(func() { call.Finish() })
			proxy, err := url.Parse(rec.BashCallProxyURL("http://"+s.g.cfg.ProxyAddr.String(), "7", call.Token()))
			if err != nil {
				t.Fatal(err)
			}
			c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				DialContext: func(_ context.Context, _, addr string) (net.Conn, error) { return connect(t, s, addr), nil }}}
			t.Cleanup(c.CloseIdleConnections)
			return func() int {
				resp, err := c.Get(address)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				_, _ = io.Copy(io.Discard, resp.Body)
				return resp.StatusCode
			}, ended
		}
		looping, ended := command()
		other, otherEnded := command()
		for i, want := range []int{200, 200, 200, 429, 429} {
			if got := looping(); got != want {
				t.Errorf("%s: request %d got %d, want %d", address, i+1, got, want)
			}
		}
		if got := other(); got != 200 {
			t.Errorf("%s: another command got %d", address, got)
		}
		if ended.Load() != 1 || otherEnded.Load() != 0 || len(w.requests()) != 4 {
			t.Errorf("%s: ended %d, the other %d, requests that arrived: %q", address, ended.Load(), otherEnded.Load(), w.requests())
		}
	}
}
