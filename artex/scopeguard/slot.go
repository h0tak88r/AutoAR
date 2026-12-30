package scopeguard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	// greeting is how long a client may stay silent before its connection counts
	// as a protocol in which the server speaks first (SSH, SMTP).
	greeting    = 1500 * time.Millisecond
	dialWait    = 15 * time.Second
	maxRefusals = 500
	maxNames    = 5000
	nameTTL     = time.Hour
)

// slot serves the connections and DNS queries of one owner's processes.
type slot struct {
	g     *Guard
	owner Owner
	hooks Hooks
	port  int
	conns chan net.Conn // to the HTTP proxy
	plain chan net.Conn // to servePlain
	audit *sandbox.EgressLogger

	mu       sync.Mutex
	names    map[netip.Addr]resolved // what this slot's DNS server answered
	refusals map[string]Refusal      // by host:port, the latest
	told     map[string]bool         // hosts Hooks.Refused has heard of
	live     map[*liveConn]struct{}  // nil while no connection is open
	policy   *sandbox.EgressPolicy
	policyAt time.Time
}

type resolved struct {
	name string
	at   time.Time
}

// listen opens the slot's port on both loopback addresses. Without IPv6 in the
// container the second one is missing, and nothing can reach it either.
func (g *Guard) listen(o Owner, port int) (*slot, error) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	ln, err := listenTCP(addr)
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		ln.Close()
		return nil, err
	}
	s := &slot{g: g, owner: o, hooks: g.hooks, port: port, conns: make(chan net.Conn), plain: make(chan net.Conn),
		names: map[netip.Addr]resolved{}, refusals: map[string]Refusal{}, told: map[string]bool{}}
	twin := o
	twin.Browser = !o.Browser
	if t := g.slots[twin]; t != nil {
		s.audit = t.audit // one log for the hunt
	} else if g.hooks.AuditPath != nil {
		s.audit = sandbox.NewEgressLogger(o.ID(), g.hooks.AuditPath(o), io.Discard)
	}
	srv := &http.Server{Handler: http.HandlerFunc(s.serveProxy), ReadHeaderTimeout: 30 * time.Second}
	go func() { _ = srv.Serve(chanListener{s.conns, ln.Addr()}) }()
	go func() { _ = s.plainServer().Serve(chanListener{s.plain, ln.Addr()}) }()
	go s.accept(ln)
	go s.serveDNS(pc)
	addr6 := net.JoinHostPort("::1", strconv.Itoa(port))
	if ln6, err := listenTCP(addr6); err == nil {
		go s.accept(ln6)
	}
	if pc6, err := net.ListenPacket("udp", addr6); err == nil {
		go s.serveDNS(pc6)
	}
	return s, nil
}

// listenTCP listens with plain TCP. On a Multipath TCP connection the kernel does
// not say where the client wanted to go; such a client falls back to plain TCP.
func listenTCP(addr string) (net.Listener, error) {
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	return lc.Listen(context.Background(), "tcp", addr)
}

// chanListener hands the proxy connections of a slot to its http.Server.
type chanListener struct {
	c    chan net.Conn
	addr net.Addr
}

func (l chanListener) Accept() (net.Conn, error) { return <-l.c, nil }
func (l chanListener) Close() error              { return nil }
func (l chanListener) Addr() net.Addr            { return l.addr }

func (s *slot) accept(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond) // out of file descriptors
			continue
		}
		go s.serve(c)
	}
}

// peeked is a connection whose first bytes were read already.
type peeked struct {
	net.Conn
	r *bufio.Reader
}

func newPeeked(c net.Conn) *peeked           { return &peeked{c, bufio.NewReaderSize(c, 32<<10)} }
func (c *peeked) Read(b []byte) (int, error) { return c.r.Read(b) }
func (c *peeked) CloseWrite() error          { return closeWrite(c.Conn) }
func closeWrite(c net.Conn) error {
	if h, ok := c.(interface{ CloseWrite() error }); ok {
		return h.CloseWrite()
	}
	return nil
}

// abort closes c with a reset, so the client does not take it for a normal end.
func abort(c net.Conn) {
	if p, ok := c.(*peeked); ok {
		c = p.Conn
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

func (s *slot) serve(conn net.Conn) {
	dst, err := originalDst(conn)
	if err != nil {
		log.Printf("[scope] %s: a connection without a destination was dropped: %v", s.owner.ID(), err)
		abort(conn)
		return
	}
	s.serveTo(conn, dst)
}

// serveTo serves a connection whose client wanted to reach dst.
func (s *slot) serveTo(conn net.Conn, dst netip.AddrPort) {
	c := newPeeked(conn)
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	switch {
	case dst == s.g.cfg.ProxyAddr:
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		first, err := c.r.Peek(1)
		_ = c.SetReadDeadline(time.Time{})
		if err != nil {
			_ = c.Close()
			return
		}
		if first[0] == 5 {
			s.serveSOCKS(c)
			return
		}
		s.conns <- c
	case dst.Port() == 53 && s.check(dst.Addr().String(), 53) != nil && s.nameOf(dst.Addr()) == "":
		s.serveDNSStream(c)
	default:
		s.serveDirect(c, dst)
	}
}

// check decides on host:port by name or literal address, without resolving.
func (s *slot) check(host string, port int) error {
	p, err := s.scope()
	if err != nil {
		return err
	}
	if !validHost(host) {
		return errors.New("it is not a valid host name")
	}
	return p.CheckName(context.Background(), host, port)
}

// validHost accepts an IP address or a DNS name and nothing that two programs
// could read differently.
func validHost(h string) bool {
	if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return a.Zone() == ""
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, c := range []byte(h) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// scope is the owner's policy, read again after two seconds: a changed scope
// applies at once, and a scanner does not query the database per request.
func (s *slot) scope() (*sandbox.EgressPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.policy != nil && time.Since(s.policyAt) < 2*time.Second {
		return s.policy, nil
	}
	p, err := s.hooks.Policy(s.owner)
	if err != nil || p == nil {
		s.policy = nil
		if err == nil {
			err = errors.New("it has no scope")
		}
		return nil, unchecked{err}
	}
	s.policy, s.policyAt = p, time.Now()
	return p, nil
}

// unchecked is the reason of a refusal that says nothing about the host: the hunt
// is paused or over, or its scope cannot be read.
type unchecked struct{ error }

func (s *slot) nameOf(a netip.Addr) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.names[a.Unmap()]; ok && time.Since(r.at) < nameTTL {
		return r.name
	}
	return ""
}

func (s *slot) remember(name string, addrs []netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.names) > maxNames {
		clear(s.names)
	}
	for _, a := range addrs {
		s.names[a.Unmap()] = resolved{name, time.Now()}
	}
}

func (s *slot) log(host string, port int, ip, protocol, decision string, n int64) {
	if s.audit != nil {
		s.audit.Log(sandbox.EgressLogEntry{TaskID: s.owner.ID(), Host: host, Port: port, ResolvedIP: ip, Protocol: protocol, Decision: decision, Bytes: n})
	}
}

// refuse records a refusal and returns the text for the agent.
func (s *slot) refuse(host string, port int, protocol string, why error) string {
	return s.refused(host, port, protocol, why, false)
}

func (s *slot) refused(host string, port int, protocol string, why error, background bool) string {
	host = clean(host)
	key, tell := host+":"+strconv.Itoa(port), host
	if background {
		key, tell = key+" (background)", tell+" (background)"
	}
	r := Refusal{Time: time.Now(), Host: host, Port: port, Reason: reason(why), Background: background, Unchecked: errors.As(why, new(unchecked))}
	s.mu.Lock()
	old, seen := s.refusals[key]
	if len(s.refusals) > maxRefusals {
		clear(s.refusals)
	}
	s.refusals[key] = r
	first := !r.Unchecked && !s.told[tell] && len(s.told) < maxRefusals
	if first {
		s.told[tell] = true
	}
	s.mu.Unlock()
	if !seen || r.Time.Sub(old.Time) > 30*time.Second {
		s.log(host, port, "", protocol, "deny", 0)
	}
	if first && s.hooks.Refused != nil {
		s.hooks.Refused(s.owner, r)
	}
	return Message(r)
}

func (s *slot) refusalsSince(t time.Time) []Refusal {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.live {
		s.noteSilent(c)
	}
	var out []Refusal
	for _, r := range s.refusals {
		if !r.Time.Before(t) {
			out = append(out, r)
		}
	}
	return out
}

// clean makes a host name an agent sent fit for a log line.
func clean(h string) string {
	if len(h) > 253 {
		h = h[:253]
	}
	return strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return '_'
		}
		return r
	}, h)
}

func reason(err error) string {
	if err == nil {
		return "out of scope"
	}
	t := strings.TrimPrefix(err.Error(), "egress denied: ")
	if i := strings.Index(t, " (approve target in Task Scope"); i >= 0 {
		t = t[:i]
	}
	return strings.Map(func(r rune) rune {
		if r < ' ' {
			return ' '
		}
		return r
	}, t)
}

// Message is what an agent is told about a refusal.
func Message(r Refusal) string {
	if r.Unchecked {
		return fmt.Sprintf("REFUSED: %s: %s. Nothing was sent to it. This says nothing about the host or the scope.", r.Host, r.Reason)
	}
	return fmt.Sprintf("REFUSED: %s is out of scope for this hunt: %s. Nothing was sent to it. Do not try again and do not look for another way to reach it: every program and every address is checked the same way.", r.Host, r.Reason)
}

// target is one allowed destination of a connection.
type target struct {
	host string // the name the agent used, or the address
	port int
	addr netip.Addr // fixed address, or the zero value: resolve host
	auth string     // the Proxy-Authorization of the program, which names the command it belongs to
}

func (t target) String() string { return net.JoinHostPort(t.host, strconv.Itoa(t.port)) }

// dial connects to t, whose name was allowed. The name is resolved here, once,
// and the connection goes to the address that was checked.
func (s *slot) dial(ctx context.Context, t target) (net.Conn, error) {
	p, err := s.scope()
	if err != nil {
		return nil, err
	}
	addr := t.addr
	if !addr.IsValid() {
		if addr, err = p.ResolveAndCheckPort(ctx, t.host, t.port); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, dialWait)
	defer cancel()
	c, err := s.hooks.Dial(ctx, "tcp", netip.AddrPortFrom(addr, uint16(t.port)).String())
	if err != nil {
		return nil, err
	}
	return s.watch(c, t), nil
}

func (s *slot) recorder() Recorder {
	if s.hooks.Recorder == nil {
		return nil
	}
	return s.hooks.Recorder()
}

// pace waits for the turn to send to host, one queue per host for all hunts.
func (s *slot) pace(ctx context.Context, host string) error {
	if s.hooks.Pace == nil {
		return nil
	}
	return s.hooks.Pace(ctx, strings.TrimSuffix(strings.ToLower(host), "."))
}

// record opens a connection to the recording proxy for t. Whatever the proxy
// connects to for it is opened here: ready, the connection to t that exists
// already, or another allowed host a request in it names. ready has taken a
// turn, which its first request uses. failed hears why a host was not reached. With
// only set, the connection leads to t and nowhere else, as that of a program that
// connected to t by itself. An error closes ready.
func (s *slot) record(ctx context.Context, t target, ready net.Conn, only bool, failed func(dialFailure)) (net.Conn, error) {
	taken := false
	defer func() {
		if !taken && ready != nil {
			ready.Close()
		}
	}()
	rec := s.recorder()
	if rec == nil {
		return nil, errors.New("traffic capture was turned off")
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", s.g.cfg.ProxyAddr.String())
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	paid := ready != nil
	gate := func(ctx context.Context, u *url.URL, h http.Header) (int, string) {
		if err := s.checkRequest(u); err != nil {
			return http.StatusForbidden, err.Error()
		}
		mu.Lock()
		free := paid && strings.EqualFold(u.Hostname(), t.host)
		paid = paid && !free
		mu.Unlock()
		if !free {
			if err := s.pace(ctx, u.Hostname()); err != nil {
				return http.StatusTooManyRequests, err.Error()
			}
		}
		if err := intercept.Identify(ctx, s.taskID(), s.owner.ConversationID, h); err != nil {
			return http.StatusTooManyRequests, err.Error()
		}
		return 0, ""
	}
	release, err := rec.PinTask(ctx, c.LocalAddr(), s.taskID(), t.auth, func(ctx context.Context, _, to string, _ func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
		host, ps, err := net.SplitHostPort(to)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(ps)
		if err != nil {
			return nil, err
		}
		if only || strings.EqualFold(host, t.host) && port == t.port {
			mu.Lock()
			up := ready
			ready = nil
			mu.Unlock()
			if up != nil {
				return up, nil
			}
			return s.dialRecorded(ctx, t, failed)
		}
		if err := s.check(host, port); err != nil {
			s.refuse(host, port, "http", err)
			return nil, err
		}
		return s.dialRecorded(ctx, target{host: host, port: port}, failed)
	}, gate)
	if err != nil {
		c.Close()
		return nil, err
	}
	taken = true
	return &recorded{Conn: c, end: func() {
		release()
		mu.Lock()
		defer mu.Unlock()
		if ready != nil {
			ready.Close()
			ready = nil
		}
	}}, nil
}

// dialFailure is a host the recording proxy did not reach. It tells its client
// nothing but a status of 502, which looks like an answer of the host.
type dialFailure struct {
	t   target
	err error
}

func (s *slot) dialRecorded(ctx context.Context, t target, failed func(dialFailure)) (net.Conn, error) {
	c, err := s.dial(ctx, t)
	if err != nil {
		if isRefusal(err) {
			s.refuse(t.host, t.port, "http", err)
		}
		failed(dialFailure{t, err})
	}
	return c, err
}

// isRefusal tells a refusal of the policy from a connection that failed.
func isRefusal(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "egress denied: ")
}

// taskID is the hunt the requests of the slot are recorded for, "" for none.
func (s *slot) taskID() string {
	id := s.owner.TaskID
	if s.hooks.Hunt != nil {
		id = s.hooks.Hunt(s.owner)
	}
	if id <= 0 {
		return ""
	}
	return strconv.FormatInt(id, 10)
}

// deletes asks the delete rule about a request that the recording proxy does not take
// apart. It returns why the request may not be sent, or "".
func (s *slot) deletes(method string, u *url.URL, h http.Header) string {
	rec := s.recorder()
	if rec == nil {
		return ""
	}
	return rec.CheckRequest(s.taskID(), method, u, h, nil)
}

// recorded releases its pin when it closes.
type recorded struct {
	net.Conn
	once sync.Once
	end  func()
}

func (c *recorded) CloseWrite() error { return closeWrite(c.Conn) }
func (c *recorded) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.end)
	return err
}

// checkRequest decides on one request inside a connection: the host it names
// (Host header or :authority) can be another one than the connection's.
func (s *slot) checkRequest(u *url.URL) error {
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		port = 80
		if strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "wss") {
			port = 443
		}
	}
	host := u.Hostname()
	if net.JoinHostPort(host, u.Port()) != u.Host && host != u.Host && "["+host+"]" != u.Host {
		host = u.Host // not a plain host and port: refused as it is
	}
	if err := s.check(host, port); err != nil {
		return errors.New(s.refuse(host, port, "http-host", err))
	}
	p, err := s.scope()
	if err != nil {
		return err
	}
	if p.BlockedURL != nil {
		if why, hit := p.BlockedURL(u.String()); hit {
			return errors.New(s.refuse(host, port, "http-url", fmt.Errorf("the address %s is %s", clean(u.Path), why)))
		}
	}
	return nil
}

// tunnel relays between c and the allowed t. ready is an open connection to t.
// The client's first bytes tell the protocol: HTTP and TLS go through the
// recording proxy, once the name in the TLS handshake is in scope too.
func (s *slot) tunnel(c *peeked, t target, ready net.Conn, protocol string) {
	up := newPeeked(ready)
	ready = up
	var h hello
	if clientFirst(c, up) {
		h = sniff(c, greeting)
	}
	var err error
	host := t.host
	if h.unclear != "" {
		err = errors.New(h.unclear)
	} else if h.name != "" && !strings.EqualFold(h.name, t.host) {
		host, err = h.name, s.check(h.name, t.port)
	}
	if err != nil {
		msg := s.refuse(host, t.port, protocol, err)
		ready.Close()
		if h.tls {
			tlsAlert(c)
		} else {
			httpRefusal(c, http.StatusForbidden, msg)
		}
		return
	}
	var n int64
	switch {
	case h.http && h.valid:
		s.plain <- &plainConn{peeked: c, t: t, ready: ready}
		return // forward logs each request
	case h.tls && s.recorder() != nil && (h.web || !tlsOnly[t.port]):
		rc, err := s.recordTunnel(t, ready)
		if err != nil {
			log.Printf("[scope] %s: the recording proxy did not take a connection to %s: %v", s.owner.ID(), t, err)
			ready.Close()
			abort(c)
			return
		}
		n = relay(c, rc)
	case h.tls:
		n = relay(c, ready)
	default:
		n = s.relayRaw(c, ready, t, h.http)
	}
	s.log(t.host, t.port, t.addrString(), protocol, "allow", n)
}

func (t target) addrString() string {
	if t.addr.IsValid() {
		return t.addr.String()
	}
	return ""
}

// recordTunnel is a tunnel to t through the recording proxy over ready.
func (s *slot) recordTunnel(t target, ready net.Conn) (net.Conn, error) {
	return s.connectRecorder(t, func(ctx context.Context) (net.Conn, error) {
		return s.record(ctx, t, ready, true, func(dialFailure) {})
	})
}

// connectRecorder asks the recording proxy for a tunnel to t over the connection open makes.
func (s *slot) connectRecorder(t target, open func(context.Context) (net.Conn, error)) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dialWait)
	defer cancel()
	c, err := open(ctx)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(dialWait))
	if _, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", t, t); err == nil {
		br := bufio.NewReader(c)
		var resp *http.Response
		if resp, err = http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				_ = c.SetDeadline(time.Time{})
				return &peeked{c, br}, nil
			}
			err = fmt.Errorf("it answered %s", resp.Status)
		}
	}
	c.Close()
	return nil, err
}

// relay copies both ways until both ends are done and reports the bytes sent on.
func relay(a, b net.Conn) int64 {
	return relayWith(a, b, func() (int64, error) { return io.Copy(b, a) })
}

// relayWith is relay with a copy of its own from a to b.
func relayWith(a, b net.Conn, send func() (int64, error)) int64 {
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(a, b)
		_ = closeWrite(a)
		close(done)
	}()
	n, _ := send()
	_ = closeWrite(b)
	select {
	case <-done:
	case <-time.After(2 * time.Minute): // the far end keeps a half-closed connection
	}
	_ = a.Close()
	_ = b.Close()
	<-done
	return n
}

// serveDirect serves a connection a program opened itself, without the proxy
// settings. Only its destination address is known, so its first bytes must
// name the host, or its address must be one this slot resolved or the scope lists.
func (s *slot) serveDirect(c *peeked, dst netip.AddrPort) {
	h := sniff(c, greeting)
	if h.closed {
		_ = c.Close() // connected and left without a word: nothing to pass on
		return
	}
	t := target{host: dst.Addr().String(), port: int(dst.Port()), addr: dst.Addr()}
	if h.name != "" {
		t.host = strings.TrimSuffix(strings.ToLower(h.name), ".")
	} else if n := s.nameOf(dst.Addr()); n != "" {
		t.host = n
	}
	refused := func(host string, err error) {
		msg := s.refuse(host, t.port, "direct", err)
		switch {
		case h.http:
			httpRefusal(c, http.StatusForbidden, msg)
		case h.tls:
			tlsAlert(c)
		default:
			abort(c)
		}
	}
	if s.engineAddr(dst) {
		refused(dst.String(), errors.New("it belongs to the hunt engine"))
		return
	}
	if h.unclear != "" {
		refused(t.host, errors.New(h.unclear))
		return
	}
	if err := s.check(t.host, t.port); err != nil {
		refused(t.host, err)
		return
	}
	if err := s.belongs(t.host, dst); err != nil {
		refused(dst.Addr().String(), err)
		return
	}
	if err := s.pace(context.Background(), t.host); err != nil {
		if h.http {
			httpRefusal(c, http.StatusTooManyRequests, err.Error())
		} else {
			abort(c)
		}
		return
	}
	up, err := s.dial(context.Background(), t)
	if err != nil {
		s.log(t.host, t.port, dst.Addr().String(), "direct", sandbox.EgressDecisionError, 0)
		abort(c)
		return
	}
	s.tunnel(c, t, up, "direct")
}

func (s *slot) engineAddr(dst netip.AddrPort) bool {
	return dst.Addr().IsLoopback()
}

// belongs reports whether addr is an address of the allowed host: the host
// itself, one the scope lists, or one its name resolves to. Otherwise a request
// that merely says it is for an allowed host would go anywhere.
func (s *slot) belongs(host string, dst netip.AddrPort) error {
	addr, port := dst.Addr(), int(dst.Port())
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Unmap() != addr {
			return fmt.Errorf("the request names %s but the connection goes to %s", host, addr)
		}
		return nil
	}
	p, err := s.scope()
	if err != nil {
		return err
	}
	if p.CheckName(context.Background(), addr.String(), port) == nil {
		return nil
	}
	if !p.AddrAllowed(addr, port) {
		return fmt.Errorf("%s is a private address", addr)
	}
	if strings.EqualFold(s.nameOf(addr), host) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialWait)
	defer cancel()
	addrs, err := p.Lookup(ctx, host)
	if err != nil {
		return fmt.Errorf("%s does not resolve", host)
	}
	for _, a := range addrs {
		if a.Unmap() == addr {
			return nil
		}
	}
	return fmt.Errorf("the request names %s but %s is not one of its addresses", host, addr)
}

// serveProxy is the HTTP proxy the agents' proxy variables lead to.
func (s *slot) serveProxy(w http.ResponseWriter, r *http.Request) {
	hostport, port := r.Host, 443
	if r.Method != http.MethodConnect {
		if r.URL.Host == "" || !strings.EqualFold(r.URL.Scheme, "http") {
			http.Error(w, "this is a proxy: send CONNECT or an absolute http address", http.StatusBadRequest)
			return
		}
		hostport, port = r.URL.Host, 80
	}
	t := target{host: strings.Trim(hostport, "[]"), port: port, auth: r.Header.Get("Proxy-Authorization")}
	if h, ps, err := net.SplitHostPort(hostport); err == nil {
		n, err := strconv.ParseUint(ps, 10, 16)
		if err != nil || n == 0 {
			http.Error(w, "bad port", http.StatusBadRequest)
			return
		}
		t.host, t.port = h, int(n)
	}
	t.host = strings.TrimSuffix(strings.ToLower(t.host), ".")
	if err := s.check(t.host, t.port); err != nil {
		if s.mayGiveParts(r, t) {
			s.serveParts(w, t)
			return
		}
		proxyRefusal(w, s.refused(t.host, t.port, "http-proxy", err, s.owner.Browser && pageRequest(r)))
		return
	}
	if r.Method != http.MethodConnect {
		s.forward(w, r, t, nil)
		return
	}
	if err := s.pace(r.Context(), t.host); err != nil {
		paceRefusal(w, err)
		return
	}
	up, err := s.dial(r.Context(), t)
	if err != nil {
		s.dialFailed(w, t, err)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		up.Close()
		conn.Close()
		return
	}
	s.tunnel(&peeked{conn, bufio.NewReaderSize(buf, 32<<10)}, t, up, "https-connect")
}

// dialFailed answers for an allowed name that led nowhere: to a private address,
// which is a refusal, or to nothing.
func (s *slot) dialFailed(w http.ResponseWriter, t target, err error) {
	if isRefusal(err) {
		proxyRefusal(w, s.refuse(t.host, t.port, "http-proxy", err))
		return
	}
	decision := sandbox.EgressDecisionError
	if errors.Is(err, sandbox.ErrEgressDNS) {
		decision = sandbox.EgressDecisionResolveFailed
	}
	s.log(t.host, t.port, "", "http-proxy", decision, 0)
	// Programs drop the text of a refused CONNECT and show a bare 502, which reads as
	// the host's own answer. The note after the command says whose it is.
	s.mu.Lock()
	s.unreached(t, reason(err))
	s.mu.Unlock()
	http.Error(w, fmt.Sprintf("%s is in scope but could not be reached: %v", t, err), http.StatusBadGateway)
}

// unreached keeps why t, which is in scope, gave no answer. s.mu is held.
func (s *slot) unreached(t target, why string) {
	if len(s.refusals) <= maxRefusals {
		s.refusals[t.String()+" (unreached)"] = Refusal{Time: time.Now(), Host: clean(t.host), Port: t.port, Reason: why, Unreached: true}
	}
}

// forward sends one plain HTTP request on. from is the connection of a program
// that connected to t by itself, or nil.
func (s *slot) forward(w http.ResponseWriter, r *http.Request, t target, from *plainConn) {
	out := r.Clone(r.Context())
	out.RequestURI, out.Host = "", r.URL.Host
	out.Header.Del("Proxy-Connection")
	out.Header.Del("Proxy-Authorization")
	if _, ok := out.Header["User-Agent"]; !ok {
		out.Header.Set("User-Agent", "") // or the transport adds its own
	}
	var failed atomic.Pointer[dialFailure]
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 5 * time.Minute}
	if s.recorder() != nil {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: s.g.cfg.ProxyAddr.String()})
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return s.record(ctx, t, from.take(), from != nil, func(f dialFailure) { failed.Store(&f) })
		}
	} else {
		if err := s.checkRequest(out.URL); err != nil {
			proxyRefusal(w, err.Error())
			return
		}
		ready := from.take()
		if ready == nil {
			if err := s.pace(r.Context(), t.host); err != nil {
				paceRefusal(w, err)
				return
			}
		}
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			if ready != nil {
				return ready, nil
			}
			return s.dial(ctx, t)
		}
	}
	resp, err := tr.RoundTrip(out)
	if err != nil {
		s.dialFailed(w, t, err)
		return
	}
	defer resp.Body.Close()
	if f := failed.Load(); f != nil {
		s.dialFailed(w, f.t, f.err)
		return
	}
	for k, vs := range resp.Header {
		w.Header()[k] = vs
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(flushing{w}, resp.Body)
	s.log(t.host, t.port, "", "http", "allow", n)
}

// flushing passes a streamed response on as it comes.
type flushing struct{ http.ResponseWriter }

func (f flushing) Write(b []byte) (int, error) {
	n, err := f.ResponseWriter.Write(b)
	if fl, ok := f.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}

func proxyRefusal(w http.ResponseWriter, msg string) {
	w.Header().Set("X-Artex-Refused", "1")
	http.Error(w, msg, http.StatusForbidden)
}

// paceRefusal is the 429 of this hunt's own limit. The header tells an agent that
// it is not the target's.
func paceRefusal(w http.ResponseWriter, err error) {
	w.Header().Set("X-Artex-Refused", "1")
	http.Error(w, err.Error(), http.StatusTooManyRequests)
}

func httpRefusal(c net.Conn, status int, msg string) {
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nX-Artex-Refused: 1\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s\n",
		status, http.StatusText(status), len(msg)+1, msg)
	_ = closeWrite(c)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = io.Copy(io.Discard, c)
	_ = c.Close()
}

// tlsAlert ends a TLS handshake with "access denied".
func tlsAlert(c net.Conn) {
	_, _ = c.Write([]byte{21, 3, 1, 0, 2, 2, 49})
	_ = c.Close()
}

// serveSOCKS is SOCKS5 CONNECT on the same port, for programs that know no
// other proxy. The answer tells an open port from a closed one, which a direct
// connection cannot: that always succeeds up to this process.
func (s *slot) serveSOCKS(c *peeked) {
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	b := make([]byte, 262)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		c.Close()
		return
	}
	methods := b[2 : 2+int(b[1])]
	if _, err := io.ReadFull(c, methods); err != nil {
		c.Close()
		return
	}
	if !strings.ContainsRune(string(methods), 0) {
		_, _ = c.Write([]byte{5, 0xff})
		c.Close()
		return
	}
	_, _ = c.Write([]byte{5, 0})
	reply := func(code byte) { _, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if _, err := io.ReadFull(c, b[:4]); err != nil || b[1] != 1 {
		reply(7)
		c.Close()
		return
	}
	var host string
	size := 0
	switch b[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if _, err := io.ReadFull(c, b[:1]); err != nil {
			c.Close()
			return
		}
		size = int(b[0])
		host = "name"
	}
	if size == 0 {
		reply(8)
		c.Close()
		return
	}
	if _, err := io.ReadFull(c, b[:size+2]); err != nil {
		c.Close()
		return
	}
	if host == "" {
		a, _ := netip.AddrFromSlice(b[:size])
		host = a.Unmap().String()
	} else {
		host = strings.TrimSuffix(strings.ToLower(string(b[:size])), ".")
	}
	t := target{host: host, port: int(b[size])<<8 | int(b[size+1])}
	err := s.check(t.host, t.port)
	if err != nil {
		// A scanner resolves first and then asks for the address.
		if a, aerr := netip.ParseAddr(t.host); aerr == nil {
			if n := s.nameOf(a); n != "" && s.check(n, t.port) == nil && s.belongs(n, netip.AddrPortFrom(a, uint16(t.port))) == nil {
				t, err = target{host: n, port: t.port, addr: a.Unmap()}, nil
			}
		}
	}
	if err != nil {
		s.refuse(t.host, t.port, "socks5", err)
		reply(2)
		c.Close()
		return
	}
	if err := s.pace(context.Background(), t.host); err != nil {
		reply(1)
		c.Close()
		return
	}
	up, err := s.dial(context.Background(), t)
	if err != nil {
		if isRefusal(err) {
			s.refuse(t.host, t.port, "socks5", err)
			reply(2)
		} else {
			reply(sandbox.DialReplyCode(err))
		}
		c.Close()
		return
	}
	reply(0)
	_ = c.SetDeadline(time.Time{})
	s.tunnel(c, t, up, "socks5")
}
