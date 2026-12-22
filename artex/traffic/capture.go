package traffic

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	xproxy "golang.org/x/net/proxy"
)

// CaptureMarkerUser is the Proxy-Authorization user a sandbox egress proxy
// sends when it chains an allowed request to the recording proxy
// (sandbox.CaptureMarkerUser). The password is "<port>:<token>[:<task id>]": the port of
// the egress proxy's direct leg, and the capture token of this recording proxy
// (CaptureToken), which the panel hands to the runner with each exec request.
//
// The recording proxy has no destination check. For a marked client
// connection it therefore never dials a target itself: every upstream
// connection of that client connection (the CONNECT target, a plain-HTTP
// request, a request inside the intercepted tunnel that names another host, a
// WebSocket) goes through the direct leg at the client's own address, where
// the egress proxy checks, pins and dials it under the task policy.
//
// The marker is trusted only with the token, and only on the first request a
// client connection sends to the proxy itself (admit). A marker without the
// token is refused, so a header a model controls cannot point the proxy at a
// port of the panel; a request inside an intercepted tunnel is never read for
// one, so the route of a connection cannot be changed once it is open.
const CaptureMarkerUser = "artex-capture"

// pinLegUser is the Proxy-Authorization user the recording proxy sends to its
// own pinned leg; the password is the ticket of one PinUpstream call.
const pinLegUser = "artex-pin"

// pinAcceptWait bounds how long PinUpstream waits for the recording proxy to
// accept the connection it pins.
const pinAcceptWait = 2 * time.Second

// DialFunc opens one upstream connection.
type DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// PinDial opens target for a pinned client connection (PinUpstream). It
// decides whether target may be reached and at which address, and opens that
// address with open and nothing else: open leaves this host the way the
// recording proxy does, through the global egress proxy when one is set.
type PinDial = func(ctx context.Context, network, target string, open DialFunc) (net.Conn, error)

// upstreamPin is one PinUpstream call: its dial, and a context that ends when
// the pin is released.
type upstreamPin struct {
	dial PinDial
	ctx  context.Context
}

// upstreamRoute is where the upstream connections of one client connection
// go. It is decided once, on the first request the connection sends to the
// proxy itself, and kept until the connection closes.
type upstreamRoute struct {
	// leg is the proxy every upstream connection goes through: a sandbox
	// egress proxy's direct leg, or this process's pinned leg. nil leaves the
	// choice to the recording proxy (direct, or the global egress proxy).
	leg *url.URL
	// chained is set for a connection a sandbox egress proxy opened with the
	// capture marker.
	chained bool
	// taskID is the sandbox task a chained connection records for; "" for
	// panel traffic and for markers without attribution.
	taskID string
	// admit, set for a connection of the scope guard (PinTask), decides on every
	// request the connection carries. None of them is tunneled unread.
	admit RequestGate
	// part is set instead for a connection to a host out of scope that carries
	// parts of a page only (PinParts, page_part.go).
	part PartGate
}

// connKey is the form of a client address shared by the proxy's view of a
// connection (its RemoteAddr) and the client's own (its LocalAddr).
func connKey(addr string) string {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	}
	return addr
}

// basicCredentials decodes a "Basic" Proxy-Authorization value.
func basicCredentials(proxyAuthorization string) (user, pass string, ok bool) {
	scheme, enc, ok := strings.Cut(strings.TrimSpace(proxyAuthorization), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", "", false
	}
	user, pass, _ = strings.Cut(string(dec), ":")
	return user, pass, true
}

// isCaptureMarker reports whether a Proxy-Authorization value claims to be the
// capture marker, valid or not.
func isCaptureMarker(proxyAuthorization string) bool {
	user, _, ok := basicCredentials(proxyAuthorization)
	return ok && user == CaptureMarkerUser
}

// CaptureToken is the secret a sandbox egress proxy presents in its capture
// marker. It is made when the recording proxy is opened and never stored.
func (t *Traffic) CaptureToken() string { return t.captureToken }

// captureDirectLeg returns the direct leg and task attribution named by a
// capture marker from peer, or nil when the value is not the marker with this
// proxy's token. A task id that does not parse drops attribution only; the
// token is what authenticates the chain.
func (t *Traffic) captureDirectLeg(proxyAuthorization, peer string) (*url.URL, string) {
	user, pass, ok := basicCredentials(proxyAuthorization)
	if !ok || user != CaptureMarkerUser {
		return nil, ""
	}
	portStr, rest, _ := strings.Cut(pass, ":")
	token, taskID, _ := strings.Cut(rest, ":")
	if t.captureToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(t.captureToken)) != 1 {
		return nil, ""
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, ""
	}
	ap, err := netip.ParseAddrPort(peer)
	if err != nil || ap.Addr().IsUnspecified() {
		return nil, ""
	}
	if taskID != "" && !validCaptureTaskID(taskID) {
		taskID = ""
	}
	return &url.URL{Scheme: "http", Host: net.JoinHostPort(ap.Addr().Unmap().String(), strconv.Itoa(port))}, taskID
}

// validCaptureTaskID mirrors sandbox.ValidateTaskID without importing the
// sandbox package: a marker's task id is attribution, never policy.
func validCaptureTaskID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	c0 := id[0]
	if !(c0 >= 'a' && c0 <= 'z' || c0 >= 'A' && c0 <= 'Z' || c0 >= '0' && c0 <= '9') {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
		if c == '.' && id[i-1] == '.' {
			return false
		}
	}
	return true
}

// admit runs on every request a client sends to the proxy itself (a CONNECT
// or an absolute URL), never on a request inside an intercepted tunnel. The
// first one of a client connection decides the connection's upstream route:
// the pinned leg when PinUpstream registered the connection, the egress
// proxy's direct leg when the request carries the capture marker with this
// proxy's token, the recording proxy's own choice otherwise. A capture marker
// that does not authenticate is refused (407) instead of being served
// unchained. Later requests of the connection keep the route.
func (t *Traffic) admit(_ http.ResponseWriter, req *http.Request) (bool, error) {
	key := connKey(req.RemoteAddr)
	id, ok := t.conns.Load(key)
	if !ok {
		return false, errors.New("unknown client connection " + key)
	}
	if _, decided := t.routes.Load(id); decided {
		return true, nil
	}
	route := &upstreamRoute{}
	if pinned, ok := t.pinned.Load(key); ok {
		route = pinned.(*upstreamRoute)
	} else if auth := req.Header.Get("Proxy-Authorization"); isCaptureMarker(auth) {
		leg, taskID := t.captureDirectLeg(auth, req.RemoteAddr)
		if leg == nil {
			return false, errors.New("capture marker refused from " + key)
		}
		route = &upstreamRoute{leg: leg, chained: true, taskID: taskID}
	}
	t.routes.LoadOrStore(id, route)
	return true, nil
}

// route is the upstream route of the client connection req arrived on. req is
// the request the proxy received: its RemoteAddr is the client connection's
// peer, inside an intercepted tunnel as well. A connection that is closed, or
// whose route is not decided, has none: its upstream connection is refused
// rather than dialled from here.
func (t *Traffic) route(req *http.Request) (*upstreamRoute, error) {
	if req == nil {
		return nil, errors.New("no client request")
	}
	id, ok := t.conns.Load(connKey(req.RemoteAddr))
	if !ok {
		return nil, errors.New("client connection closed")
	}
	r, ok := t.routes.Load(id)
	if !ok {
		return nil, errors.New("client connection has no upstream route")
	}
	return r.(*upstreamRoute), nil
}

// chainedConn reports whether a sandbox egress proxy opened c with the
// capture marker.
func (t *Traffic) chainedConn(c *mproxy.ClientConn) bool {
	if c == nil {
		return false
	}
	r, ok := t.routes.Load(c.Id)
	return ok && r.(*upstreamRoute).chained
}

// requestGate returns the gate of a scope guard connection, or nil.
func (t *Traffic) requestGate(c *mproxy.ClientConn) RequestGate {
	if c == nil {
		return nil
	}
	r, ok := t.routes.Load(c.Id)
	if !ok {
		return nil
	}
	return r.(*upstreamRoute).admit
}

// rememberFlowTask captures the task id of a chained connection while its route
// is still registered: a client can disconnect after the response is buffered
// and connClosed then deletes the route, before the exchange is recorded.
func (t *Traffic) rememberFlowTask(f *mproxy.Flow) {
	if f == nil || f.ConnContext == nil {
		return
	}
	if id := t.taskIDForConn(f.ConnContext.ClientConn); id != "" {
		t.flowTasks.Store(keyOf(f), id)
	}
}

// takeFlowTaskID returns and forgets the task id captured at request time,
// falling back to the live route when it was not captured.
func (t *Traffic) takeFlowTaskID(f *mproxy.Flow) string {
	if f != nil {
		if v, ok := t.flowTasks.LoadAndDelete(keyOf(f)); ok {
			return v.(string)
		}
	}
	return t.taskIDForConn(flowClientConn(f))
}

// forgetFlowTask drops any task id captured for a flow that ends without being
// recorded (transport error, streamed large response, incomplete flow).
func (t *Traffic) forgetFlowTask(f *mproxy.Flow) {
	if f != nil {
		t.flowTasks.Delete(keyOf(f))
	}
}

// taskIDForConn returns the task a chained connection records for, or "" for
// panel traffic and unknown connections.
func (t *Traffic) taskIDForConn(c *mproxy.ClientConn) string {
	if c == nil {
		return ""
	}
	r, ok := t.routes.Load(c.Id)
	if !ok {
		return ""
	}
	return r.(*upstreamRoute).taskID
}

// connOpened and connClosed keep the live client connections by address.
func (t *Traffic) connOpened(c *mproxy.ClientConn) {
	if c != nil && c.Conn != nil {
		t.conns.Store(connKey(c.Conn.RemoteAddr().String()), c.Id)
	}
}

func (t *Traffic) connClosed(c *mproxy.ClientConn) {
	if c == nil {
		return
	}
	t.routes.Delete(c.Id)
	if c.Conn != nil {
		// Only this connection's entry: the address may already belong to a
		// newer one.
		t.conns.CompareAndDelete(connKey(c.Conn.RemoteAddr().String()), c.Id)
	}
}

// PinUpstream makes dial open every upstream connection of one client
// connection: the one the caller has just opened to the recording proxy from
// local (the connection's LocalAddr) and has not written to yet. The
// recording proxy then dials no target for that connection itself; it sends
// each upstream connection through a loopback leg of this process that calls
// dial with the target's host:port. A caller whose dial checks and pins the
// target (the sandbox dialer of a panel tool) thereby keeps the name
// resolution and the check in one place, whatever the proxy would resolve.
// release ends the pin and closes the tunnels it still has on the leg; the
// caller runs it before it closes the connection.
func (t *Traffic) PinUpstream(ctx context.Context, local net.Addr, dial PinDial) (release func(), err error) {
	return t.pin(ctx, local, dial, &upstreamRoute{})
}

// RequestGate decides on one request: status 0 sends it, any other status is
// the answer the client gets instead, with text as its body. h are the request's
// headers; the gate may change them.
type RequestGate = func(ctx context.Context, u *url.URL, h http.Header) (status int, text string)

// PinTask is PinUpstream for a connection the scope guard opened for a process
// of an agent: its exchanges are recorded for taskID, and gate decides on every
// request it carries, since the host a request names can differ from the one
// the connection was opened for. The gate also keeps the rate.
func (t *Traffic) PinTask(ctx context.Context, local net.Addr, taskID string, dial PinDial, gate RequestGate) (release func(), err error) {
	if gate == nil {
		return nil, errors.New("pin task: no request check")
	}
	if !validCaptureTaskID(taskID) {
		taskID = ""
	}
	return t.pin(ctx, local, dial, &upstreamRoute{chained: true, taskID: taskID, admit: gate})
}

// PartGate decides on one request for a part of a page, like RequestGate.
type PartGate = func(ctx context.Context, r *http.Request) (status int, text string)

// PinParts is PinTask for a browser's connection to a host out of scope, which
// may only give the scripts, styles, fonts and images of a page in scope.
// Nothing is dialled before gate lets a request through, and nothing is
// recorded or rewritten: it is no traffic of the hunt. Cookies and credentials
// are taken out, and a part larger than MaxPagePart is cut off.
func (t *Traffic) PinParts(ctx context.Context, local net.Addr, dial PinDial, gate PartGate) (release func(), err error) {
	if gate == nil {
		return nil, errors.New("pin parts: no request check")
	}
	return t.pin(ctx, local, dial, &upstreamRoute{part: gate})
}

func (t *Traffic) pin(ctx context.Context, local net.Addr, dial PinDial, route *upstreamRoute) (release func(), err error) {
	if local == nil || dial == nil {
		return nil, errors.New("pin upstream: no connection or no dialer")
	}
	legAddr, err := t.pinLeg()
	if err != nil {
		return nil, err
	}
	ticket := rand.Text()
	route.leg = &url.URL{Scheme: "http", User: url.UserPassword(pinLegUser, ticket), Host: legAddr}
	key := connKey(local.String())
	pinCtx, cancel := context.WithCancel(context.Background())
	t.pinTickets.Store(ticket, &upstreamPin{dial: dial, ctx: pinCtx})
	t.pinned.Store(key, route)
	release = func() {
		t.pinned.CompareAndDelete(key, route)
		t.pinTickets.Delete(ticket)
		cancel()
	}
	// The proxy must know the connection under the same address, or its first
	// request would not find the pin and would be served unpinned.
	deadline := time.Now().Add(pinAcceptWait)
	for {
		if _, ok := t.conns.Load(key); ok {
			return release, nil
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			release()
			return nil, errors.New("pin upstream: the recording proxy did not accept the connection from " + key)
		}
		time.Sleep(time.Millisecond)
	}
}

// pinLeg starts the loopback leg of PinUpstream once and returns its address.
func (t *Traffic) pinLeg() (string, error) {
	t.pinLegOnce.Do(func() {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.pinLegErr = err
			return
		}
		t.pinLegAddr = ln.Addr().String()
		srv := &http.Server{Handler: http.HandlerFunc(t.servePinLeg), ReadHeaderTimeout: 15 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		if t.closed != nil {
			go func() {
				<-t.closed
				_ = srv.Close()
			}()
		}
	})
	return t.pinLegAddr, t.pinLegErr
}

// servePinLeg is the pinned leg: a proxy only the recording proxy uses, with
// the ticket of a pinned connection. It opens the target with that pin's dial
// and nothing else: a CONNECT becomes a tunnel, a plain-HTTP request (the
// recording proxy's separate client) is forwarded.
func (t *Traffic) servePinLeg(w http.ResponseWriter, r *http.Request) {
	var pin *upstreamPin
	if user, ticket, ok := basicCredentials(r.Header.Get("Proxy-Authorization")); ok && user == pinLegUser {
		if v, found := t.pinTickets.Load(ticket); found {
			pin = v.(*upstreamPin)
		}
	}
	if pin == nil {
		http.Error(w, "unknown upstream pin", http.StatusProxyAuthRequired)
		return
	}
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		return pin.dial(ctx, network, target, t.openUpstream)
	}
	if r.Method != http.MethodConnect {
		pinForward(w, r, dial)
		return
	}
	up, err := dial(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	defer up.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	// A tunnel does not outlive its pin: the recording proxy's separate
	// client would otherwise keep it in a pool no later pin can reuse.
	defer context.AfterFunc(pin.ctx, func() {
		_ = client.Close()
		_ = up.Close()
	})()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, buf)
		if hc, ok := up.(interface{ CloseWrite() error }); ok {
			_ = hc.CloseWrite()
		}
	}()
	_, _ = io.Copy(client, up)
	_ = client.Close()
	_ = up.Close()
	wg.Wait()
}

// pinForward sends one plain-HTTP request to its target over dial.
func pinForward(w http.ResponseWriter, r *http.Request, dial DialFunc) {
	if !r.URL.IsAbs() || !strings.EqualFold(r.URL.Scheme, "http") {
		http.Error(w, "pinned leg: CONNECT or an absolute http URL only", http.StatusBadRequest)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	tr := &http.Transport{DialContext: dial, DisableKeepAlives: true, DisableCompression: true}
	resp, err := tr.RoundTrip(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	// One request per leg connection: the ticket in the leg's address makes
	// an idle one useless to every other pin.
	w.Header().Set("Connection", "close")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// OpenUpstream opens addr the way the recording proxy leaves this host.
func (t *Traffic) OpenUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	return t.openUpstream(ctx, network, addr)
}

// openUpstream opens addr the way the recording proxy leaves this host:
// through the global egress proxy when one is set (SetUpstreamProxy),
// directly otherwise. A pinned connection's dial uses it for the address it
// approved, so the pin changes who resolves and checks the target, not the
// address the target sees.
func (t *Traffic) openUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	u := t.upstream.Load()
	if u == nil {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	if u.Scheme == "socks5" {
		var auth *xproxy.Auth
		if u.User != nil {
			pass, _ := u.User.Password()
			auth = &xproxy.Auth{User: u.User.Username(), Password: pass}
		}
		d, err := xproxy.SOCKS5("tcp", u.Host, auth, xproxy.Direct)
		if err != nil {
			return nil, errors.New("global egress proxy: " + err.Error())
		}
		return d.(xproxy.ContextDialer).DialContext(ctx, network, addr)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, errors.New("global egress proxy: cannot connect")
	}
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	if u.Scheme == "https" {
		// Unverified, as every other connection the recording proxy opens to
		// this proxy (SslInsecure in Open).
		tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true})
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, errors.New("global egress proxy: TLS handshake failed")
		}
		conn = tc
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u.User != nil {
		pass, _ := u.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass)))
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, errors.New("global egress proxy: CONNECT failed")
	}
	// Byte by byte up to the end of the header: nothing of the tunnel is read
	// ahead, so the connection can be handed over as it is.
	br := bufio.NewReaderSize(oneByteReader{conn}, 1)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, errors.New("global egress proxy: CONNECT failed")
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, errors.New("global egress proxy: CONNECT refused with status " + strconv.Itoa(resp.StatusCode))
	}
	return conn, nil
}

// oneByteReader hands out one byte per Read, so a bufio.Reader on top of it
// never holds bytes past the ones it has returned.
type oneByteReader struct{ r io.Reader }

func (o oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}
