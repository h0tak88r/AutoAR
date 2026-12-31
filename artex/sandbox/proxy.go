package sandbox

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/internal/proxyguard"
)

// clientIdleTimeout closes a keep-alive client connection of the HTTP proxy
// that sends no further request.
const clientIdleTimeout = 2 * time.Minute

// errTooManyTunnels is the answer to a tunnel past the limit. It says nothing
// about the target.
var errTooManyTunnels = errors.New("egress proxy busy: too many open tunnels, close some or retry later")

// EgressProxy serves both an HTTP/HTTPS CONNECT proxy and a SOCKS5 TCP proxy
// backed by the same EgressPolicy (allowlist + DNS pinning + JSONL audit log).
type EgressProxy struct {
	Policy *EgressPolicy
	// Capture, when set, sends every HTTP request and CONNECT tunnel the policy
	// allows through the traffic recording proxy instead of dialling the target
	// (see CaptureChain). SOCKS5 is never chained.
	Capture *CaptureChain
	// LogPrefix is put before the protocol of every audit entry; the direct
	// leg of a chained proxy logs "capture-https-connect" and "capture-http".
	LogPrefix string
	// FromRecorder is set on the direct leg of a chained proxy: its plain-HTTP
	// requests come from the recording proxy, which names a Host that is not the
	// host of the URL in its credentials (HostOverrideUser), and a failure of the
	// operator's upstream proxy is answered with failRecorder.
	FromRecorder bool
	// CaptureDirectToken is set on the direct leg of a chained proxy (FromRecorder):
	// the recording proxy's capture token. Every request the direct leg accepts
	// must carry it, so only the recording proxy, which holds the token, can reach
	// the direct leg. A worker that opens the direct-leg port itself has no token
	// and is refused. The token is compared in constant time, never forwarded to
	// the target, and never logged.
	CaptureDirectToken string

	// panelDialMode restricts this EgressProxy instance to authenticated raw
	// TCP CONNECT tunnels for panel-executed target dialers (NewPanelDialProxy).
	// Plain HTTP is refused with 405, CaptureChain is never used, and every
	// connection requires Basic auth (PanelDialUser:panelDialToken).
	panelDialMode  bool
	panelDialToken string

	httpServer *http.Server
	httpLn     net.Listener
	socksLn    net.Listener

	// tunnels counts the CONNECT tunnels, HTTP and SOCKS5 together. maxTunnels
	// and tunnelIdle bound them; only tests change the defaults.
	tunnels    proxyguard.Slots
	maxTunnels int
	tunnelIdle time.Duration
}

// CaptureChain chains an egress proxy to the traffic recording proxy. The
// egress proxy checks each request against its policy and logs it as before,
// then hands an allowed one to the recording proxy at Upstream, with the
// Proxy-Authorization marker CaptureMarkerUser:DirectPort:Token. The recording
// proxy opens the chain only for a marker with its token, on the first request
// of a connection. It has no destination check: for a marked connection it
// dials no target itself
// but sends the request back through the egress proxy's direct leg on
// DirectPort (the peer address of the marked connection), where the policy
// checks, pins and dials the target again. Every connection to a target is
// still opened by the egress proxy under its policy.
type CaptureChain struct {
	Upstream   string // host:port of the recording proxy on the capture network
	DirectPort int    // port of this proxy's direct leg
	Token      string // the recording proxy's capture token
	// TaskID, when valid, rides in the marker as a fourth field and lets the
	// recording proxy attribute the exchanges to this task.
	TaskID string
	// Dial opens the connection to Upstream; nil uses a net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// errCaptureHop marks failures of the recording-proxy capture hop itself. The
// outer egress proxy logs them as EgressDecisionCaptureError so a recorder
// outage is never attributed to the target endpoint's transport health.
var errCaptureHop = errors.New("recording proxy capture hop failed")

func captureHopWrap(err error) error {
	return fmt.Errorf("%w: %w", errCaptureHop, err)
}

func (c *CaptureChain) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	var conn net.Conn
	var err error
	if c.Dial != nil {
		conn, err = c.Dial(ctx, "tcp", c.Upstream)
	} else {
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		conn, err = d.DialContext(ctx, "tcp", c.Upstream)
	}
	if err != nil {
		return nil, captureHopWrap(err)
	}
	return conn, nil
}

// markerPassword is the password of the capture marker:
// <direct port>:<token>[:<task id>[:<call token>[:<host>]]]. The task id and call
// token are attribution only; the token is what authenticates the chain.
func (c *CaptureChain) markerPassword() string {
	return c.markerPasswordFor("")
}

func (c *CaptureChain) markerPasswordFor(callToken string) string {
	p := strconv.Itoa(c.DirectPort) + ":" + c.Token
	if id := strings.TrimSpace(c.TaskID); isValidTaskID(id) {
		p += ":" + id
		if isValidHexToken(callToken) {
			p += ":" + callToken
		}
	}
	return p
}

// proxyURLFor is the recording proxy with the marker of one plain-HTTP request.
// override is the Host the client sent when it is not the host of the URL. It
// goes in the marker, in base64url: a Host header of the request itself would be
// lost again when the recording proxy parses it, and net/http would write it into
// the URL, which must keep naming the target the policy approved.
func (c *CaptureChain) proxyURLFor(callToken, override string) *url.URL {
	marker := c.markerPasswordFor(callToken)
	if override != "" {
		// The host is the fifth field, after two that may be empty.
		marker += strings.Repeat(":", 3-strings.Count(marker, ":")) + ":" + base64.RawURLEncoding.EncodeToString([]byte(override))
	}
	return &url.URL{Scheme: "http", Host: c.Upstream, User: url.UserPassword(CaptureMarkerUser, marker)}
}

// connect opens a CONNECT tunnel to target through the recording proxy.
func (c *CaptureChain) connect(ctx context.Context, target, callToken string) (net.Conn, error) {
	conn, err := c.dial(ctx, "tcp", c.Upstream)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser + ":" + c.markerPasswordFor(callToken)))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, auth); err != nil {
		conn.Close()
		return nil, captureHopWrap(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, captureHopWrap(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("%w: recording proxy answered CONNECT with %s", errCaptureHop, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, r: br}, nil
}

// bufferedConn reads what a bufio.Reader kept past the CONNECT response first.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite half-closes the underlying connection, as relayBidirectional does
// for a direct upstream.
func (c *bufferedConn) CloseWrite() error {
	if hc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return hc.CloseWrite()
	}
	return nil
}

func (p *EgressProxy) proto(name string) string { return p.LogPrefix + name }

// NewEgressProxy creates an EgressProxy bound to Policy.
func NewEgressProxy(policy *EgressPolicy) *EgressProxy {
	ep := &EgressProxy{Policy: policy, maxTunnels: proxyguard.MaxOpen, tunnelIdle: proxyguard.IdleTimeout}
	ep.httpServer = &http.Server{
		Handler:           ep,
		ReadHeaderTimeout: 15 * time.Second,
		ConnContext:       withWireConn,
		// Every request must reach ServeHTTP, which follows the connection.
		DisableGeneralOptionsHandler: true,
	}
	ep.httpServer.IdleTimeout = clientIdleTimeout
	return ep
}

// ServeHTTP handles both HTTP CONNECT tunnels and plain HTTP proxy requests.
func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.panelDialMode {
		// Panel-dial never reads wire Host overrides; stop recording immediately
		// so rejected/unauthenticated keep-alive requests cannot retain headers.
		if wc, ok := r.Context().Value(wireConnKey{}).(*wireConn); ok {
			wc.stop()
		}
		p.handlePanelDial(w, r)
		return
	}
	// hostOverride runs first so it consumes the request head (wireConn.next); a
	// 403 that skipped it would leave the head in the buffer and break the next
	// request on the connection. The credential check then returns 403 for a
	// missing or invalid token before the Host-header 400, so an untokened
	// request is refused as unauthenticated rather than as a bad Host.
	override, err := hostOverride(w, r)
	var host string
	if p.FromRecorder {
		// The direct leg is reachable only by the recording proxy, which holds the
		// capture token. A request without the valid token (a worker that opened
		// the direct-leg port itself) is refused before anything is dialled, so it
		// cannot get egress that skips the caps and the recording. The marker also
		// carries the Host override the recording proxy read from the request.
		var ok bool
		host, ok = p.recorderCredential(r.Header.Get("Proxy-Authorization"))
		if !ok {
			http.Error(w, "egress: capture authentication required", http.StatusForbidden)
			return
		}
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if p.FromRecorder {
		override = host
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlainHTTP(w, r, override)
}

// recorderCredential verifies the marker the recording proxy sends to the direct
// leg and returns the Host override it carries (empty when there is none). The
// marker is HostOverrideUser with the password base64url(host) "." base64url(token):
// both parts and the separator are URL-unreserved, so the marker survives the
// URL escaping the recording proxy applies when it sends the token on a CONNECT.
// ok is false when the marker is absent, malformed, or carries the wrong token.
// The token is compared in constant time and is never logged or forwarded. A
// direct leg with no token configured refuses every request (fail closed); main
// sets the token whenever capture is on.
func (p *EgressProxy) recorderCredential(proxyAuthorization string) (host string, ok bool) {
	scheme, enc, found := strings.Cut(strings.TrimSpace(proxyAuthorization), " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", false
	}
	user, pass, found := strings.Cut(string(dec), ":")
	if !found || user != HostOverrideUser {
		return "", false
	}
	b64host, b64token, found := strings.Cut(pass, ".")
	if !found {
		return "", false
	}
	tb, err := base64.RawURLEncoding.DecodeString(b64token)
	if err != nil || p.CaptureDirectToken == "" || subtle.ConstantTimeCompare(tb, []byte(p.CaptureDirectToken)) != 1 {
		return "", false
	}
	hb, err := base64.RawURLEncoding.DecodeString(b64host)
	if err != nil {
		return "", false
	}
	return string(hb), true
}

func splitHostPortDefault(raw string, defaultPort int) (string, int, error) {
	if strings.Contains(raw, ":") {
		h, ps, err := net.SplitHostPort(raw)
		if err == nil {
			port, perr := strconv.Atoi(ps)
			if perr != nil {
				return "", 0, perr
			}
			return h, port, nil
		}
	}
	return strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "["), defaultPort, nil
}

func extractCallToken(proxyAuthorization string) string {
	scheme, enc, ok := strings.Cut(strings.TrimSpace(proxyAuthorization), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return ""
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return ""
	}
	user, pass, ok := strings.Cut(string(dec), ":")
	if !ok || user != CallTokenUser || !isValidHexToken(pass) {
		return ""
	}
	return pass
}

func (p *EgressProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	callToken := extractCallToken(r.Header.Get("Proxy-Authorization"))
	host, port, err := splitHostPortDefault(r.Host, 443)
	if err != nil {
		http.Error(w, "bad CONNECT host", http.StatusBadRequest)
		return
	}
	pol, err := p.Policy.current(r.Context())
	if err != nil {
		// A policy that could not be loaded decided nothing about this target:
		// answering 403 would tell the client it is out of scope.
		p.Policy.logDecision(host, port, "", p.proto("https-connect"), EgressDecisionError, 0)
		http.Error(w, err.Error(), egressErrorStatus(err))
		return
	}
	addr, err := pol.Check(r.Context(), host, port, p.proto("https-connect"))
	if err != nil {
		http.Error(w, err.Error(), egressErrorStatus(err))
		return
	}
	if pol.IsADBEndpoint(addr, port) {
		pol.logDecision(host, port, addr.String(), p.proto("https-connect"), "deny_adb", 0)
		http.Error(w, "egress denied: ADB endpoints are only reachable over filtered SOCKS5", http.StatusForbidden)
		return
	}
	release, ok := p.tunnels.Acquire(p.maxTunnels)
	if !ok {
		pol.logDecision(host, port, addr.String(), p.proto("https-connect"), EgressDecisionBusy, 0)
		w.Header().Set("Retry-After", "5")
		http.Error(w, errTooManyTunnels.Error(), http.StatusServiceUnavailable)
		return
	}
	defer release()
	var up net.Conn
	if p.Capture != nil {
		// The policy decides first, exactly as for a direct tunnel; only an
		// allowed target is handed to the recording proxy.
		if up, err = p.Capture.connect(r.Context(), net.JoinHostPort(host, strconv.Itoa(port)), callToken); err != nil {
			decision := EgressDecisionError
			switch {
			case errors.Is(r.Context().Err(), context.Canceled) || errors.Is(err, context.Canceled):
				decision = EgressDecisionCancelled
			case errors.Is(err, errCaptureHop):
				decision = EgressDecisionCaptureError
			}
			pol.logDecision(host, port, addr.String(), p.proto("https-connect"), decision, 0)
			http.Error(w, "traffic capture upstream unavailable: "+err.Error(), http.StatusBadGateway)
			return
		}
	} else if up, err = pol.dialPinnedAddr(r.Context(), host, port, addr, p.proto("https-connect")); err != nil {
		if p.FromRecorder && hopFailed(err) {
			failRecorder(w, r)
			return
		}
		http.Error(w, err.Error(), egressErrorStatus(err))
		return
	}
	defer up.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	if wc, ok := clientConn.(*wireConn); ok {
		wc.stop()
		clientConn = wc.Conn // relayBidirectional half-closes a TCP connection
	}

	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	n := p.relay(clientConn, buf, up)
	pol.logDecision(host, port, addr.String(), p.proto("https-connect"), "allow", n)
}

// handlePlainHTTP forwards one plain-HTTP request. override is the Host the
// client sent when it is not the host of the URL. The target gets it unchanged;
// the policy, the pinned address and the audit log only know the host of the URL.
func (p *EgressProxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request, override string) {
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "absolute URL required for proxy", http.StatusBadRequest)
		return
	}
	defaultPort := 80
	if strings.EqualFold(r.URL.Scheme, "https") {
		defaultPort = 443
	}
	host, port, err := splitHostPortDefault(r.URL.Host, defaultPort)
	if err != nil {
		http.Error(w, "bad target host", http.StatusBadRequest)
		return
	}
	if proxyguard.EchoMethod(r.Method) {
		http.Error(w, "this proxy does not forward "+r.Method+": the answer would echo the request's credentials", http.StatusMethodNotAllowed)
		return
	}
	callToken := extractCallToken(r.Header.Get("Proxy-Authorization"))
	fail := func(msg string, code int) { http.Error(w, msg, code) }
	if p.FromRecorder && override != "" {
		// override is the Host the recording proxy read from the request, verified
		// with the capture token in ServeHTTP. The recording proxy stores what it
		// reads here as the answer of the target. Without one the connection just
		// closes, which it reports as it does a refused CONNECT. A connection
		// serves one such request: its credentials name the Host, so the recording
		// proxy cannot reuse it.
		fail = func(string, int) { panic(http.ErrAbortHandler) }
		w.Header().Set("Connection", "close")
	}
	if override != "" {
		if err := p.checkHostOverride(r.Context(), override, port); err != nil {
			fail(err.Error(), egressErrorStatus(err))
			return
		}
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	proxyguard.DropHeaders(outReq.Header, "proxy-connection", "proxy-authorization")

	var tr *http.Transport
	var addr netip.Addr
	viaCapture := p.Capture != nil && strings.EqualFold(r.URL.Scheme, "http")
	if viaCapture {
		// The policy decides first; an allowed request goes to the recording
		// proxy, which sends it back through the direct leg.
		if addr, err = p.Policy.Check(r.Context(), host, port, p.proto("http")); err != nil {
			fail(err.Error(), egressErrorStatus(err))
			return
		}
		tr = &http.Transport{
			Proxy:             http.ProxyURL(p.Capture.proxyURLFor(callToken, override)),
			DialContext:       p.Capture.dial,
			DisableKeepAlives: true,
		}
	} else {
		var up net.Conn
		if up, addr, err = p.Policy.DialPinned(r.Context(), host, port, p.proto("http")); err != nil {
			if p.FromRecorder && hopFailed(err) {
				failRecorder(w, r)
				return
			}
			fail(err.Error(), egressErrorStatus(err))
			return
		}
		defer up.Close()
		if override != "" {
			outReq.Host = override
		}
		tr = &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return up, nil
			},
			DisableKeepAlives: true,
		}
	}
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		decision := EgressDecisionError
		switch {
		case errors.Is(r.Context().Err(), context.Canceled) || errors.Is(err, context.Canceled):
			decision = EgressDecisionCancelled
		case viaCapture:
			decision = EgressDecisionCaptureError
		}
		p.Policy.logDecision(host, port, addr.String(), p.proto("http"), decision, 0)
		// The net.OpError of a tunnel names the address of the operator's proxy.
		var op *net.OpError
		if !viaCapture && p.Policy.upstream != nil && errors.As(err, &op) {
			err = op.Err
		}
		fail(err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if w.Header().Get("Connection") == "close" {
		resp.Header.Del("Connection")
	}
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body)
	p.Policy.logDecision(host, port, addr.String(), p.proto("http"), "allow", n)
}

// hopFailed reports whether err comes from what stands before the target: the
// operator's upstream proxy or the listener of a tunnel.
func hopFailed(err error) bool {
	return errors.Is(err, errUpstreamProxy) || errors.Is(err, errTunnel)
}

// failRecorder tells the recording proxy that the operator's upstream proxy or a tunnel
// failed, and not the target. The recording proxy reports a 502 or a closed
// connection as a failure of the target; it knows this line, which is not HTTP,
// by the text of the error that reading it gives.
func failRecorder(w http.ResponseWriter, r *http.Request) {
	// The line comes after the whole request: while the recording proxy still sends
	// a body, net/http gives it the error of that write and not the one of the line.
	_, _ = io.Copy(io.Discard, r.Body)
	c, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = io.WriteString(c, EnvEgressUpstreamProxy+"\r\n\r\n")
}

// checkHostOverride refuses a Host that a block rule names. The target of the URL
// is checked on its own; without this a blocked virtual host would be reachable
// through the address of an allowed one.
func (p *EgressProxy) checkHostOverride(ctx context.Context, override string, port int) error {
	pol, err := p.Policy.current(ctx)
	if err != nil {
		return err
	}
	host, _, _ := strings.Cut(override, ":")
	if r, hit := pol.deniedDomain(host); hit {
		pol.logDecision(host, port, "", p.proto("http"), "deny", 0)
		return deniedf("Host %s is %s", host, denyReason(r))
	}
	return nil
}

// ServeSOCKS5 accepts RFC 1928 SOCKS5 TCP CONNECT connections on ln using the same Policy.
func (p *EgressProxy) ServeSOCKS5(ctx context.Context, ln net.Listener) error {
	p.socksLn = ln
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go p.handleSOCKS5Conn(ctx, conn)
	}
}

func (p *EgressProxy) handleSOCKS5Conn(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)

	// 1) Greeting: VER, NMETHODS, METHODS...
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	nMethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, int(nMethods))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Select NO AUTHENTICATION REQUIRED (0x00)
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2) Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	if hdr[1] != 0x01 { // Only CONNECT (0x01); refuse BIND / UDP ASSOCIATE
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch hdr[3] {
	case 0x01: // IPv4
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		ip, _ := netip.AddrFromSlice(buf)
		host = ip.String()
	case 0x03: // Domain name
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		buf := make([]byte, int(l))
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = string(buf)
	case 0x04: // IPv6
		buf := make([]byte, 16)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		ip, _ := netip.AddrFromSlice(buf)
		host = ip.String()
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))

	pol, err := p.Policy.current(ctx)
	if err != nil {
		// A policy that could not be loaded decided nothing about this target:
		// 0x02 would read as "not allowed by ruleset".
		p.Policy.logDecision(host, port, "", p.proto("socks5"), EgressDecisionError, 0)
		_, _ = c.Write([]byte{0x05, socksReplyCode(err), 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	release, ok := p.tunnels.Acquire(p.maxTunnels)
	if !ok {
		pol.logDecision(host, port, "", p.proto("socks5"), EgressDecisionBusy, 0)
		_, _ = c.Write([]byte{0x05, socksReplyCode(errTooManyTunnels), 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer release()
	up, addr, err := pol.DialPinned(ctx, host, port, p.proto("socks5"))
	if err != nil {
		_, _ = c.Write([]byte{0x05, socksReplyCode(err), 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()

	if pol.IsADBEndpoint(addr, port) {
		deadline := time.Now().Add(adbControlTimeout)
		_ = c.SetDeadline(deadline)
		_ = up.SetDeadline(deadline)
		if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		n, refused := relayADBFilteredWith(c, br, up, pol.ADBSerial, p.relay)
		decision := "allow_adb"
		if refused {
			decision = "deny_adb"
		}
		pol.logDecision(host, port, addr.String(), p.proto("socks5"), decision, n)
		return
	}

	_ = c.SetDeadline(time.Time{})
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	n := p.relay(c, br, up)
	pol.logDecision(host, port, addr.String(), p.proto("socks5"), "allow", n)
}

// relay is relayBidirectional for one tunnel, closed once neither side has sent
// a byte for tunnelIdle.
func (p *EgressProxy) relay(client net.Conn, clientBuf io.Reader, upstream net.Conn) int64 {
	idle := proxyguard.WatchIdle(p.tunnelIdle, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer idle.Stop()
	return relayBidirectional(client, idle.Reader(clientBuf), &bufferedConn{Conn: upstream, r: idle.Reader(upstream)})
}

func relayBidirectional(client net.Conn, clientBuf io.Reader, upstream net.Conn) int64 {
	var wg sync.WaitGroup
	var c2u, u2c int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		c2u, _ = io.Copy(upstream, clientBuf)
		if tc, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		u2c, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	return c2u + u2c
}

// ListenAndServe starts both the HTTP proxy and SOCKS5 proxy until ctx is cancelled.
func (p *EgressProxy) ListenAndServe(ctx context.Context, httpAddr, socksAddr string) error {
	hln, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return fmt.Errorf("listen http proxy %s: %w", httpAddr, err)
	}
	p.httpLn = hln
	errCh := make(chan error, 2)
	go func() {
		ln := net.Listener(wireListener{hln})
		if p.panelDialMode {
			ln = hln
		}
		if err := p.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	if socksAddr != "" {
		sln, err := net.Listen("tcp", socksAddr)
		if err != nil {
			_ = p.Close()
			return fmt.Errorf("listen socks5 proxy %s: %w", socksAddr, err)
		}
		p.socksLn = sln
		go func() {
			if err := p.ServeSOCKS5(ctx, sln); err != nil {
				errCh <- err
			}
		}()
	}
	select {
	case <-ctx.Done():
		_ = p.Close()
		return nil
	case err := <-errCh:
		_ = p.Close()
		return err
	}
}

// Close shuts down both listeners.
func (p *EgressProxy) Close() error {
	if p.httpServer != nil {
		_ = p.httpServer.Close()
	}
	if p.socksLn != nil {
		_ = p.socksLn.Close()
	}
	return nil
}

// egressErrorStatus maps a Check or DialPinned error to the proxy's HTTP status:
// 403 only for a policy refusal; a scope host that does not resolve, or an
// upstream that cannot be reached, is a 502 so the client does not read it as
// a missing approval.
func egressErrorStatus(err error) int {
	switch {
	case errors.Is(err, ErrEgressDNS), errors.Is(err, ErrEgressUpstream):
		return http.StatusBadGateway
	case errors.Is(err, ErrEgressDenied):
		return http.StatusForbidden
	}
	// A failure that is none of those did not refuse the target: the policy
	// could not be loaded, or the proxy failed before deciding. Answering 403
	// would tell the client the destination is out of scope.
	return http.StatusBadGateway
}

// socksReplyCode is egressErrorStatus for SOCKS5 (RFC 1928): 0x04 host
// unreachable for a name without addresses, 0x02 not allowed by ruleset for
// a policy refusal, and for an allowed upstream the code the dial error
// itself proves. Only a target that refused the connection reads 0x05, so
// a client can tell a closed port from a filtered or unreachable one; a
// timeout reads 0x06, an unreachable network or host 0x03 or 0x04, and an
// unclassified upstream failure 0x01 general failure, never a refusal the
// target did not send.
func socksReplyCode(err error) byte {
	switch {
	case errors.Is(err, ErrEgressDNS):
		return 0x04
	case errors.Is(err, ErrEgressDenied):
		return 0x02
	case !errors.Is(err, ErrEgressUpstream):
		// Not a refusal of the target and not a dial result: general failure,
		// never "not allowed by ruleset".
		return 0x01
	case errors.Is(err, syscall.ECONNREFUSED):
		return 0x05
	case errors.Is(err, syscall.ENETUNREACH):
		return 0x03
	case errors.Is(err, syscall.EHOSTUNREACH):
		return 0x04
	case errors.Is(err, context.DeadlineExceeded):
		return 0x06
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return 0x06
	}
	// A dialer that reports the refusal as plain text (a test seam, or a
	// platform error without the errno in the chain) still proves the
	// target refused; no other text is guessed at. The second phrase is
	// the Windows Winsock wording (WSAECONNREFUSED, which is not
	// syscall.ECONNREFUSED there): "No connection could be made because
	// the target machine actively refused it."
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "connection refused") || strings.Contains(msg, "actively refused") {
		return 0x05
	}
	return 0x01
}
