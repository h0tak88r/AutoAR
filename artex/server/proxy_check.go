package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic"
)

// --- proxy pool health check (#545, part 3) ---
//
// A check probes one stored entry. With no echo URL configured
// (proxy_check_url), it dials the proxy and completes as much of the
// protocol as it can without a destination: TCP for http, TLS for https,
// and the greeting (plus the username/password exchange when the entry has
// credentials) for socks5. With an echo URL, it tunnels to the echo host
// through the proxy, GETs the URL and reads the exit IP from the body. No
// third-party host is built in: the exit IP is only learned from a host the
// operator chose.
//
// Both modes speak to the proxy over a connection built here, not through
// net/http's Transport: every step runs on one connection bound to the
// check's deadline, SOCKS5 offers only the method the entry would use, a
// refused CONNECT keeps its status code, and no remote byte is ever logged.
//
// Results carry fixed messages only. A dial error quotes the proxy URL,
// credentials included (url.Error), and a proxy's or echo host's response
// line is their text: neither is returned or logged.

// proxyCheckTimeout bounds a check's network I/O: the pacing wait (when the
// noise profile paces at all), the dial, every handshake and the echo
// exchange. The store reads before and the write after are not counted.
const proxyCheckTimeout = 15 * time.Second

// proxyCheckRootCAs verifies an https proxy's and an https echo host's
// certificate; nil is the system pool. Tests swap it.
var proxyCheckRootCAs *x509.CertPool

// proxyCheckBodyLimit caps the echo body read: an IP address fits in 64
// bytes, and the rest is not looked at.
const proxyCheckBodyLimit = 64

// Check modes.
const (
	proxyCheckEcho         = "echo"         // fetched the echo URL through the proxy
	proxyCheckReachability = "reachability" // handshake only, no destination
)

// Handshake levels reached by a reachability check.
const (
	handshakeTCP        = "tcp"         // connected; http proxy credentials are not checked
	handshakeTLS        = "tls"         // TLS with the https proxy; credentials are not checked
	handshakeSOCKS5     = "socks5"      // the proxy accepted the no-auth method
	handshakeSOCKS5Auth = "socks5_auth" // the proxy accepted the entry's username and password
)

type proxyCheckResult struct {
	OK        bool   `json:"ok"`
	Mode      string `json:"mode"`
	Handshake string `json:"handshake,omitempty"` // reachability only
	LatencyMS int64  `json:"latency_ms"`
	EgressIP  string `json:"egress_ip,omitempty"` // echo only, when the body was an IP
	Error     string `json:"error,omitempty"`     // fixed text, never an error's
	Note      string `json:"note,omitempty"`
}

// Fixed messages.
const (
	msgProxyCheckTimeout     = "the check did not finish within 15s"
	msgProxyCheckCancelled   = "the check was cancelled before it finished"
	msgProxyCheckConnect     = "could not connect to the proxy"
	msgProxyCheckThrough     = "could not connect through the proxy"
	msgProxyCheckTLS         = "the TLS handshake with the proxy failed"
	msgProxyCheckEchoTLS     = "the TLS handshake with the echo host failed"
	msgProxyCheckAuth        = "proxy authentication failed"
	msgProxyCheckSOCKS5      = "the proxy did not answer as a SOCKS5 proxy"
	msgProxyCheckSOCKS5Meth  = "the proxy refused the offered authentication method"
	msgProxyCheckCredsLength = "SOCKS5 needs a username and a password of 1 to 255 bytes each"
	msgProxyCheckEchoReply   = "the echo host's response could not be read"
	msgProxyCheckInvalid     = "the stored address is not a valid proxy address"
	msgProxyCheckNoIP        = "the echo URL's response was not an IP address, so no exit IP was recorded"
)

// checkFail is a failed step: its fixed message.
type checkFail string

func (f checkFail) Error() string { return string(f) }

// proxyCheckReadCap bounds everything a check reads from the proxy
// connection: TLS handshakes, CONNECT and SOCKS5 replies, and the echo
// response's head and body. A peer cannot make a check allocate more.
const proxyCheckReadCap = 64 << 10

// errReadCap ends a read past proxyCheckReadCap.
var errReadCap = checkFail(msgProxyCheckEchoReply)

// capConn fails reads past its budget.
type capConn struct {
	net.Conn
	left int64
}

func (c *capConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errReadCap
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= int64(n)
	return n, err
}

// probeProxy checks proxy, through echo when it is set. ctx bounds it.
func probeProxy(ctx context.Context, proxy, echo *url.URL) proxyCheckResult {
	start := time.Now()
	r := proxyCheckResult{Mode: proxyCheckReachability}
	if echo != nil {
		r.Mode = proxyCheckEcho
	}
	var err error
	if echo != nil {
		r.EgressIP, r.Note, err = probeThrough(ctx, proxy, echo)
	} else {
		r.Handshake, err = probeReachable(ctx, proxy)
	}
	r.LatencyMS = time.Since(start).Milliseconds()
	r.OK = err == nil
	switch {
	case err == nil:
	case errors.Is(ctx.Err(), context.Canceled):
		r.Error = msgProxyCheckCancelled
	case timedOut(ctx):
		r.Error = msgProxyCheckTimeout
	default:
		var f checkFail
		if errors.As(err, &f) {
			r.Error = string(f)
		} else {
			r.Error = msgProxyCheckThrough
		}
	}
	return r
}

// timedOut reports whether ctx has ended or reached its deadline. The
// connection deadline is ctx's, and it can fire just before ctx marks itself
// done, so a step that failed on it still counts as a timeout.
func timedOut(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	d, ok := ctx.Deadline()
	return ok && !time.Now().Before(d)
}

// proxyConn is a connection to a proxy. conn is what the check speaks on
// (TLS for an https proxy); raw is the socket under it, closed when ctx
// ends, carrying ctx's deadline, and with every read capped.
type proxyConn struct {
	conn net.Conn
	raw  net.Conn
	stop func() bool
}

// close tears the socket down directly: closing a TLS layer would write a
// close_notify, which can block past the deadline.
func (c *proxyConn) close() {
	c.raw.Close()
	c.stop()
}

// dialProxy connects to proxy, over TLS for an https proxy.
func dialProxy(ctx context.Context, proxy *url.URL) (*proxyConn, error) {
	sock, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxy.Host)
	if err != nil {
		return nil, checkFail(msgProxyCheckConnect)
	}
	if d, ok := ctx.Deadline(); ok {
		_ = sock.SetDeadline(d)
	}
	raw := &capConn{Conn: sock, left: proxyCheckReadCap}
	pc := &proxyConn{conn: raw, raw: sock, stop: context.AfterFunc(ctx, func() { sock.Close() })}
	if proxy.Scheme == "https" {
		tc := tls.Client(raw, &tls.Config{ServerName: proxy.Hostname(), MinVersion: tls.VersionTLS12, RootCAs: proxyCheckRootCAs})
		if err := tc.HandshakeContext(ctx); err != nil {
			pc.close()
			return nil, checkFail(msgProxyCheckTLS)
		}
		pc.conn = tc
	}
	return pc, nil
}

// probeReachable dials proxy and completes its handshake.
func probeReachable(ctx context.Context, proxy *url.URL) (handshake string, err error) {
	if proxy.Scheme != "http" && proxy.Scheme != "https" && proxy.Scheme != "socks5" {
		return "", checkFail(msgProxyCheckInvalid)
	}
	pc, err := dialProxy(ctx, proxy)
	if err != nil {
		return "", err
	}
	defer pc.close()
	switch proxy.Scheme {
	case "http":
		return handshakeTCP, nil
	case "https":
		return handshakeTLS, nil
	default:
		return socks5Greet(pc.conn, proxy.User)
	}
}

// probeThrough tunnels to echo's host through proxy, GETs echo without
// following a redirect, and reads an IP address from the body.
func probeThrough(ctx context.Context, proxy, echo *url.URL) (ip, note string, err error) {
	pc, err := dialProxy(ctx, proxy)
	if err != nil {
		return "", "", err
	}
	defer pc.close()
	conn := pc.conn
	br := bufio.NewReader(conn)
	target := net.JoinHostPort(echo.Hostname(), echoPort(echo))

	req, err := http.NewRequest(http.MethodGet, echo.String(), nil)
	if err != nil {
		return "", "", checkFail(msgProxyCheckThrough)
	}
	req.Close = true
	req.Header.Set("User-Agent", "artex-proxy-check")

	var w io.Writer = conn
	switch {
	case proxy.Scheme == "socks5":
		if _, err := socks5Greet(conn, proxy.User); err != nil {
			return "", "", err
		}
		if err := socks5Connect(conn, br, echo.Hostname(), echoPort(echo)); err != nil {
			return "", "", err
		}
	case echo.Scheme == "http":
		// A plain-http echo goes to the proxy in absolute form.
		setProxyAuth(req.Header, proxy.User)
		if err := req.WriteProxy(conn); err != nil {
			return "", "", checkFail(msgProxyCheckThrough)
		}
		return readEcho(br, req)
	default:
		if err := httpConnect(conn, br, target, proxy.User); err != nil {
			return "", "", err
		}
	}
	if echo.Scheme == "https" {
		// Whatever the proxy sent past its CONNECT or SOCKS5 reply belongs to
		// the tunnel: hand the buffered reader to TLS. The TLS layer is not
		// closed: pc.close tears the socket down.
		tc := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{ServerName: echo.Hostname(), MinVersion: tls.VersionTLS12, RootCAs: proxyCheckRootCAs})
		if err := tc.HandshakeContext(ctx); err != nil {
			return "", "", checkFail(msgProxyCheckEchoTLS)
		}
		br, w = bufio.NewReader(tc), tc
	}
	if err := req.Write(w); err != nil {
		return "", "", checkFail(msgProxyCheckThrough)
	}
	return readEcho(br, req)
}

// readHead reads a response head for req, skipping interim 1xx responses. A
// 101 upgrade is refused. The body is never closed here: closing drains it,
// and after a CONNECT the bytes past the head belong to the tunnel.
func readHead(br *bufio.Reader, req *http.Request) (*http.Response, error) {
	for {
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			return nil, checkFail(msgProxyCheckEchoReply)
		}
		switch {
		case resp.StatusCode == http.StatusSwitchingProtocols:
			return nil, checkFail(msgProxyCheckEchoReply)
		case resp.StatusCode >= 100 && resp.StatusCode < 200:
			continue
		}
		return resp, nil
	}
}

// readEcho reads the echo response. Only the status code and at most
// proxyCheckBodyLimit bytes of a complete body are looked at.
func readEcho(br *bufio.Reader, req *http.Request) (ip, note string, err error) {
	resp, err := readHead(br, req)
	if err != nil {
		return "", "", err
	}
	switch {
	case resp.StatusCode == http.StatusProxyAuthRequired:
		return "", "", checkFail(msgProxyCheckAuth)
	case resp.StatusCode != http.StatusOK:
		// The code only: the reason phrase is the far end's text.
		return "", "", checkFail(fmt.Sprintf("the echo URL answered HTTP %d", resp.StatusCode))
	}
	// One byte past the limit tells a long body from a complete short one;
	// a body that ends early or stalls fails.
	body, err := io.ReadAll(io.LimitReader(resp.Body, proxyCheckBodyLimit+1))
	if err != nil {
		return "", "", checkFail(msgProxyCheckEchoReply)
	}
	if len(body) > proxyCheckBodyLimit {
		return "", msgProxyCheckNoIP, nil
	}
	addr, perr := netip.ParseAddr(strings.TrimSpace(string(body)))
	if perr != nil || addr.Zone() != "" {
		// A zone is arbitrary text, not part of an exit address.
		return "", msgProxyCheckNoIP, nil
	}
	return addr.Unmap().String(), "", nil
}

func echoPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// setProxyAuth adds Basic proxy credentials when the entry has them.
func setProxyAuth(h http.Header, user *url.Userinfo) {
	if user == nil {
		return
	}
	pass, _ := user.Password()
	h.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user.Username()+":"+pass)))
}

// httpConnect opens a CONNECT tunnel to target through an http or https
// proxy. A refused tunnel is classified from its status line at once, and
// reports the status code only.
func httpConnect(conn net.Conn, br *bufio.Reader, target string, user *url.Userinfo) error {
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: http.Header{}}
	req.Header.Set("User-Agent", "artex-proxy-check")
	setProxyAuth(req.Header, user)
	if err := req.Write(conn); err != nil {
		return checkFail(msgProxyCheckThrough)
	}
	resp, err := readHead(br, req)
	if err != nil {
		return checkFail(msgProxyCheckThrough)
	}
	switch {
	case resp.StatusCode == http.StatusProxyAuthRequired:
		return checkFail(msgProxyCheckAuth)
	case resp.StatusCode/100 != 2:
		return checkFail(fmt.Sprintf("the proxy refused the tunnel to the echo host (HTTP %d)", resp.StatusCode))
	}
	return nil
}

// socks5Greet runs the SOCKS5 method negotiation (RFC 1928) and, when user is
// set, the username/password exchange (RFC 1929). It offers only the method
// the entry would use, so a proxy that would accept no-auth does not hide a
// wrong password. It returns the level reached.
func socks5Greet(conn net.Conn, user *url.Userinfo) (level string, err error) {
	method := byte(0x00)
	var name, pass string
	if user != nil {
		method = 0x02
		name = user.Username()
		pass, _ = user.Password()
		// RFC 1929: ULEN and PLEN are 1 to 255.
		if len(name) < 1 || len(name) > 255 || len(pass) < 1 || len(pass) > 255 {
			return "", checkFail(msgProxyCheckCredsLength)
		}
	}
	if _, err := conn.Write([]byte{0x05, 0x01, method}); err != nil {
		return "", checkFail(msgProxyCheckConnect)
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != 0x05 {
		return "", checkFail(msgProxyCheckSOCKS5)
	}
	if reply[1] != method {
		return "", checkFail(msgProxyCheckSOCKS5Meth)
	}
	if user == nil {
		return handshakeSOCKS5, nil
	}
	auth := make([]byte, 0, 3+len(name)+len(pass))
	auth = append(auth, 0x01, byte(len(name)))
	auth = append(auth, name...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := conn.Write(auth); err != nil {
		return "", checkFail(msgProxyCheckConnect)
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != 0x01 {
		return "", checkFail(msgProxyCheckSOCKS5)
	}
	if reply[1] != 0x00 {
		return "", checkFail(msgProxyCheckAuth)
	}
	return handshakeSOCKS5Auth, nil
}

// socks5Connect asks the proxy, after the greeting, to connect to host:port.
// The host goes as a name (ATYP 3) unless it is an IP literal, so the proxy
// resolves it, as it would for real traffic.
func socks5Connect(conn net.Conn, br *bufio.Reader, host, port string) error {
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return checkFail(msgProxyCheckThrough)
	}
	req := []byte{0x05, 0x01, 0x00}
	if a, err := netip.ParseAddr(host); err == nil && a.Is4() {
		b := a.As4()
		req = append(append(req, 0x01), b[:]...)
	} else if err == nil && a.Is6() {
		b := a.As16()
		req = append(append(req, 0x04), b[:]...)
	} else {
		if len(host) < 1 || len(host) > 255 {
			return checkFail(msgProxyCheckThrough)
		}
		req = append(append(req, 0x03, byte(len(host))), host...)
	}
	req = append(req, byte(p>>8), byte(p))
	if _, err := conn.Write(req); err != nil {
		return checkFail(msgProxyCheckThrough)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 {
		return checkFail(msgProxyCheckSOCKS5)
	}
	if hdr[1] != 0x00 {
		return checkFail(fmt.Sprintf("the proxy refused the connection to the echo host (SOCKS5 reply %d)", hdr[1]))
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return checkFail(msgProxyCheckSOCKS5)
		}
		skip = int(l)
	default:
		return checkFail(msgProxyCheckSOCKS5)
	}
	if _, err := io.CopyN(io.Discard, br, int64(skip+2)); err != nil { // bound address and port
		return checkFail(msgProxyCheckSOCKS5)
	}
	return nil
}

// bufferedConn reads through r, which may hold bytes already read from Conn.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// errProxyCheckURL is the fixed answer to an unusable proxy_check_url.
var errProxyCheckURL = errors.New("the proxy check URL must be an http:// or https:// URL with a host and no credentials, at most 2048 bytes")

// validateProxyCheckURL parses an operator's echo URL. Empty is valid and
// means no echo URL.
func validateProxyCheckURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 2048 {
		return nil, errProxyCheckURL
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return nil, errProxyCheckURL
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, errProxyCheckURL
		}
	}
	return u, nil
}

// settingProxyCheckURL is the operator's echo URL for the health check
// (empty: reachability only). It is a secret setting: sealed at rest and
// masked in GET /api/settings, since a path or query can carry a token.
const settingProxyCheckURL = "proxy_check_url"

// proxyCheckPaceURL is the governor key of a reachability check: one bucket
// per entry, named by its id. The governor reports its keys in logs and in
// GET /api/settings/noise, so the proxy's host and port are not the key.
func proxyCheckPaceURL(id int64) *url.URL {
	return &url.URL{Scheme: "https", Host: "proxy-pool-entry-" + strconv.FormatInt(id, 10) + ".check.invalid"}
}

// proxyPoolCheck checks a stored entry: POST /api/proxy-pool/{id}/check. The
// address comes from the store, never the request. The result is stored on
// the entry unless the entry changed meanwhile (409).
func (s *Server) proxyPoolCheck(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad proxy pool entry id")
		return
	}
	if _, busy := s.proxyChecks.LoadOrStore(id, struct{}{}); busy {
		writeErr(w, 409, "a check of this entry is already running")
		return
	}
	defer s.proxyChecks.Delete(id) // deferred: released on a panic too
	e, err := pg.GetProxyPoolEntry(id)
	if err != nil {
		proxyPoolWriteErr(w, err)
		return
	}
	rawEcho, _, err := pg.GetSetting(settingProxyCheckURL)
	if err != nil {
		proxyPoolStoreErr(w, err)
		return
	}
	echo, err := validateProxyCheckURL(rawEcho)
	if err != nil {
		writeErr(w, 409, err.Error()) // stored before this validation existed, or edited by hand
		return
	}
	mode := proxyCheckReachability
	if echo != nil {
		mode = proxyCheckEcho
	}
	res := proxyCheckResult{Mode: mode}
	if proxy, err := traffic.ValidateProxyURL(e.Address); err != nil {
		res.Error = msgProxyCheckInvalid
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), proxyCheckTimeout)
		defer cancel()
		// Paced on the host the check sends to: the echo host, or, with no
		// echo URL, a per-entry key that does not name the proxy.
		pace := echo
		if pace == nil {
			pace = proxyCheckPaceURL(id)
		}
		res, err = egress.Do(egress.Current(), ctx, pace, func() (proxyCheckResult, error) {
			return probeProxy(ctx, proxy, echo), nil
		})
		if err != nil { // waited for a pacing slot until the check timed out
			res = proxyCheckResult{Mode: mode, Error: msgProxyCheckTimeout}
		}
	}
	// The client went away: no check completed, so the entry keeps the result
	// of the last one. A timeout is a failed check and is stored.
	if errors.Is(r.Context().Err(), context.Canceled) {
		log.Printf("[proxy-pool] check of entry %d cancelled; result not stored", id)
		writeErr(w, 503, msgProxyCheckCancelled)
		return
	}
	var egressIP *string
	if res.EgressIP != "" {
		egressIP = &res.EgressIP
	}
	stored, err := pg.RecordProxyPoolCheck(id, e.Address, e.UpdatedAt, res.OK, egressIP)
	if err != nil {
		proxyPoolWriteErr(w, err)
		return
	}
	// Neither the address nor an error: only the outcome.
	log.Printf("[proxy-pool] checked entry %d: ok=%t mode=%s", id, res.OK, res.Mode)
	out := proxyPoolEntryDTO(stored)
	out.Check = &res
	writeJSON(w, 200, out)
}
