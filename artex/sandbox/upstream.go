package sandbox

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// EnvEgressUpstreamProxy names an operator's HTTP, HTTPS, or SOCKS5 proxy. When
// it is set, every connection of a task to a target leaves through that proxy
// (docs/SANDBOX.md). Empty keeps the direct connection.
const EnvEgressUpstreamProxy = "ARTEX_EGRESS_UPSTREAM_PROXY"

// EgressNeedsUpstream is an entry of ARTEX_SCOPE_CIDRS that the runner adds with
// EnvEgressUpstreamProxy. An egress proxy image from before that setting would
// ignore it and connect directly; it ends at this entry instead, which is no
// address. ARTEX_NEVER_CIDRS would not do: the image of 0.7.1 does not read it.
const EgressNeedsUpstream = "needs-upstream-proxy"

// upstreamProxyTimeout covers the whole hop: the connection to the proxy, the
// handshake, and the proxy's own connection to the target. A SOCKS5 client of
// the egress proxy gets 15 seconds for its request, name lookup included.
const upstreamProxyTimeout = 12 * time.Second

// upstreamProxyMaxHead bounds the header of all answers to one CONNECT.
const upstreamProxyMaxHead = 64 << 10

// errUpstreamProxy marks a failure that says nothing about the target: the
// operator's proxy cannot be used, or its answer does not tell what went wrong.
var errUpstreamProxy = errors.New("upstream proxy (" + EnvEgressUpstreamProxy + ")")

// upstreamProxyError takes fixed texts and numbers only. The error can reach
// the worker, and what the proxy or the dialer says may name its address or repeat
// its credentials.
func upstreamProxyError(what string) error {
	return fmt.Errorf("%w %s", errUpstreamProxy, what)
}

// upstreamProxy opens the connections to targets through the operator's proxy.
// The policy has checked and pinned a target before it gets here, and the proxy
// receives that address, never a name: it has nothing left to resolve or choose.
type upstreamProxy struct {
	scheme     string // http, https, or socks5
	serverName string // hostname or IP for HTTPS proxy TLS verification
	user       *url.Userinfo
	addr       netip.AddrPort // checked and pinned by UseUpstreamProxy
	timeout    time.Duration
	tlsConfig  *tls.Config // optional test override; nil uses system roots and TLS 1.2+
}

// ParseUpstreamProxy checks a non-empty value of EnvEgressUpstreamProxy without
// resolving its host. No error repeats the value, which may hold a password.
func ParseUpstreamProxy(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") || u.Hostname() == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New(EnvEgressUpstreamProxy + " must be http://[user:password@]host:port, https://[user:password@]host:port, or socks5://[user:password@]host:port, with special characters of the user name and password percent-encoded; no other scheme is supported")
	}
	if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
		return nil, errors.New(EnvEgressUpstreamProxy + " needs a port from 1 to 65535")
	}
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil && !upstreamProxyAddr(addr) {
		return nil, errUpstreamProxyAddr
	}
	if u.Scheme == "socks5" && u.User != nil {
		pass, _ := u.User.Password()
		if n := len(u.User.Username()); n == 0 || n > 255 || len(pass) > 255 {
			return nil, errors.New(EnvEgressUpstreamProxy + ": SOCKS5 takes a user name of 1 to 255 bytes and a password of at most 255")
		}
	}
	return u, nil
}

var errUpstreamProxyAddr = errors.New(EnvEgressUpstreamProxy + " names a loopback, link-local, multicast, metadata or management address; loopback is the egress proxy container itself, not the Docker host")

func upstreamProxyAddr(addr netip.Addr) bool {
	return addr.Zone() == "" && !IsNeverAllowedIP(addr) && !addr.Unmap().IsMulticast()
}

// UseUpstreamProxy makes the operator's proxy at raw the only way from p to a
// target. Its address is resolved and checked here, once, and stays the one that
// is dialled. All addresses of the name join the never-list: a worker that reached
// the proxy as if it were a target could ask it for any destination and leave its
// scope. Other addresses that the proxy listens on are not known here.
func (p *EgressPolicy) UseUpstreamProxy(ctx context.Context, raw string) error {
	u, err := ParseUpstreamProxy(raw)
	if err != nil {
		return err
	}
	addrs, err := p.resolve(ctx, u.Hostname())
	if err != nil || len(addrs) == 0 {
		return errors.New(EnvEgressUpstreamProxy + ": its host name does not resolve")
	}
	for i, addr := range addrs {
		if !upstreamProxyAddr(addr) {
			return errUpstreamProxyAddr
		}
		addrs[i] = addr.Unmap()
		p.Never = append(p.Never, netip.PrefixFrom(addrs[i], addrs[i].BitLen()))
	}
	port, _ := strconv.ParseUint(u.Port(), 10, 16) // checked by ParseUpstreamProxy
	serverName := strings.TrimSuffix(u.Hostname(), ".")
	if _, err := netip.ParseAddr(serverName); err != nil {
		serverName = strings.TrimSuffix(ScopeDomainASCII(toLowerFast(serverName)), ".")
	}
	p.upstream = &upstreamProxy{
		scheme:     u.Scheme,
		serverName: serverName,
		user:       u.User,
		timeout:    upstreamProxyTimeout,
		// IPv4 first, as for a target.
		addr: netip.AddrPortFrom(addrs[max(0, slices.IndexFunc(addrs, netip.Addr.Is4))], uint16(port)),
	}
	return nil
}

// dial connects to the pinned target through the proxy. Every failure is an
// error: there is no way back to a direct connection.
func (u *upstreamProxy) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	target, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, upstreamProxyError("got a target without a pinned address")
	}
	ctx, cancel := context.WithTimeout(ctx, u.timeout)
	defer cancel()
	d := &net.Dialer{KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", u.addr.String())
	if err != nil {
		return nil, upstreamProxyError("cannot be reached")
	}
	raw := conn
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	switch u.scheme {
	case "http":
		conn, err = u.connect(raw, target)
	case "https":
		var tlsCfg *tls.Config
		if u.tlsConfig != nil {
			tlsCfg = u.tlsConfig.Clone()
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = u.serverName
		}
		tlsConn := tls.Client(raw, tlsCfg)
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			err = upstreamProxyError("failed the TLS handshake")
		} else {
			conn, err = u.connect(tlsConn, target)
		}
	default:
		err = u.socks5(raw, target)
	}
	if !stop() {
		err = upstreamProxyError("gave no answer in time")
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

// connect opens a CONNECT tunnel, for plain HTTP as well: a request in absolute
// form would let the proxy resolve the name again, or lose the Host of the client.
func (u *upstreamProxy) connect(conn net.Conn, target netip.AddrPort) (net.Conn, error) {
	auth := ""
	if u.user != nil {
		pass, _ := u.user.Password()
		auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.user.Username()+":"+pass)) + "\r\n"
	}
	_, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, auth)
	if err != nil {
		return nil, upstreamProxyError("closed the connection")
	}
	head := &io.LimitedReader{R: conn, N: upstreamProxyMaxHead}
	br := bufio.NewReader(head)
	var resp *http.Response
	for interim := true; interim; {
		if resp, err = http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil {
			return nil, upstreamProxyError("does not answer as an HTTP proxy")
		}
		interim = resp.StatusCode/100 == 1 && resp.StatusCode != http.StatusSwitchingProtocols
	}
	head.N = math.MaxInt64 // the tunnel has no limit
	// What follows a 2xx answer is the tunnel, whatever length the answer
	// claims, so its body is neither read nor closed.
	if resp.StatusCode/100 != 2 {
		return nil, upstreamProxyError("answered CONNECT with status " + strconv.Itoa(resp.StatusCode))
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}

// socks5 asks for a connection to target (RFC 1928; RFC 1929 for the user name
// and password). It reads the answers to the byte: conn then carries the tunnel.
func (u *upstreamProxy) socks5(conn net.Conn, target netip.AddrPort) error {
	broken := "does not answer as a SOCKS5 proxy"
	read := func(n int) ([]byte, error) {
		b := make([]byte, n)
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil, upstreamProxyError(broken)
		}
		return b, nil
	}
	ask := func(msg []byte, answer int) ([]byte, error) {
		if _, err := conn.Write(msg); err != nil {
			return nil, upstreamProxyError("closed the connection")
		}
		return read(answer)
	}
	hello := []byte{5, 1, 0}
	if u.user != nil {
		hello = []byte{5, 2, 0, 2}
	}
	b, err := ask(hello, 2)
	if err != nil {
		return err
	}
	if b[0] != 5 {
		return upstreamProxyError(broken)
	}
	// It is a SOCKS5 proxy. Some, such as ssh -D, close the connection instead of
	// sending a reply code.
	broken = "closed the connection without an answer"
	switch {
	case b[1] == 2 && u.user != nil:
		name := u.user.Username()
		pass, _ := u.user.Password()
		msg := append([]byte{1, byte(len(name))}, name...)
		msg = append(append(msg, byte(len(pass))), pass...)
		if b, err = ask(msg, 2); err != nil {
			return err
		}
		if b[1] != 0 {
			return upstreamProxyError("refused the user name or password")
		}
	case b[1] != 0:
		return upstreamProxyError("asks for another authentication")
	}
	req := []byte{5, 1, 0, 4}
	if target.Addr().Is4() {
		req[3] = 1
	}
	req = binary.BigEndian.AppendUint16(append(req, target.Addr().AsSlice()...), target.Port())
	if b, err = ask(req, 4); err != nil {
		return err
	}
	// These replies speak of the target, and read as they do without the proxy.
	switch b[1] {
	case 0:
	case 3:
		return syscall.ENETUNREACH
	case 4:
		return syscall.EHOSTUNREACH
	case 5:
		return syscall.ECONNREFUSED
	case 6:
		return context.DeadlineExceeded
	default:
		return upstreamProxyError("answered with SOCKS5 reply " + strconv.Itoa(int(b[1])))
	}
	// The address the proxy connects from follows, and its port.
	rest := 4
	switch b[3] {
	case 3:
		if b, err = read(1); err != nil {
			return err
		}
		rest = int(b[0])
	case 4:
		rest = 16
	}
	_, err = read(rest + 2)
	return err
}
