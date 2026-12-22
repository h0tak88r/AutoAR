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
	"path"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/sandbox"
)

// Pages in scope load scripts, styles, fonts and images from other hosts, as
// they do for every visitor. The slot of a hunt's browsers lets those through
// from any public host the program does not exclude, over https alone: only there
// does the browser say, in the Fetch metadata headers no page can set, what a
// request is for. The recording proxy ends the TLS connection, so each request is
// read before the host is looked up or connected to. Everything else to such a
// host stays refused: opening or framing it, forms, fetch and XHR, workers,
// media, WebSockets. One thing more gets through, the flags of a page (flagServices).
//
// The headers prove something only because a real browser sends them. That is
// why the shell commands of a hunt are in another slot, and why its agents get
// no browser tool that sends requests of its own.

const partsPort = 443

// flagServices tell a page which of its features are on. Many apps show nothing until
// they have the answer or give up waiting, which takes one of them 17 seconds on every
// page. A page in scope may read its flags there, with the key it carries for that, and
// send nothing. The value is the path that the flags are below.
var flagServices = map[string]string{
	"sdk.split.io":                  "/",
	"auth.split.io":                 "/",
	"clientsdk.launchdarkly.com":    "/",
	"clientsdk.eu.launchdarkly.com": "/",
	"clientsdk.launchdarkly.us":     "/",
	"app.launchdarkly.com":          "/sdk/", // beside it the vendor's own app
	"app.eu.launchdarkly.com":       "/sdk/",
	"app.launchdarkly.us":           "/sdk/",
	"cdn.growthbook.io":             "/",
	"cdn.optimizely.com":            "/",
	"cdn-global.configcat.com":      "/",
	"cdn-eu.configcat.com":          "/",
}

const partsOnly = "it is not in scope; a page in scope may load scripts, styles, fonts and images from it, nothing else"

// mayGiveParts reports whether a CONNECT to the host t, which is out of scope,
// is worth reading: it can carry parts of a page.
func (s *slot) mayGiveParts(r *http.Request, t target) bool {
	if !s.owner.Browser || r.Method != http.MethodConnect || t.port != partsPort || s.recorder() == nil {
		return false
	}
	if p, err := s.scope(); err != nil || p.Excluded(t.host, t.port) != nil {
		return false // the hunt is paused or over, or its program excludes the host
	}
	_, err := netip.ParseAddr(t.host)
	return err != nil && validHost(t.host) && strings.Contains(t.host, ".")
}

// pageRequest reports whether a plain http request comes from a page and is not
// the page itself. Browsers send no Fetch metadata over plain http.
func pageRequest(r *http.Request) bool {
	return r.Method != http.MethodConnect && r.Header.Get("Upgrade-Insecure-Requests") == ""
}

// serveParts serves a CONNECT of a browser to t.
func (s *slot) serveParts(w http.ResponseWriter, t target) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		conn.Close()
		return
	}
	c := &peeked{conn, bufio.NewReaderSize(buf, 32<<10)}
	h := sniff(c, greeting)
	if h.closed {
		_ = c.Close() // opened in advance and not used
		return
	}
	if !h.tls || !strings.EqualFold(h.name, t.host) {
		s.refused(t.host, t.port, "page-part", errors.New(partsOnly), true)
		abort(c)
		return
	}
	var reached atomic.Pointer[netip.Addr]
	rc, err := s.connectRecorder(t, func(ctx context.Context) (net.Conn, error) { return s.recordParts(ctx, t, &reached) })
	if err != nil {
		log.Printf("[scope] %s: the recording proxy did not take a connection to %s: %v", s.owner.ID(), t, err)
		abort(c)
		return
	}
	n := relay(c, rc)
	if a := reached.Load(); a != nil {
		s.log(t.host, t.port, a.String(), "page-part", "allow", n)
	}
}

// recordParts opens a connection to the recording proxy that carries parts of a
// page from t. The proxy records none of them.
func (s *slot) recordParts(ctx context.Context, t target, reached *atomic.Pointer[netip.Addr]) (net.Conn, error) {
	rec := s.recorder()
	if rec == nil {
		return nil, errors.New("traffic capture is off")
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", s.g.cfg.ProxyAddr.String())
	if err != nil {
		return nil, err
	}
	gate := func(ctx context.Context, r *http.Request) (int, string) {
		if why, background := s.checkPart(t, r); why != nil {
			return http.StatusForbidden, s.refused(t.host, t.port, "page-part", why, background)
		}
		if err := s.pace(ctx, t.host); err != nil {
			return http.StatusTooManyRequests, err.Error()
		}
		if s.hooks.Part != nil {
			s.hooks.Part(r)
		}
		return 0, ""
	}
	release, err := rec.PinParts(ctx, c.LocalAddr(), func(ctx context.Context, _, to string, _ func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
		if !strings.EqualFold(to, t.String()) {
			return nil, fmt.Errorf("the connection is for %s only", t)
		}
		up, addr, err := s.dialPart(ctx, t)
		if isRefusal(err) {
			s.refused(t.host, t.port, "page-part", err, true)
		}
		if err == nil {
			reached.Store(&addr)
		}
		return up, err
	}, gate)
	if err != nil {
		c.Close()
		return nil, err
	}
	return &recorded{Conn: c, end: release}, nil
}

// checkPart decides on one request to t. background says that a page made it.
func (s *slot) checkPart(t target, r *http.Request) (why error, background bool) {
	mode, dest := r.Header.Get("Sec-Fetch-Mode"), r.Header.Get("Sec-Fetch-Dest")
	background = mode != "navigate" || dest != "document"
	p, err := s.scope()
	if err != nil {
		return err, background
	}
	flags := readsFlags(p, t, r)
	if !flags && !isPagePart(r) || !strings.EqualFold(hostOf(r), t.host) {
		return errors.New(partsOnly), background
	}
	if p.BlockedURL != nil {
		if why, hit := p.BlockedURL("https://" + t.host + r.URL.RequestURI()); hit {
			return fmt.Errorf("the address %s is %s", clean(r.URL.Path), why), true
		}
	}
	r.Header.Del("Cookie")
	if !flags { // there it is the key of the page, which every visitor has
		r.Header.Del("Authorization")
	}
	return nil, true
}

// readsFlags reports whether a page in scope asks t for its flags: a GET, or the
// question whether it may send one (CORS). The browser itself sets these headers.
func readsFlags(p *sandbox.EgressPolicy, t target, r *http.Request) bool {
	below, ok := flagServices[strings.ToLower(t.host)]
	if !ok || !strings.HasPrefix(path.Clean(r.URL.Path)+"/", below) || !noBody(r) {
		return false
	}
	method := r.Method
	if method == http.MethodOptions {
		method = oneHeader(r, "Access-Control-Request-Method")
	}
	page, err := url.Parse(oneHeader(r, "Origin"))
	return method == http.MethodGet && err == nil && page.Scheme == "https" && p.HostInScope(page.Hostname()) &&
		oneHeader(r, "Sec-Fetch-Dest") == "empty" && oneHeader(r, "Sec-Fetch-Mode") == "cors" && oneHeader(r, "Sec-Fetch-Site") == "cross-site"
}

// oneHeader is the value of a header that r has once, else "".
func oneHeader(r *http.Request, name string) string {
	if v := r.Header.Values(name); len(v) == 1 {
		return v[0]
	}
	return ""
}

func noBody(r *http.Request) bool {
	return r.ContentLength == 0 && len(r.TransferEncoding) == 0 && r.Header.Get("Upgrade") == ""
}

// isPagePart reports whether a browser asks for a script, style, font or image
// of a page, by the headers that only the browser itself can set.
func isPagePart(r *http.Request) bool {
	if r.Method != http.MethodGet || !noBody(r) {
		return false
	}
	switch oneHeader(r, "Sec-Fetch-Dest") {
	case "script", "style", "font", "image":
	default:
		return false
	}
	switch oneHeader(r, "Sec-Fetch-Mode") {
	case "no-cors", "cors":
	default:
		return false
	}
	switch oneHeader(r, "Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return true
	}
	// "same-origin" is a page of the host itself, like the icon of the page that
	// stands in for a refused one.
	return false
}

// hostOf is the host a request inside a tunnel names, "" for one with another port.
func hostOf(r *http.Request) string {
	u := url.URL{Host: r.Host}
	if p := u.Port(); p != "" && p != strconv.Itoa(partsPort) {
		return ""
	}
	return strings.TrimSuffix(u.Hostname(), ".")
}

// dialPart connects to a public address of t.
func (s *slot) dialPart(ctx context.Context, t target) (net.Conn, netip.Addr, error) {
	p, err := s.scope()
	if err != nil {
		return nil, netip.Addr{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, dialWait)
	defer cancel()
	addrs, err := p.Lookup(ctx, t.host)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	var to netip.Addr
	for _, a := range addrs {
		if !p.PublicAddr(a) {
			return nil, a, fmt.Errorf("egress denied: it resolves to %s, which is no public address", a.Unmap())
		}
		if !to.IsValid() || (to.Is6() && a.Unmap().Is4()) {
			to = a.Unmap()
		}
	}
	if !to.IsValid() {
		return nil, to, errors.New("it has no address")
	}
	c, err := s.hooks.Dial(ctx, "tcp", netip.AddrPortFrom(to, uint16(t.port)).String())
	return c, to, err
}
