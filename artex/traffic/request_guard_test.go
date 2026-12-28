package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic/rewrite"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestMisdirected(t *testing.T) {
	for _, c := range []struct {
		name, address, host string
		separate, want      bool
	}{
		{"same host", "a.example:443", "a.example", false, false},
		{"case", "A.Example:443", "a.example", false, false},
		{"final dot", "a.example.:443", "a.example", false, false},
		{"explicit port", "a.example:443", "a.example:443", false, false},
		{"other port", "a.example:8443", "a.example", false, false},
		{"IPv6 brackets", "[2001:db8::1]:443", "[2001:db8::1]", false, false},
		{"IPv6 spelling", "[2001:db8::1]:443", "[2001:0db8:0::1]", false, false},
		{"own connection", "a.example:80", "b.example", true, false},
		{"other host", "a.example:443", "b.example", false, true},
		{"parent domain", "a.example:443", "example", false, true},
		{"address for a name", "203.0.113.5:443", "a.example", false, true},
	} {
		f := &mproxy.Flow{UseSeparateClient: c.separate, Request: &mproxy.Request{URL: &url.URL{Scheme: "https", Host: c.host}},
			ConnContext: &mproxy.ConnContext{ServerConn: &mproxy.ServerConn{Address: c.address}}}
		if got := misdirected(f); got != c.want {
			t.Errorf("%s: misdirected = %v, want %v", c.name, got, c.want)
		}
	}
	u := &url.URL{Scheme: "http", Host: "a.example"}
	if misdirected(&mproxy.Flow{Request: &mproxy.Request{URL: u}}) || misdirected(&mproxy.Flow{Request: &mproxy.Request{URL: u}, ConnContext: &mproxy.ConnContext{}}) {
		t.Error("a request without a server connection is misdirected")
	}
}

func TestRequestGuardRefusals(t *testing.T) {
	g := &requestGuard{t: &Traffic{}}
	for _, c := range []struct {
		name, method string
		header       http.Header
		status       int // 0: forwarded
	}{
		{"ordinary", "GET", http.Header{"X-Forwarded-Host": {"b.example"}}, 0},
		{"other method", "PROPFIND", nil, 0},
		{"Host repeats the authority", "GET", http.Header{"Host": {"A.example.:443"}}, 0},
		{"CONNECT", "CONNECT", http.Header{"Host": {"b.example"}}, 0},
		{"Host contradicts the authority", "GET", http.Header{"Host": {"b.example"}}, 421},
		{"one of two Host values does", "GET", http.Header{"host": {"a.example", "b.example"}}, 421},
		{"TRACE", "TRACE", nil, 405},
		{"track", "track", nil, 405},
	} {
		f := &mproxy.Flow{Request: &mproxy.Request{Method: c.method, URL: &url.URL{Scheme: "https", Host: "a.example"}, Header: c.header}}
		g.Requestheaders(f)
		got := 0
		if f.Response != nil {
			got = f.Response.StatusCode
		}
		if got != c.status {
			t.Errorf("%s: status %d, want %d", c.name, got, c.status)
		}
	}
	f := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: &url.URL{Host: "a.example"},
		Header: http.Header{"Proxy_authorization": {"x"}, "Authorization": {"k"}}}}
	g.Requestheaders(f)
	if len(f.Request.Header) != 1 || f.Request.Header.Get("Authorization") != "k" {
		t.Errorf("forwarded headers %v", f.Request.Header)
	}
	g.Requestheaders(&mproxy.Flow{})

	refused := &mproxy.Flow{Request: &mproxy.Request{Method: "TRACE", URL: &url.URL{Host: "a.example"}}}
	g.t.flowTasks.Store(keyOf(refused), flowAttribution{})
	g.Requestheaders(refused)
	if _, kept := g.t.flowTasks.Load(keyOf(refused)); kept {
		t.Error("a refused request leaves its task entry behind")
	}
	// A Host field without a port keeps the brackets of an IPv6 address.
	if !sameHost("[2001:db8::1]", "2001:DB8:0::1") || !sameHost("::ffff:192.0.2.1", "192.0.2.1") {
		t.Error("two spellings of one address differ")
	}
	// Explicit ports on both the authority and Host must agree; an authority
	// without an explicit port still accepts a matching host with a port.
	for _, c := range []struct {
		name, urlHost, hdrHost string
		want                   int
	}{
		{"same explicit port", "a.example:443", "a.example:443", 0},
		{"differing explicit port", "a.example:443", "a.example:8443", 421},
		{"differing IPv6 explicit port", "[2001:db8::1]:443", "[2001:db8::1]:8443", 421},
		{"authority without port, Host with port", "a.example", "a.example:443", 0},
	} {
		f := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: &url.URL{Scheme: "https", Host: c.urlHost}, Header: http.Header{"Host": {c.hdrHost}}}}
		g.Requestheaders(f)
		got := 0
		if f.Response != nil {
			got = f.Response.StatusCode
		}
		if got != c.want {
			t.Errorf("%s: status %d, want %d", c.name, got, c.want)
		}
	}
}

// Virtual hosts are tested by naming another Host than the server's own. That
// goes through the recording proxy as before; a rule's credential does not go
// along with it.
func TestVirtualHostTestsThroughTheProxy(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	seen := make(chan string, 8)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Host + " " + r.Header.Get("Authorization") + " " + r.Header.Get("X-Test")
	}))
	t.Cleanup(origin.Close)
	target := strings.Replace(origin.URL, "127.0.0.1", "localhost", 1) + "/"
	tr, _, _ := startProxy(t)
	client := proxyClient(t, tr, tr.PanelProxyURL())
	do := func(host string) (int, string) {
		t.Helper()
		// One tunnel per request: go-mitmproxy opens a second client on the
		// same server connection when the Host changes inside a tunnel.
		client.CloseIdleConnections()
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	got := func() string {
		select {
		case s := <-seen:
			return s
		default:
			return ""
		}
	}
	const vhost = "admin.internal.example"
	if code, _ := do(vhost); code != 200 || got() != vhost+"  " {
		t.Fatalf("virtual host without a rule: %d", code)
	}
	tr.SetRewriteRules(rules(t, nil, nil, rewrite.Rule{ID: 3, Phase: rewrite.PhaseRequest,
		Actions: []rewrite.Action{{Type: rewrite.ActionSetHeader, Name: "X-Test", Value: "1"}}}))
	if code, _ := do(vhost); code != 200 || got() != vhost+"  1" {
		t.Fatalf("virtual host with an ordinary rule: %d", code)
	}
	tr.SetRewriteRules(rules(t, nil, nil, rewrite.Rule{ID: 7, Phase: rewrite.PhaseRequest,
		Actions: []rewrite.Action{{Type: rewrite.ActionSetHeader, Name: "Authorization", Value: "Bearer k"}}}))
	if code, _ := do(""); code != 200 || !strings.HasSuffix(got(), " Bearer k ") {
		t.Fatalf("the server's own host did not get the credential: %d", code)
	}
	code, body := do(vhost)
	if code != http.StatusMisdirectedRequest || !strings.Contains(body, "rule 7") || strings.Contains(body, "Bearer") {
		t.Errorf("credential for another host: %d %s", code, body)
	}
	if s := got(); s != "" {
		t.Errorf("the refused request reached the server: %s", s)
	}
	if entries, tombs := tr.snaps.counts(); entries != 0 || tombs != 0 {
		t.Errorf("snapshot table kept entries=%d tombs=%d", entries, tombs)
	}
	req, _ := http.NewRequest(http.MethodTrace, target, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || got() != "" {
		t.Errorf("TRACE inside a tunnel: %d", resp.StatusCode)
	}
	// Answered or refused, no request leaves its bookkeeping behind.
	left := func() (n int) {
		tr.flowStarts.Range(func(any, any) bool { n++; return true })
		return n
	}
	for deadline := time.Now().Add(5 * time.Second); left() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d requests still counted as running", left())
		}
	}
}

// The TLS name counts as much as the CONNECT target.
func TestCredentialAndTLSName(t *testing.T) {
	seen := make(chan string, 4)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen <- r.Header.Get("Cookie") }))
	t.Cleanup(origin.Close)
	tr, _, _ := startProxy(t)
	tr.SetRewriteRules(rules(t, nil, nil, rewrite.Rule{ID: 7, Phase: rewrite.PhaseRequest,
		Actions: []rewrite.Action{{Type: rewrite.ActionSetHeader, Name: "Cookie", Value: "k"}}}))
	port := origin.URL[strings.LastIndex(origin.URL, ":")+1:]
	for sni, want := range map[string]int{"localhost": 200, "LOCALHOST": 200, "other.example": 421} {
		u, _ := url.Parse(tr.PanelProxyURL())
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u),
			TLSClientConfig: &tls.Config{ServerName: sni, InsecureSkipVerify: true}}} // the proxy signs with the test CA
		resp, err := client.Get("https://localhost:" + port + "/")
		defer client.CloseIdleConnections()
		if err != nil {
			t.Errorf("SNI %s: %v", sni, err)
			continue
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("SNI %s: %d, want %d", sni, resp.StatusCode, want)
		}
	}
	// A handshake to an address names nobody, which contradicts nothing.
	u, _ := url.Parse(tr.PanelProxyURL())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	defer client.CloseIdleConnections()
	if resp, err := client.Get(origin.URL); err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("no SNI: %v %v", resp, err)
	}
	if len(seen) != 3 {
		t.Errorf("%d requests reached the server, want 3", len(seen))
	}
}

func TestRecordingProxyTunnelLimit(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(origin.Close)
	tr, _, proxyURL := startProxy(t)
	panelU, err := url.Parse(tr.PanelProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	panelPass, _ := panelU.User.Password()
	panelAuth := base64.StdEncoding.EncodeToString([]byte(panelU.User.Username() + ":" + panelPass))
	target := origin.Listener.Addr().String()
	open := func() (net.Conn, *http.Response) {
		t.Helper()
		c, err := net.Dial("tcp", strings.TrimPrefix(proxyURL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, panelAuth)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		return c, resp
	}
	wait := func(want int) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); tr.tunnels.Open() != want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d slots taken, want %d", tr.tunnels.Open(), want)
			}
		}
	}
	// Fill the table but for one.
	var fill []func()
	for range maxClientTunnels - 1 {
		release, _ := tr.tunnels.Acquire(maxClientTunnels)
		fill = append(fill, release)
	}
	last, resp := open()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("last free slot: %s", resp.Status)
	}
	refused, resp := open()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 40))
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" || !strings.HasPrefix(string(body), "recording proxy busy") {
		t.Errorf("past the limit: %s %q", resp.Status, body)
	}
	// A request without a tunnel needs no slot.
	plain := httptest.NewServer(origin.Config.Handler)
	defer plain.Close()
	direct := &http.Transport{Proxy: http.ProxyURL(panelU), DisableKeepAlives: true}
	if resp, err := (&http.Client{Transport: direct}).Get(plain.URL); err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("plain request with a full table: %v %v", resp, err)
	}
	refused.Close()
	last.Close()
	wait(maxClientTunnels - 1)
	if _, resp := open(); resp.StatusCode != http.StatusOK {
		t.Errorf("the freed slot is not used: %s", resp.Status)
	}
	for _, release := range fill {
		release()
	}
	wait(1)
	// A plain request needs no tunnel.
	if tr.takeTunnel("conn") != true || tr.takeTunnel("conn") != true || tr.tunnels.Open() != 2 {
		t.Errorf("one connection holds %d slots", tr.tunnels.Open()-1)
	}
}

// A global proxy that accepts and then stays silent does not hold the caller.
func TestUpstreamHandshakeEnds(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	prev := upstreamHandshakeTimeout
	upstreamHandshakeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { upstreamHandshakeTimeout = prev })
	for _, scheme := range []string{"http", "socks5"} {
		start := time.Now()
		c, err := dialUpstreamProxy(context.Background(), &url.URL{Scheme: scheme, Host: ln.Addr().String()}, "tcp", "a.example:443")
		if err == nil {
			c.Close()
			t.Fatalf("%s: a silent proxy opened a connection", scheme)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s: returned after %s", scheme, d)
		}
	}
}

// The deadline of the handshake does not end the connection it opened.
func TestUpstreamConnectionOutlivesHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		_, _ = io.Copy(c, br)
	}()
	prev := upstreamHandshakeTimeout
	upstreamHandshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { upstreamHandshakeTimeout = prev })
	c, err := dialUpstreamProxy(context.Background(), &url.URL{Scheme: "http", Host: ln.Addr().String()}, "tcp", "a.example:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(2 * upstreamHandshakeTimeout)
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		t.Fatalf("after the handshake time: %q, %v", got, err)
	}
}

// The pinned leg closes a tunnel that fell silent and gives its slot back; one
// in use stays.
func TestPinnedTunnelIdle(t *testing.T) {
	prev := pinTunnelIdle
	pinTunnelIdle = 500 * time.Millisecond
	t.Cleanup(func() { pinTunnelIdle = prev })
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(secure.Close)
	tr, _, proxyURL := startProxy(t)
	client := pinnedClient(t, tr, proxyURL, &pinRoutes{routes: map[string]string{"pinned.example:443": secure.Listener.Addr().String()}})
	t.Cleanup(client.CloseIdleConnections)
	for start := time.Now(); time.Since(start) < 3*pinTunnelIdle; time.Sleep(pinTunnelIdle / 10) {
		resp, err := client.Get("https://pinned.example/")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if n := tr.pinTunnels.Open(); n != 1 {
			t.Fatalf("%d tunnels on the pinned leg, want the same one", n)
		}
	}
	for deadline := time.Now().Add(10 * time.Second); tr.pinTunnels.Open() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a silent tunnel of the pinned leg stays open")
		}
	}
}

// On the pinned leg too, bytes in one direction alone keep a tunnel open.
func TestPinnedTunnelOneDirection(t *testing.T) {
	prev := pinTunnelIdle
	pinTunnelIdle = 400 * time.Millisecond
	t.Cleanup(func() { pinTunnelIdle = prev })
	tr, _, _ := startProxy(t)
	leg, err := tr.pinLeg()
	if err != nil {
		t.Fatal(err)
	}
	for _, download := range []bool{true, false} {
		target, far := net.Pipe()
		tr.pinTickets.Store("ticket", &upstreamPin{ctx: context.Background(), dial: func(context.Context, string, string, DialFunc) (net.Conn, error) { return target, nil }})
		c, err := net.Dial("tcp", leg)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		req, _ := http.NewRequest(http.MethodConnect, "http://pinned.example:443", nil)
		req.SetBasicAuth(pinLegUser, "ticket")
		fmt.Fprintf(c, "CONNECT pinned.example:443 HTTP/1.1\r\nHost: pinned.example:443\r\nProxy-Authorization: %s\r\n\r\n", req.Header.Get("Authorization"))
		br := bufio.NewReader(c)
		if resp, err := http.ReadResponse(br, req); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT: %v %v", resp, err)
		}
		from, to := io.Reader(br), net.Conn(far)
		if !download {
			from, to = far, c
		}
		_ = far.SetDeadline(time.Now().Add(20 * time.Second))
		go func() {
			for range 24 {
				if _, err := to.Write([]byte("x")); err != nil {
					break
				}
				time.Sleep(pinTunnelIdle / 8)
			}
			to.Close()
		}()
		if n, _ := io.Copy(io.Discard, from); n != 24 {
			t.Errorf("download %t: %d bytes of 24 passed", download, n)
		}
		c.Close()
		far.Close()
	}
}
