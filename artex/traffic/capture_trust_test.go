package traffic

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A capture marker without the recording proxy's token is refused. Such a
// marker is what a model-controlled header of a panel tool, or a local
// command, can send: the proxy used to answer it by sending the request to
// the named port of the client's own address, the panel's loopback for a
// local client.
func TestCaptureMarkerWithoutTokenIsRefused(t *testing.T) {
	var hits atomic.Int32
	loopback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer loopback.Close()
	_, port, _ := net.SplitHostPort(loopback.Listener.Addr().String())

	_, _, proxyURL := startProxy(t)
	u, _ := url.Parse(proxyURL)
	status := func(method, request string) int {
		t.Helper()
		c, err := net.Dial("tcp", u.Host)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := io.WriteString(c, request); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
		if err != nil {
			t.Fatalf("%q: %v", request, err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for name, password := range map[string]string{
		"no token":      port,
		"empty token":   port + ":",
		"another token": port + ":not-the-capture-token",
	} {
		auth := base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser + ":" + password))
		plain := fmt.Sprintf("GET http://unresolvable.invalid/ HTTP/1.1\r\nHost: unresolvable.invalid\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", auth)
		if got := status(http.MethodGet, plain); got != http.StatusProxyAuthRequired {
			t.Errorf("%s, plain HTTP: status %d, want 407", name, got)
		}
		connect := fmt.Sprintf("CONNECT unresolvable.invalid:443 HTTP/1.1\r\nHost: unresolvable.invalid:443\r\nProxy-Authorization: Basic %s\r\n\r\n", auth)
		if got := status(http.MethodConnect, connect); got != http.StatusProxyAuthRequired {
			t.Errorf("%s, CONNECT: status %d, want 407", name, got)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a marker without the token sent %d request(s) to the loopback port it named", n)
	}
}

// The first request of a client connection decides where its upstream
// connections go. A later request cannot change it, even with a marker that
// carries the token: the chain cannot be pointed at another port once open.
func TestCaptureRouteIsDecidedByTheFirstRequest(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer plain.Close()
	first := startDirectLeg(t, map[string]string{"a.example:80": strings.TrimPrefix(plain.URL, "http://")})
	second := startDirectLeg(t, nil)

	tr, _, proxyURL := startProxy(t)
	u, _ := url.Parse(proxyURL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := bufio.NewReader(c)
	get := func(host string, legPort int) int {
		t.Helper()
		if _, err := fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", host, host, chainMarker(tr, legPort)); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := get("a.example", first.port()); got != http.StatusOK {
		t.Fatalf("first request through its direct leg: status %d", got)
	}
	// Another host on the same connection, with a marker naming another port.
	get("b.example", second.port())
	if got := second.targets(); len(got) != 0 {
		t.Fatalf("the second marker re-pointed the connection: the other port saw %q", got)
	}
	if got := first.targets(); len(got) != 2 || got[0] != "CONNECT a.example:80" || got[1] != "GET b.example" {
		t.Fatalf("the first direct leg saw %q, want both requests", got)
	}
}

// A request inside an intercepted tunnel is never read for a capture marker:
// the tunnel's content is the worker's. A WebSocket upgrade there opens a new
// upstream connection, and its marker used to choose where: any port of the
// egress proxy's address, its chained port for a loop.
func TestCaptureMarkerInsideTunnelIsIgnored(t *testing.T) {
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "secure")
	}))
	defer secure.Close()
	first := startDirectLeg(t, map[string]string{"secure.example:443": strings.TrimPrefix(secure.URL, "https://")})
	second := startDirectLeg(t, nil)

	tr, _, proxyURL := startProxy(t)
	u, _ := url.Parse(proxyURL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT secure.example:443 HTTP/1.1\r\nHost: secure.example:443\r\nProxy-Authorization: Basic %s\r\n\r\n", chainMarker(tr, first.port())); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT through the first direct leg: %v %v", resp, err)
	}
	if br.Buffered() != 0 {
		t.Fatalf("%d unexpected bytes after the CONNECT answer", br.Buffered())
	}
	inner := tls.Client(c, &tls.Config{ServerName: "secure.example", InsecureSkipVerify: true}) // routing only
	if err := inner.Handshake(); err != nil {
		t.Fatalf("TLS inside the tunnel: %v", err)
	}
	if _, err := fmt.Fprintf(inner, "GET /ws HTTP/1.1\r\nHost: secure.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nProxy-Authorization: Basic %s\r\n\r\n", chainMarker(tr, second.port())); err != nil {
		t.Fatal(err)
	}
	// The upgrade opens a second upstream connection: wait for either leg to
	// see it.
	deadline := time.Now().Add(15 * time.Second)
	for len(first.targets()) < 2 && len(second.targets()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := second.targets(); len(got) != 0 {
		t.Fatalf("the marker inside the tunnel re-pointed the connection: the other port saw %q", got)
	}
	if got := first.targets(); len(got) != 2 || got[0] != "CONNECT secure.example:443" || got[1] != "CONNECT secure.example:443" {
		t.Fatalf("the first direct leg saw %q, want the tunnel and the upgrade's connection", got)
	}
}
