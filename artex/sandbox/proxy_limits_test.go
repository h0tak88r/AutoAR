package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// limitedProxy serves a proxy on policy 127.0.0.0/8 over HTTP and SOCKS5, with
// an echo server behind it.
func limitedProxy(t *testing.T, tunnels int, idle time.Duration) (p *EgressProxy, httpAddr, socksAddr, echo, logPath string) {
	t.Helper()
	logPath = filepath.Join(t.TempDir(), "egress.jsonl")
	pol, err := NewEgressPolicy("limits", nil, []string{"127.0.0.0/8"}, NewEgressLogger("limits", logPath, io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	target := listen()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	p = NewEgressProxy(pol)
	p.maxTunnels, p.tunnelIdle = tunnels, idle
	h, s := listen(), listen()
	go func() { _ = p.httpServer.Serve(h) }()
	t.Cleanup(func() { p.httpServer.Close() })
	go func() { _ = p.ServeSOCKS5(context.Background(), s) }()
	return p, h.Addr().String(), s.Addr().String(), target.Addr().String(), logPath
}

func dialT(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

func connect(t *testing.T, proxy, target string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	c := dialT(t, proxy)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return c, br, resp
}

func socksConnect(t *testing.T, proxy, target string) (net.Conn, byte) {
	t.Helper()
	c := dialT(t, proxy)
	_, _ = c.Write([]byte{5, 1, 0})
	_, _ = io.ReadFull(c, make([]byte, 2))
	a, _ := net.ResolveTCPAddr("tcp", target)
	_, _ = c.Write(append(append([]byte{5, 1, 0, 1}, a.IP.To4()...), byte(a.Port>>8), byte(a.Port)))
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	return c, reply[1]
}

func echoes(t *testing.T, c net.Conn, r io.Reader) {
	t.Helper()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("tunnel closed: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(r, got); err != nil || string(got) != "ping" {
		t.Fatalf("tunnel answered %q, %v", got, err)
	}
}

func waitOpen(t *testing.T, p *EgressProxy, want int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); p.tunnels.Open() != want; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d tunnels open, want %d", p.tunnels.Open(), want)
		}
	}
}

func TestTunnelLimit(t *testing.T) {
	p, httpAddr, socksAddr, echo, logPath := limitedProxy(t, 2, time.Minute)
	a, ar, resp := connect(t, httpAddr, echo)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first tunnel: %s", resp.Status)
	}
	b, code := socksConnect(t, socksAddr, echo)
	if code != 0 {
		t.Fatalf("second tunnel: reply %d", code)
	}
	// HTTP and SOCKS5 share the table. The refusal names the proxy.
	_, _, resp = connect(t, httpAddr, echo)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" || !strings.Contains(string(body), "too many open tunnels") {
		t.Errorf("third tunnel: %s %q", resp.Status, body)
	}
	if _, code := socksConnect(t, socksAddr, echo); code != 1 {
		t.Errorf("SOCKS5 past the limit: reply %d, want 1", code)
	}
	// Those already open go on, and a closed one frees its slot.
	echoes(t, a, ar)
	echoes(t, b, b)
	a.Close()
	waitOpen(t, p, 1)
	if _, _, resp := connect(t, httpAddr, echo); resp.StatusCode != http.StatusOK {
		t.Errorf("a freed slot is not used: %s", resp.Status)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"proxy_busy"`); n != 2 {
		t.Errorf("%d proxy_busy lines, want 2:\n%s", n, raw)
	}
}

// Neither a refused target nor a failed dial keeps a slot.
func TestTunnelSlotsAreNotLeaked(t *testing.T) {
	p, httpAddr, socksAddr, _, _ := limitedProxy(t, 2, time.Minute)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	for range 5 {
		for _, target := range []string{"203.0.113.5:443", closed.Addr().String()} {
			if _, _, resp := connect(t, httpAddr, target); resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusServiceUnavailable {
				t.Fatalf("CONNECT %s: %s", target, resp.Status)
			}
			if _, code := socksConnect(t, socksAddr, target); code == 0 || code == 1 {
				t.Fatalf("SOCKS5 %s: reply %d", target, code)
			}
		}
	}
	waitOpen(t, p, 0)
}

func TestTunnelIdleTimeout(t *testing.T) {
	const idle = 400 * time.Millisecond
	p, httpAddr, socksAddr, echo, _ := limitedProxy(t, 4, idle)
	a, ar, _ := connect(t, httpAddr, echo)
	b, _ := socksConnect(t, socksAddr, echo)
	silent, _, _ := connect(t, httpAddr, echo)
	// A tunnel that talks now and then, as a WebSocket with pings, outlives the
	// limit several times over; the silent one next to it does not.
	for start := time.Now(); time.Since(start) < 3*idle; time.Sleep(idle / 8) {
		echoes(t, a, ar)
		echoes(t, b, b)
	}
	if _, err := silent.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("the silent tunnel was not closed: %v", err)
	}
	waitOpen(t, p, 2)
	waitOpen(t, p, 0) // then these two fall silent
}

// A download or an upload with nothing in the other direction is activity too.
func TestTunnelIdleOneDirection(t *testing.T) {
	const idle = 400 * time.Millisecond
	_, httpAddr, _, _, _ := limitedProxy(t, 4, idle)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	drip := func(c net.Conn) error {
		for range 24 {
			if _, err := c.Write([]byte("x")); err != nil {
				return err
			}
			time.Sleep(idle / 8)
		}
		return nil
	}
	for _, download := range []bool{true, false} {
		done := make(chan int64, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if download {
				_ = drip(c)
				return
			}
			n, _ := io.Copy(io.Discard, c)
			done <- n
		}()
		c, r, _ := connect(t, httpAddr, ln.Addr().String())
		var n int64
		if download {
			n, _ = io.Copy(io.Discard, r)
		} else {
			if err := drip(c); err != nil {
				t.Error(err)
			}
			c.Close()
			n = <-done
		}
		if n != 24 {
			t.Errorf("download %t: %d bytes of 24 passed", download, n)
		}
	}
}

// A target that never closes its side does not keep a silent tunnel's slot.
func TestTunnelIdleDeafTarget(t *testing.T) {
	p, httpAddr, _, _, _ := limitedProxy(t, 4, 300*time.Millisecond)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		if c, err := ln.Accept(); err == nil {
			<-t.Context().Done()
			c.Close()
		}
	}()
	connect(t, httpAddr, ln.Addr().String())
	waitOpen(t, p, 0)
}

func TestEgressProxyDefaults(t *testing.T) {
	p := NewEgressProxy(nil)
	if p.maxTunnels != 1024 || p.tunnelIdle != 15*time.Minute || p.httpServer.IdleTimeout != 2*time.Minute || p.httpServer.ReadHeaderTimeout != 15*time.Second {
		t.Errorf("limits: %d tunnels, idle %s, keep-alive %s, headers %s", p.maxTunnels, p.tunnelIdle, p.httpServer.IdleTimeout, p.httpServer.ReadHeaderTimeout)
	}
}

func TestEgressProxyRefusesTrace(t *testing.T) {
	_, httpAddr, _, _, _ := limitedProxy(t, 2, time.Minute)
	seen := make(chan http.Header, 1)
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen <- r.Header })}
	go func() { _ = srv.Serve(origin) }()
	t.Cleanup(func() { srv.Close() })
	do := func(method string) int {
		c := dialT(t, httpAddr)
		fmt.Fprintf(c, "%s http://%s/ HTTP/1.1\r\nHost: x\r\nProxy_Authorization: a\r\nX_Api_Key: k\r\nConnection: close\r\n\r\n", method, origin.Addr())
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if code := do("PROPFIND"); code != http.StatusOK {
		t.Fatalf("PROPFIND: %d", code)
	}
	if h := <-seen; h["Proxy_authorization"] != nil || h["X_api_key"] == nil {
		t.Errorf("the target got %v: only the proxy's own headers are removed", h)
	}
	for _, m := range []string{"TRACE", "track"} {
		if code := do(m); code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d, want 405", m, code)
		}
	}
	if len(seen) != 0 {
		t.Error("a refused request reached the target")
	}
}

// Accepted filtered ADB streams inherit the proxy's idle timeout so silent ADB
// sessions cannot hold shared tunnel slots indefinitely, while active streams
// stay open and disallowed ADB commands stay refused.
func TestADBFilteredTunnelIdleTimeout(t *testing.T) {
	const idle = 400 * time.Millisecond
	adbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adbLn.Close() })
	go func() {
		for {
			c, err := adbLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				req, err := ADBReadRequest(c)
				if err != nil {
					return
				}
				if string(req) != "host:transport:dev-1" {
					_ = ADBWriteFail(c, "unexpected host command")
					return
				}
				_, _ = c.Write([]byte("OKAY"))
				svc, err := ADBReadRequest(c)
				if err != nil {
					return
				}
				if string(svc) != "shell:cat" {
					_ = ADBWriteFail(c, "unexpected service")
					return
				}
				_, _ = c.Write([]byte("OKAY"))
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	pol, err := NewEgressPolicy("adb-idle", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.ADBEndpoints = []netip.AddrPort{netip.MustParseAddrPort(adbLn.Addr().String())}
	pol.ADBSerial = "dev-1"
	p := NewEgressProxy(pol)
	p.maxTunnels, p.tunnelIdle = 2, idle
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socksLn.Close() })
	go func() { _ = p.ServeSOCKS5(context.Background(), socksLn) }()

	// Disallowed host command is still refused by the ADB filter.
	refused, code := socksConnect(t, socksLn.Addr().String(), adbLn.Addr().String())
	if code != 0 {
		t.Fatalf("SOCKS5 connect to ADB endpoint: reply %d, want 0", code)
	}
	if err := ADBWriteRequest(refused, []byte("host:kill")); err != nil {
		t.Fatal(err)
	}
	var st [4]byte
	if _, err := io.ReadFull(refused, st[:]); err != nil || string(st[:]) != "FAIL" {
		t.Fatalf("host:kill status = %q, %v, want FAIL", st[:], err)
	}
	_ = refused.Close()
	waitOpen(t, p, 0)

	openShell := func() net.Conn {
		t.Helper()
		c, code := socksConnect(t, socksLn.Addr().String(), adbLn.Addr().String())
		if code != 0 {
			t.Fatalf("SOCKS5 connect to ADB endpoint: reply %d, want 0", code)
		}
		if err := ADBWriteRequest(c, []byte("host:transport:dev-1")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, st[:]); err != nil || string(st[:]) != "OKAY" {
			t.Fatalf("transport status = %q, %v", st[:], err)
		}
		if err := ADBWriteRequest(c, []byte("shell:cat")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, st[:]); err != nil || string(st[:]) != "OKAY" {
			t.Fatalf("shell status = %q, %v", st[:], err)
		}
		return c
	}

	active := openShell()
	silent := openShell()
	for start := time.Now(); time.Since(start) < 3*idle; time.Sleep(idle / 8) {
		echoes(t, active, active)
	}
	if _, err := silent.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("silent filtered ADB tunnel was not closed by idle timeout: %v", err)
	}
	waitOpen(t, p, 1)
	waitOpen(t, p, 0) // active tunnel falls silent and releases its slot too
}
