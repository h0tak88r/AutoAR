package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEgressPolicyPortScopeParsingAndValidation(t *testing.T) {
	t.Parallel()

	pol, err := NewEgressPolicy("t-parse",
		[]string{"example.com:8443", "*.sub.example.org:9443", "=api.example.com:8443", "anyport.example.net"},
		[]string{"10.0.0.2:19321", "10.0.0.2/32:19322", "10.0.0.0/24:8080", "[2001:db8::1]:8443", "[2001:db8::2]/128:8444", "[2001:db8:1::/48]:9000", "2001:db8:2::/48:9001", "198.51.100.0/24"},
		nil,
	)
	if err != nil {
		t.Fatalf("NewEgressPolicy valid port-scoped entries failed: %v", err)
	}
	// Port-restricted entries must NOT leak into the portless allowlists
	// (egress-guard export relies on pol.Domains / pol.CIDRs containing only portless grants).
	if len(pol.Domains) != 1 || pol.Domains[0] != "anyport.example.net" {
		t.Fatalf("pol.Domains = %v, want [anyport.example.net]", pol.Domains)
	}
	if len(pol.CIDRs) != 1 || pol.CIDRs[0].String() != "198.51.100.0/24" {
		t.Fatalf("pol.CIDRs = %v, want [198.51.100.0/24]", pol.CIDRs)
	}

	// Invalid domain ports must fail closed.
	for _, badDom := range []string{
		"example.com:0",
		"example.com:65536",
		"example.com:-1",
		"example.com:abc",
		"example.com:",
		"example.com:80:443",
		"=api.example.com:0",
		"=api.example.com:65536",
		"=*.api.example.com:8443",
		":8443",
	} {
		if _, err := NewEgressPolicy("t-bad-dom", []string{badDom}, nil, nil); err == nil {
			t.Errorf("NewEgressPolicy accepted invalid domain %q, want error", badDom)
		}
	}

	// Invalid CIDR/IP ports must fail closed.
	for _, badCIDR := range []string{
		"10.0.0.2:0",
		"10.0.0.2:65536",
		"10.0.0.2:-1",
		"10.0.0.2:abc",
		"10.0.0.2:",
		"10.0.0.2/32:0",
		"10.0.0.2/32:65536",
		"10.0.0.0/24:abc",
		"[2001:db8::1]:0",
		"[2001:db8::1]:65536",
		"[2001:db8::1]/128:0",
		"[2001:db8::1]/128:abc",
		"[2001:db8::/32]:0",
		"2001:db8::/32:65536",
	} {
		if _, err := NewEgressPolicy("t-bad-cidr", nil, []string{badCIDR}, nil); err == nil {
			t.Errorf("NewEgressPolicy accepted invalid CIDR %q, want error", badCIDR)
		}
	}
}

func TestEgressPolicyPortEnforcementCheckAndPinned(t *testing.T) {
	t.Parallel()

	t.Run("ipv4 single host port restriction and union", func(t *testing.T) {
		pol, err := NewEgressPolicy("t-ip", nil, []string{"10.0.0.2/32:19321", "10.0.0.2/32:19322"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, port := range []int{19321, 19322} {
			if _, err := pol.Check(context.Background(), "10.0.0.2", port, "https-connect"); err != nil {
				t.Errorf("Check(10.0.0.2, %d) = %v, want allow", port, err)
			}
			if _, err := pol.CheckPinned(context.Background(), "10.0.0.2", port, netip.MustParseAddr("10.0.0.2"), "https-connect"); err != nil {
				t.Errorf("CheckPinned(10.0.0.2, %d) = %v, want allow", port, err)
			}
		}
		for _, deniedPort := range []int{18431, 80, 443, 22} {
			_, err := pol.Check(context.Background(), "10.0.0.2", deniedPort, "https-connect")
			if !errors.Is(err, ErrEgressDenied) {
				t.Fatalf("Check(10.0.0.2, %d) = %v, want ErrEgressDenied", deniedPort, err)
			}
			if got := EgressDenyDecision(err); got != EgressDecisionDenyPort {
				t.Errorf("Check(10.0.0.2, %d) decision = %q, want %q (err=%v)", deniedPort, got, EgressDecisionDenyPort, err)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("%d", deniedPort)) {
				t.Errorf("error %q should mention denied port %d", err.Error(), deniedPort)
			}
			_, perr := pol.CheckPinned(context.Background(), "10.0.0.2", deniedPort, netip.MustParseAddr("10.0.0.2"), "https-connect")
			if !errors.Is(perr, ErrEgressDenied) || EgressDenyDecision(perr) != EgressDecisionDenyPort {
				t.Errorf("CheckPinned(10.0.0.2, %d) = %v (decision=%q), want deny_port", deniedPort, perr, EgressDenyDecision(perr))
			}
		}
		// Unrelated IP on allowed port is a regular scope deny, not deny_port.
		_, err = pol.Check(context.Background(), "10.0.0.3", 19321, "https-connect")
		if !errors.Is(err, ErrEgressDenied) || EgressDenyDecision(err) != "deny" {
			t.Errorf("Check(10.0.0.3, 19321) = %v (decision=%q), want deny", err, EgressDenyDecision(err))
		}
	})

	t.Run("ipv6 and cidr port restriction", func(t *testing.T) {
		pol, err := NewEgressPolicy("t-v6", nil, []string{"[2001:db8::1]/128:8443", "10.10.0.0/24:8080"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pol.Check(context.Background(), "2001:db8::1", 8443, "https-connect"); err != nil {
			t.Fatalf("Check([2001:db8::1], 8443) = %v, want allow", err)
		}
		if _, err := pol.Check(context.Background(), "2001:db8::1", 443, "https-connect"); !errors.Is(err, ErrEgressDenied) || EgressDenyDecision(err) != EgressDecisionDenyPort {
			t.Fatalf("Check([2001:db8::1], 443) = %v, want deny_port", err)
		}
		if _, err := pol.Check(context.Background(), "10.10.0.42", 8080, "https-connect"); err != nil {
			t.Fatalf("Check(10.10.0.42, 8080) = %v, want allow", err)
		}
		if _, err := pol.Check(context.Background(), "10.10.0.42", 80, "https-connect"); !errors.Is(err, ErrEgressDenied) || EgressDenyDecision(err) != EgressDecisionDenyPort {
			t.Fatalf("Check(10.10.0.42, 80) = %v, want deny_port", err)
		}
	})

	t.Run("exact_host and suffix domain port restriction", func(t *testing.T) {
		pol, err := NewEgressPolicy("t-dom", []string{"=api.example.com:8443", "example.org:9443"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		pol.Resolver = func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}

		// Exact host on 8443 allowed; 443/80 denied with deny_port; child subdomain denied.
		if _, err := pol.Check(context.Background(), "api.example.com", 8443, "https-connect"); err != nil {
			t.Fatalf("Check(api.example.com, 8443) = %v, want allow", err)
		}
		for _, badPort := range []int{443, 80} {
			if _, err := pol.Check(context.Background(), "api.example.com", badPort, "https-connect"); !errors.Is(err, ErrEgressDenied) || EgressDenyDecision(err) != EgressDecisionDenyPort {
				t.Errorf("Check(api.example.com, %d) = %v (decision=%q), want deny_port", badPort, err, EgressDenyDecision(err))
			}
		}
		if _, err := pol.Check(context.Background(), "sub.api.example.com", 8443, "https-connect"); !errors.Is(err, ErrEgressDenied) || EgressDenyDecision(err) != "deny" {
			t.Errorf("Check(sub.api.example.com, 8443) = %v, want deny", err)
		}

		// Suffix domain on 9443 allowed for apex and subdomain; 443 denied with deny_port.
		for _, host := range []string{"example.org", "a.b.example.org"} {
			if _, err := pol.Check(context.Background(), host, 9443, "https-connect"); err != nil {
				t.Errorf("Check(%s, 9443) = %v, want allow", host, err)
			}
			if _, err := pol.Check(context.Background(), host, 443, "https-connect"); !errors.Is(err, ErrEgressDenied) || EgressDenyDecision(err) != EgressDecisionDenyPort {
				t.Errorf("Check(%s, 443) = %v (decision=%q), want deny_port", host, err, EgressDenyDecision(err))
			}
		}

		// CheckURL enforces default scheme ports (80/443) vs explicit :port.
		if err := pol.CheckURL(context.Background(), "https://api.example.com:8443/v1"); err != nil {
			t.Errorf("CheckURL(https://api.example.com:8443/v1) = %v, want allow", err)
		}
		if err := pol.CheckURL(context.Background(), "https://api.example.com/v1"); !errors.Is(err, ErrEgressDenied) || EgressDenyDecision(err) != EgressDecisionDenyPort {
			t.Errorf("CheckURL(https://api.example.com/v1) = %v, want deny_port", err)
		}
		if err := pol.CheckURL(context.Background(), "http://example.org/v1"); !errors.Is(err, ErrEgressDenied) || EgressDenyDecision(err) != EgressDecisionDenyPort {
			t.Errorf("CheckURL(http://example.org/v1) = %v, want deny_port", err)
		}
	})

	t.Run("domain resolving to private IP enforces CIDR port restriction", func(t *testing.T) {
		// Domain allows all ports, but the resolved private IP is ONLY permitted on port 19321.
		pol, err := NewEgressPolicy("t-priv-dom", []string{"app.internal"}, []string{"10.0.0.2/32:19321"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		pol.Resolver = func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil
		}
		if _, err := pol.Check(context.Background(), "app.internal", 19321, "https-connect"); err != nil {
			t.Fatalf("Check(app.internal, 19321) = %v, want allow", err)
		}
		if _, err := pol.Check(context.Background(), "app.internal", 18431, "https-connect"); !errors.Is(err, ErrEgressDenied) || EgressDenyDecision(err) != EgressDecisionDenyPort {
			t.Fatalf("Check(app.internal, 18431) = %v (decision=%q), want deny_port", err, EgressDenyDecision(err))
		}
	})

	t.Run("portless union and deny rules override", func(t *testing.T) {
		pol, err := NewEgressPolicy("t-union", nil, []string{"10.0.0.2/32:19321", "10.0.0.0/24"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pol.Check(context.Background(), "10.0.0.2", 18431, "https-connect"); err != nil {
			t.Fatalf("portless covering CIDR should allow port 18431, got %v", err)
		}

		// Deny rule must still override port-specific allowlist.
		polDenied, err := NewEgressPolicy("t-deny",
			[]string{"=api.example.com:8443"},
			[]string{"10.0.0.2/32:19321"},
			nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := polDenied.SetDeny([]DenyRule{
			{Kind: "exact_ip", Pattern: "10.0.0.2"},
			{Kind: "exact_domain", Pattern: "api.example.com"},
		}); err != nil {
			t.Fatal(err)
		}
		polDenied.Resolver = func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		if _, err := polDenied.Check(context.Background(), "10.0.0.2", 19321, "https-connect"); !errors.Is(err, ErrEgressDenied) {
			t.Fatalf("deny rule did not block 10.0.0.2:19321: %v", err)
		}
		if _, err := polDenied.Check(context.Background(), "api.example.com", 8443, "https-connect"); !errors.Is(err, ErrEgressDenied) {
			t.Fatalf("deny rule did not block api.example.com:8443: %v", err)
		}
	})
}

func TestEgressProxyHTTPAndSOCKS5PortEnforcement(t *testing.T) {
	t.Parallel()

	auditPath := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("t-proxy-port", auditPath, io.Discard)
	t.Cleanup(func() { logger.Close() })

	pol, err := NewEgressPolicy("t-proxy-port", nil, []string{"10.0.0.2/32:19321"}, logger)
	if err != nil {
		t.Fatal(err)
	}

	var dialedMu sync.Mutex
	var dialedAddrs []string
	pol.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialedMu.Lock()
		dialedAddrs = append(dialedAddrs, addr)
		dialedMu.Unlock()
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			buf := make([]byte, 256)
			n, err := server.Read(buf)
			if err != nil {
				return
			}
			if bytes.HasPrefix(buf[:n], []byte("GET ")) {
				_, _ = server.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"))
				return
			}
			_, _ = server.Write([]byte("ECHO:" + string(buf[:n])))
		}()
		return client, nil
	}

	proxy := NewEgressProxy(pol)
	httpSrv := httptest.NewServer(proxy)
	t.Cleanup(httpSrv.Close)

	// 1. Plain HTTP via proxy: 19321 allowed, 18431 denied (403).
	proxyURL, _ := url.Parse(httpSrv.URL)
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	respOK, err := hc.Get("http://10.0.0.2:19321/ok")
	if err != nil {
		t.Fatalf("HTTP GET allowed port failed: %v", err)
	}
	bodyOK, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || string(bodyOK) != "OK" {
		t.Fatalf("HTTP GET allowed port = %d %q, want 200 OK", respOK.StatusCode, string(bodyOK))
	}

	respDeny, err := hc.Get("http://10.0.0.2:18431/nope")
	if err != nil {
		t.Fatalf("HTTP GET denied port error: %v", err)
	}
	_ = respDeny.Body.Close()
	if respDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("HTTP GET denied port = %d, want 403", respDeny.StatusCode)
	}

	// 2. HTTP CONNECT via proxy: 19321 succeeds and relays, 18431 gets 403.
	rawConnect := func(target string) (int, net.Conn) {
		c, err := net.DialTimeout("tcp", httpSrv.Listener.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatalf("dial HTTP proxy: %v", err)
		}
		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = c.Close()
			t.Fatalf("read CONNECT response for %s: %v", target, err)
		}
		return resp.StatusCode, c
	}
	codeOK, connOK := rawConnect("10.0.0.2:19321")
	if codeOK != http.StatusOK {
		_ = connOK.Close()
		t.Fatalf("CONNECT 10.0.0.2:19321 = %d, want 200", codeOK)
	}
	_, _ = connOK.Write([]byte("PING"))
	reply := make([]byte, 16)
	n, _ := connOK.Read(reply)
	_ = connOK.Close()
	if string(reply[:n]) != "ECHO:PING" {
		t.Fatalf("CONNECT relay got %q, want ECHO:PING", string(reply[:n]))
	}
	codeDeny, connDeny := rawConnect("10.0.0.2:18431")
	_ = connDeny.Close()
	if codeDeny != http.StatusForbidden {
		t.Fatalf("CONNECT 10.0.0.2:18431 = %d, want 403", codeDeny)
	}

	// 3. SOCKS5 via proxy: 19321 replies 0x00 and relays, 18431 replies 0x02 (not allowed by ruleset).
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksCtx, socksCancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		socksCancel()
		_ = socksLn.Close()
	})
	go func() { _ = proxy.ServeSOCKS5(socksCtx, socksLn) }()

	socksDial := func(ip [4]byte, port uint16) (byte, net.Conn) {
		c, err := net.DialTimeout("tcp", socksLn.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatalf("dial SOCKS5: %v", err)
		}
		// Greeting: VER=5, NMETHODS=1, NO AUTH(0)
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		greet := make([]byte, 2)
		if _, err := io.ReadFull(c, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
			_ = c.Close()
			t.Fatalf("SOCKS5 greeting failed: %v %x", err, greet)
		}
		// Request: VER=5, CMD=CONNECT(1), RSV=0, ATYP=IPv4(1), IP(4), PORT(2)
		req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], 0, 0}
		binary.BigEndian.PutUint16(req[8:10], port)
		_, _ = c.Write(req)
		hdr := make([]byte, 10)
		if _, err := io.ReadFull(c, hdr); err != nil {
			_ = c.Close()
			t.Fatalf("SOCKS5 reply failed: %v", err)
		}
		return hdr[1], c
	}

	repOK, scOK := socksDial([4]byte{10, 0, 0, 2}, 19321)
	if repOK != 0x00 {
		_ = scOK.Close()
		t.Fatalf("SOCKS5 10.0.0.2:19321 reply = 0x%02x, want 0x00", repOK)
	}
	_, _ = scOK.Write([]byte("SOCKS"))
	sbuf := make([]byte, 16)
	sn, _ := scOK.Read(sbuf)
	_ = scOK.Close()
	if string(sbuf[:sn]) != "ECHO:SOCKS" {
		t.Fatalf("SOCKS5 relay got %q, want ECHO:SOCKS", string(sbuf[:sn]))
	}

	repDeny, scDeny := socksDial([4]byte{10, 0, 0, 2}, 18431)
	_ = scDeny.Close()
	if repDeny != 0x02 {
		t.Fatalf("SOCKS5 10.0.0.2:18431 reply = 0x%02x, want 0x02 (not allowed)", repDeny)
	}

	// Verify target dialer was NEVER called for 18431.
	dialedMu.Lock()
	for _, a := range dialedAddrs {
		if strings.HasSuffix(a, ":18431") {
			t.Errorf("dialer unexpectedly called for denied port: %s", a)
		}
	}
	dialedMu.Unlock()

	// Verify egress.jsonl logged deny_port for http, https-connect, and socks5!
	entries := readAuditEntries(t, auditPath)
	denyProtos := map[string]bool{}
	for _, e := range entries {
		if e.Port == 18431 && e.Decision == EgressDecisionDenyPort {
			denyProtos[e.Protocol] = true
		}
	}
	for _, proto := range []string{"http", "https-connect", "socks5"} {
		if !denyProtos[proto] {
			t.Errorf("missing deny_port audit entry for protocol %q; entries=%+v", proto, entries)
		}
	}
}

func TestPanelDialProxyPortEnforcement(t *testing.T) {
	t.Parallel()

	auditPath := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("t-panel-port", auditPath, io.Discard)
	t.Cleanup(func() { logger.Close() })

	pol, err := NewEgressPolicy("t-panel-port", []string{"=api.example.com:8443"}, []string{"10.0.0.2/32:19321"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "api.example.com" {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return nil, errors.New("unexpected lookup")
	}

	var deniedDials atomic.Int32
	pol.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":18431") || strings.HasSuffix(addr, ":443") {
			deniedDials.Add(1)
			return nil, errors.New("must not dial denied port")
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			buf := make([]byte, 64)
			n, err := server.Read(buf)
			if err != nil {
				return
			}
			_, _ = server.Write([]byte("PANEL:" + string(buf[:n])))
		}()
		return client, nil
	}

	token := strings.Repeat("abcdef0123456789", 4)
	ep, err := NewPanelDialProxy(pol, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(ep)
	t.Cleanup(srv.Close)
	proxyAddr := srv.Listener.Addr().String()

	// 10.0.0.2:19321 allowed via panel-dial (:3130).
	conn, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", "10.0.0.2:19321")
	if err != nil {
		t.Fatalf("DialPanelProxy(10.0.0.2:19321) = %v, want allow", err)
	}
	_, _ = conn.Write([]byte("RAW"))
	buf := make([]byte, 32)
	n, _ := conn.Read(buf)
	_ = conn.Close()
	if string(buf[:n]) != "PANEL:RAW" {
		t.Fatalf("panel-dial relay got %q, want PANEL:RAW", string(buf[:n]))
	}

	// 10.0.0.2:18431 refused with ErrEgressDenied.
	if c, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", "10.0.0.2:18431"); err == nil {
		_ = c.Close()
		t.Fatal("DialPanelProxy(10.0.0.2:18431) succeeded, want ErrEgressDenied")
	} else if !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("DialPanelProxy(10.0.0.2:18431) err = %v, want ErrEgressDenied", err)
	}

	// =api.example.com:8443 allowed via DialPanelProxyPinned, :443 refused.
	conn2, err := DialPanelProxyPinned(context.Background(), proxyAddr, token, "webfetch", "api.example.com:8443", "93.184.216.34")
	if err != nil {
		t.Fatalf("DialPanelProxyPinned(api.example.com:8443) = %v, want allow", err)
	}
	_ = conn2.Close()
	if c, err := DialPanelProxyPinned(context.Background(), proxyAddr, token, "webfetch", "api.example.com:443", "93.184.216.34"); err == nil {
		_ = c.Close()
		t.Fatal("DialPanelProxyPinned(api.example.com:443) succeeded, want ErrEgressDenied")
	} else if !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("DialPanelProxyPinned(api.example.com:443) err = %v, want ErrEgressDenied", err)
	}

	if deniedDials.Load() != 0 {
		t.Fatalf("target dialer called %d times for denied ports", deniedDials.Load())
	}

	entries := readAuditEntries(t, auditPath)
	var sawRawHTTPDenyPort, sawWebFetchDenyPort bool
	for _, e := range entries {
		if e.Protocol == "panel-rawhttp" && e.Port == 18431 && e.Decision == EgressDecisionDenyPort {
			sawRawHTTPDenyPort = true
		}
		if e.Protocol == "panel-webfetch" && e.Port == 443 && e.Decision == EgressDecisionDenyPort {
			sawWebFetchDenyPort = true
		}
	}
	if !sawRawHTTPDenyPort || !sawWebFetchDenyPort {
		t.Fatalf("expected panel deny_port audit entries (rawhttp=%v webfetch=%v); entries=%+v", sawRawHTTPDenyPort, sawWebFetchDenyPort, entries)
	}
}

func TestPortScopeFingerprintAndKubePrefixesAndHelmCEL(t *testing.T) {
	t.Parallel()

	// 1. Changing scope port changes scopeFingerprint so artex-egress-<id> reconciles.
	fp19321 := scopeFingerprint(nil, []string{"10.0.0.2/32:19321"}, nil)
	fp19322 := scopeFingerprint(nil, []string{"10.0.0.2/32:19322"}, nil)
	fpAll := scopeFingerprint(nil, []string{"10.0.0.2/32"}, nil)
	if fp19321 == fp19322 || fp19321 == fpAll || fp19322 == fpAll {
		t.Fatalf("scopeFingerprint did not distinguish ports: 19321=%s 19322=%s all=%s", fp19321, fp19322, fpAll)
	}
	fpDom8443 := scopeFingerprint([]string{"=api.example.com:8443"}, nil, nil)
	fpDom443 := scopeFingerprint([]string{"=api.example.com:443"}, nil, nil)
	fpDomAll := scopeFingerprint([]string{"=api.example.com"}, nil, nil)
	if fpDom8443 == fpDom443 || fpDom8443 == fpDomAll {
		t.Fatalf("scopeFingerprint did not distinguish domain ports: 8443=%s 443=%s all=%s", fpDom8443, fpDom443, fpDomAll)
	}

	// 2. Kube scopePrefixes parses port-scoped CIDRs and deduplicates identical networks.
	pfxs := scopePrefixes([]string{"10.0.0.2/32:19321", "10.0.0.2/32:19322", "[2001:db8::1]/128:8443", "10.0.0.0/24:8080"})
	if len(pfxs) != 3 {
		t.Fatalf("scopePrefixes = %v, want 3 deduplicated prefixes", pfxs)
	}

	// 3. Verify Helm admission CEL regexes accept port-scoped domain and CIDR wire spellings.
	admissionPath := filepath.Join("..", "deploy", "helm", "artex", "templates", "admission.yaml")
	raw, err := os.ReadFile(admissionPath)
	if err != nil {
		t.Fatalf("read admission.yaml: %v", err)
	}
	text := string(raw)
	domRE := regexp.MustCompile(`^[\p{L}\p{N}_.*,=:-]*$`)
	cidrRE := regexp.MustCompile(`^[0-9a-f.:/,\[\]]*$`)
	if !strings.Contains(text, `r'^[\\p{L}\\p{N}_.*,=:-]*$'`) {
		t.Fatalf("admission.yaml missing port-aware ARTEX_SCOPE_DOMAINS CEL pattern")
	}
	if !strings.Contains(text, `r'^[0-9a-f.:/,\\[\\]]*$'`) {
		t.Fatalf("admission.yaml missing port-aware ARTEX_SCOPE_CIDRS CEL pattern")
	}
	for _, sample := range []string{"example.com:8443,=api.example.com:8443,*.sub.example.org:9443", "bücher.example:8443"} {
		if !domRE.MatchString(sample) {
			t.Errorf("Helm domain CEL regex rejected valid sample %q", sample)
		}
	}
	for _, sample := range []string{"10.0.0.2/32:19321,[2001:db8::1]/128:8443,10.0.0.0/24:8080"} {
		if !cidrRE.MatchString(sample) {
			t.Errorf("Helm CIDR CEL regex rejected valid sample %q", sample)
		}
	}
}
