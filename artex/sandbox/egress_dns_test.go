package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestEgressProxyReportsDNSFailureApartFromScopeRefusal: an in-scope name with
// no address is a 502 and a resolve_failed audit record, not a 403 deny, so an agent
// does not read "no public record" as "waiting for approval"; an out-of-scope
// name stays a 403 deny, and an unreachable upstream is a 502 error.
func TestEgressProxyReportsDNSFailureApartFromScopeRefusal(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("task-41", logFile, io.Discard)
	pol, err := NewEgressPolicy("task-41", []string{"target.test"}, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "gone.target.test":
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		case "empty.target.test":
			return nil, nil
		case "closed.target.test":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	// A closed local port for the upstream failure case.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := l.Addr().(*net.TCPAddr).Port
	l.Close()

	ep := NewEgressProxy(pol)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	go func() { _ = ep.httpServer.Serve(httpLn) }()
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() { _ = ep.ServeSOCKS5(ctx, socksLn) }()

	proxyURL, _ := url.Parse("http://" + httpLn.Addr().String())
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	status := func(u string) (int, string) {
		t.Helper()
		resp, err := cl.Get(u)
		if err != nil {
			t.Fatalf("GET %s: %v", u, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := status("http://gone.target.test/"); code != http.StatusBadGateway || !strings.Contains(body, "TARGET_RESOLVE_FAILED") {
		t.Fatalf("unresolvable in-scope host = %d %q, want 502 naming the DNS failure", code, body)
	}
	if code, _ := status("http://empty.target.test/"); code != http.StatusBadGateway {
		t.Fatalf("in-scope host without addresses = %d, want 502", code)
	}
	if code, _ := status("http://outside.example/"); code != http.StatusForbidden {
		t.Fatalf("out-of-scope host = %d, want 403", code)
	}
	if code, _ := status("http://closed.target.test:" + itoa(closedPort) + "/"); code != http.StatusBadGateway {
		t.Fatalf("unreachable upstream = %d, want 502", code)
	}

	// SOCKS5 CONNECT to the unresolvable name: reply 0x04 host unreachable.
	sc, err := net.DialTimeout("tcp", socksLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(sc, greet); err != nil {
		t.Fatal(err)
	}
	name := "gone.target.test"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(name))}, name...)
	req = append(req, 0, 80)
	_, _ = sc.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(sc, rep); err != nil || rep[1] != 0x04 {
		t.Fatalf("socks5 unresolvable reply = %x err=%v, want 0x04", rep, err)
	}

	logger.Close()
	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		var e EgressLogEntry
		if json.Unmarshal(line, &e) == nil && e.Host != "" {
			got[e.Host] = e.Decision
		}
	}
	want := map[string]string{
		"gone.target.test":   EgressDecisionResolveFailed,
		"empty.target.test":  EgressDecisionResolveFailed,
		"outside.example":    "deny",
		"closed.target.test": EgressDecisionError,
	}
	for h, d := range want {
		if got[h] != d {
			t.Errorf("audit decision for %s = %q, want %q (log: %v)", h, got[h], d, got)
		}
	}
}

func TestEgressErrorClassification(t *testing.T) {
	refusal := deniedf("x")
	if s := egressErrorStatus(refusal); s != http.StatusForbidden {
		t.Fatalf("policy refusal = %d", s)
	}
	if c := socksReplyCode(refusal); c != 0x02 {
		t.Fatalf("policy refusal socks = %x", c)
	}
	// The text alone is not a refusal: only the sentinel the policy attaches
	// counts, so a failure that merely mentions a denial is not read as one.
	lookalike := errors.New("egress denied: x")
	if s := egressErrorStatus(lookalike); s != http.StatusBadGateway {
		t.Fatalf("lookalike status = %d, want %d", s, http.StatusBadGateway)
	}
	if c := socksReplyCode(lookalike); c != 0x01 {
		t.Fatalf("lookalike socks = %x, want 0x01", c)
	}
	dns := errors.Join(errors.New("ctx"), ErrEgressDNS)
	if egressErrorStatus(dns) != http.StatusBadGateway || socksReplyCode(dns) != 0x04 {
		t.Fatal("dns failure must be 502 / 0x04")
	}
	up := errors.Join(errors.New("ctx"), ErrEgressUpstream)
	if egressErrorStatus(up) != http.StatusBadGateway {
		t.Fatal("upstream failure must be 502")
	}
	// Only a target that actually refused reads 0x05, so a SOCKS client
	// (the task-proxy nmap scan) can tell a closed port from a filtered
	// or unreachable one; an unclassified upstream failure is a general
	// failure, never a refusal (#1918).
	for _, tc := range []struct {
		name string
		err  error
		want byte
	}{
		{"refused", fmt.Errorf("egress: %w to 203.0.113.10:81: %w", ErrEgressUpstream,
			&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}), 0x05},
		{"refused text", fmt.Errorf("egress: %w: %w", ErrEgressUpstream, errors.New("connection refused")), 0x05},
		{"refused windows text", fmt.Errorf("egress: %w: %w", ErrEgressUpstream,
			errors.New("connectex: No connection could be made because the target machine actively refused it.")), 0x05},
		{"timeout", fmt.Errorf("egress: %w: %w", ErrEgressUpstream, context.DeadlineExceeded), 0x06},
		{"host unreachable", fmt.Errorf("egress: %w: %w", ErrEgressUpstream, syscall.EHOSTUNREACH), 0x04},
		{"network unreachable", fmt.Errorf("egress: %w: %w", ErrEgressUpstream, syscall.ENETUNREACH), 0x03},
		{"unclassified", up, 0x01},
	} {
		if c := socksReplyCode(tc.err); c != tc.want {
			t.Errorf("%s upstream socks = 0x%02x, want 0x%02x", tc.name, c, tc.want)
		}
	}
}

// TestEgressProxyCaptureReportsDNSFailureApartFromScopeRefusal verifies that
// when traffic capture chaining is enabled (Capture != nil), an unresolvable
// in-scope host still answers 502 with TARGET_RESOLVE_FAILED and logs
// resolve_failed on both plain HTTP and HTTPS CONNECT paths, while an
// out-of-scope host stays 403 deny and neither reaches the recording proxy.
func TestEgressProxyCaptureReportsDNSFailureApartFromScopeRefusal(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	client, rec, _ := captureChain(t, pol)

	proxyURL, err := client.Transport.(*http.Transport).Proxy(&http.Request{
		URL: &url.URL{Scheme: "http", Host: "allowed.example"},
	})
	if err != nil || proxyURL == nil {
		t.Fatalf("resolve test proxy URL: %v", err)
	}
	leg1Addr := proxyURL.Host

	// Plain HTTP through the capture-chained proxy: unresolvable in-scope host -> 502.
	resp, err := client.Get("http://gone.allowed.example/")
	if err != nil {
		t.Fatalf("GET unresolvable in-scope host: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "TARGET_RESOLVE_FAILED") {
		t.Fatalf("capture plain HTTP unresolvable in-scope host = %d %q, want 502 with TARGET_RESOLVE_FAILED", resp.StatusCode, body)
	}

	// Plain HTTP through the capture-chained proxy: out-of-scope host -> 403.
	resp, err = client.Get("http://evil.example/")
	if err != nil {
		t.Fatalf("GET out-of-scope host: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("capture plain HTTP out-of-scope host = %d, want 403", resp.StatusCode)
	}

	sendConnect := func(target string) (int, string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", leg1Addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial leg1 for CONNECT %s: %v", target, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
			t.Fatalf("write CONNECT %s: %v", target, err)
		}
		r, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("read CONNECT %s response: %v", target, err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b)
	}

	// HTTPS CONNECT through the capture-chained proxy: unresolvable in-scope host -> 502.
	if code, body := sendConnect("gone.allowed.example:443"); code != http.StatusBadGateway || !strings.Contains(body, "TARGET_RESOLVE_FAILED") {
		t.Fatalf("capture CONNECT unresolvable in-scope host = %d %q, want 502 with TARGET_RESOLVE_FAILED", code, body)
	}
	// HTTPS CONNECT through the capture-chained proxy: out-of-scope host -> 403.
	if code, _ := sendConnect("evil.example:443"); code != http.StatusForbidden {
		t.Fatalf("capture CONNECT out-of-scope host = %d, want 403", code)
	}

	if seen, _ := rec.requests(); len(seen) != 0 {
		t.Fatalf("recording proxy saw requests for failed/denied hosts: %q", seen)
	}

	got := map[string]string{}
	for _, e := range auditEntries(t, logFile) {
		if strings.HasPrefix(e.Protocol, "capture-") {
			t.Fatalf("unexpected direct-leg audit entry %+v", e)
		}
		got[e.Host+"|"+e.Protocol] = e.Decision
	}
	want := map[string]string{
		"gone.allowed.example|http":          EgressDecisionResolveFailed,
		"gone.allowed.example|https-connect": EgressDecisionResolveFailed,
		"evil.example|http":                  "deny",
		"evil.example|https-connect":         "deny",
	}
	for k, wantDecision := range want {
		if got[k] != wantDecision {
			t.Errorf("audit decision for %s = %q, want %q (all: %v)", k, got[k], wantDecision, got)
		}
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
