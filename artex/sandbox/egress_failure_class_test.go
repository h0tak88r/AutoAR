package sandbox

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The proxy tells the client why a connection did not happen. Only a refusal of
// the destination may read as "not allowed by ruleset" (HTTP 403, SOCKS5 0x02);
// a failure to reach a decision, or to connect, is 502 and 0x01, because the
// nmap scanner reports 0x02 as "proxy-denied" and an operator reads that as a
// scope decision the policy never made.

func egressCheckError(pol *EgressPolicy, host string, port int) error {
	_, err := pol.Check(context.Background(), host, port, "https")
	return err
}

// TestEveryPolicyRefusalIsClassifiedAsADenial walks the refusal paths of the
// policy: each must carry ErrEgressDenied, so the client reads a denial and not
// a proxy failure.
func TestEveryPolicyRefusalIsClassifiedAsADenial(t *testing.T) {
	pol, err := NewEgressPolicy("task-class", []string{"in.example"}, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "private.in.example" {
			return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	cases := []struct {
		name string
		host string
		port int
	}{
		{"empty host", "", 443},
		{"invalid port", "in.example", 0},
		{"port out of range", "in.example", 70000},
		{"literal address out of scope", "198.51.100.7", 443},
		{"domain out of scope", "out.example", 443},
		{"in-scope name resolving only to a private address", "private.in.example", 443},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := egressCheckError(pol, tc.host, tc.port)
			if err == nil {
				t.Fatalf("Check(%q, %d) returned no error", tc.host, tc.port)
			}
			if !errors.Is(err, ErrEgressDenied) {
				t.Fatalf("error %q does not carry ErrEgressDenied", err)
			}
			if got := egressErrorStatus(err); got != http.StatusForbidden {
				t.Errorf("HTTP status = %d, want %d", got, http.StatusForbidden)
			}
			if got := socksReplyCode(err); got != 0x02 {
				t.Errorf("SOCKS5 reply = %#x, want 0x02", got)
			}
		})
	}
}

// TestEgressInternalFailureIsNotReportedAsADenial is the other half: a policy
// that could not be loaded, or a failure that is not a dial result, must not
// reach the client as a refusal of the target.
func TestEgressInternalFailureIsNotReportedAsADenial(t *testing.T) {
	pol := &EgressPolicy{Reload: func(context.Context) (*EgressPolicy, error) {
		return nil, errors.New("policy store unavailable")
	}}
	_, err := pol.Check(context.Background(), "example.test", 443, "https")
	if err == nil {
		t.Fatal("Check returned no error for a policy that could not be loaded")
	}
	if errors.Is(err, ErrEgressDenied) {
		t.Errorf("a policy that could not be loaded is reported as a refusal: %q", err)
	}
	if got := egressErrorStatus(err); got != http.StatusBadGateway {
		t.Errorf("HTTP status = %d, want %d", got, http.StatusBadGateway)
	}
	if got := socksReplyCode(err); got != 0x01 {
		t.Errorf("SOCKS5 reply = %#x, want 0x01 general failure", got)
	}

	// A refresh that answers with no policy at all is the same failure, and it
	// must not read as a refusal either.
	empty := &EgressPolicy{Reload: func(context.Context) (*EgressPolicy, error) { return nil, nil }}
	if _, err := empty.Check(context.Background(), "example.test", 443, "https"); err == nil {
		t.Fatal("Check accepted a refresh that returned no policy")
	} else if errors.Is(err, ErrEgressDenied) || egressErrorStatus(err) != http.StatusBadGateway || socksReplyCode(err) != 0x01 {
		t.Errorf("a refresh with no policy is reported as a refusal: %q", err)
	}

	// An unclassified failure is not a refusal either.
	if got := egressErrorStatus(errors.New("dialer closed")); got != http.StatusBadGateway {
		t.Errorf("unclassified failure status = %d, want %d", got, http.StatusBadGateway)
	}
	if got := socksReplyCode(errors.New("dialer closed")); got != 0x01 {
		t.Errorf("unclassified failure reply = %#x, want 0x01", got)
	}
}

// TestEgressDNSKeepsItsOwnAnswer pins that the resolve failure keeps the answer
// it had: 502 over HTTP and 0x04 host-unreachable over SOCKS5, in neither of the
// two buckets above.
func TestEgressDNSKeepsItsOwnAnswer(t *testing.T) {
	err := errors.Join(errors.New("no such host"), ErrEgressDNS)
	if errors.Is(err, ErrEgressDenied) {
		t.Fatal("a resolve failure carries ErrEgressDenied")
	}
	if got := egressErrorStatus(err); got != http.StatusBadGateway {
		t.Errorf("HTTP status = %d, want %d", got, http.StatusBadGateway)
	}
	if got := socksReplyCode(err); got != 0x04 {
		t.Errorf("SOCKS5 reply = %#x, want 0x04", got)
	}
}

// TestProxyHandlersReportAReloadFailureAsAFailure walks the two client-visible
// paths. A policy that could not be loaded decided nothing about the target, so
// CONNECT must answer 502 and SOCKS5 0x01 general failure; answering 403 or 0x02
// tells the client the destination is out of scope.
func TestProxyHandlersReportAReloadFailureAsAFailure(t *testing.T) {
	pol, err := NewEgressPolicy("task-reload", []string{"example.test"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Reload = func(context.Context) (*EgressPolicy, error) {
		return nil, errors.New("policy store unavailable")
	}
	ep := NewEgressProxy(pol)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	go func() { _ = ep.httpServer.Serve(httpLn) }()

	conn, err := net.DialTimeout("tcp", httpLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "502") {
		t.Fatalf("CONNECT after a failed reload = %q, want 502", strings.TrimSpace(line))
	}

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() { _ = ep.ServeSOCKS5(ctx, socksLn) }()

	sc, err := net.DialTimeout("tcp", socksLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	if _, err := sc.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(sc, greet); err != nil {
		t.Fatal(err)
	}
	name := "example.test"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(name))}, name...)
	req = append(req, 0, 80)
	if _, err := sc.Write(req); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(sc, rep); err != nil {
		t.Fatal(err)
	}
	if rep[1] != 0x01 {
		t.Fatalf("SOCKS5 after a failed reload = %#x, want 0x01 general failure", rep[1])
	}
}

// TestDeniedfKeepsTheWrappedError pins that a refusal built around a wrapped
// error still renders that error and keeps it in the chain: fmt.Sprintf would
// print a %!w(...) diagnostic and drop the *url.Error behind it.
func TestDeniedfKeepsTheWrappedError(t *testing.T) {
	inner := &url.Error{Op: "parse", URL: "https://example.test/%zz", Err: errors.New("invalid URL escape")}
	err := deniedf("invalid URL %q: %w", "https://example.test/%zz", inner)
	if strings.Contains(err.Error(), "%!w") {
		t.Errorf("refusal message holds a formatting diagnostic: %q", err)
	}
	var parsed *url.Error
	if !errors.As(err, &parsed) {
		t.Errorf("the wrapped error is not in the chain: %q", err)
	}
	if !errors.Is(err, ErrEgressDenied) {
		t.Errorf("a refusal must carry ErrEgressDenied: %q", err)
	}
}
