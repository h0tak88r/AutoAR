package server

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

func TestFingerprintTransportUsesConfiguredProxy(t *testing.T) {
	t.Parallel()
	t.Run("global proxy without capture", func(t *testing.T) {
		m := &Manager{globalProxy: "http://global-proxy.example:3128"}
		tr := (&Server{m: m}).fingerprintTransport("42", nil)
		if tr.Proxy != nil || tr.DialContext == nil {
			t.Fatalf("capture-off global proxy transport = %+v, want pinned tunnel dialer without net/http proxy resolution", tr)
		}
		if _, err := tr.DialContext(context.Background(), "tcp", "target.example:80"); err == nil || !strings.Contains(err.Error(), intercept.TargetGateUnavailable) {
			t.Fatalf("capture-off global proxy dial without target scope = %v, want refusal", err)
		}
	})

	t.Run("recording proxy while capture is on", func(t *testing.T) {
		recorder, err := traffic.Open(t.TempDir(), "127.0.0.1:43188")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = recorder.Close() })
		if err := recorder.SetUpstreamProxy("http://global-proxy.example:3128"); err != nil {
			t.Fatal(err)
		}

		m := &Manager{traffic: recorder, trafficOn: true, globalProxy: "http://global-proxy.example:3128"}
		tr := (&Server{m: m}).fingerprintTransport("42", nil)
		assertFingerprintProxy(t, tr, recorder.ProxyAddr())
	})

	t.Run("recording proxy selected by localhost name", func(t *testing.T) {
		recorder, err := traffic.Open(t.TempDir(), "localhost:43189")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = recorder.Close() })

		tr := (&Server{m: &Manager{traffic: recorder, trafficOn: true}}).fingerprintTransport("42", nil)
		assertFingerprintProxy(t, tr, recorder.ProxyAddr())
	})
}

func TestFingerprintTransportReturnsPinnedUpstreamDialError(t *testing.T) {
	addr := recordingProxyTestAddr(t)
	recorder, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recorder.Close() })
	started := make(chan error, 1)
	go func() { started <- recorder.Start() }()
	waitUntil(t, "local recording proxy", func() bool {
		select {
		case err := <-started:
			t.Fatalf("recording proxy exited: %v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	})

	tr := (&Server{m: &Manager{traffic: recorder, trafficOn: true}}).fingerprintTransport("42", nil)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://target.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
		t.Fatalf("pinned upstream refusal: status=%d err=%v, want no response", resp.StatusCode, err)
	}
	if err == nil || !strings.Contains(err.Error(), intercept.TargetGateUnavailable) {
		t.Fatalf("pinned upstream refusal: resp=%v err=%v, want the dial error", resp, err)
	}
}

func TestFingerprintTransportReturnsTLSVerificationErrorRegardlessOfStatus(t *testing.T) {
	t.Parallel()
	wantErr := errors.New("certificate verification failed")
	base := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		state, _ := ctx.Value(fingerprintUpstreamErrorKey{}).(*fingerprintUpstreamError)
		if state == nil {
			return nil, errors.New("missing fingerprint error state")
		}
		state.recordTLSVerification(wantErr)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_, _ = http.ReadRequest(bufio.NewReader(server))
			_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}()
		return client, nil
	}}
	tr := &fingerprintProxyTransport{Transport: base}
	t.Cleanup(tr.CloseIdleConnections)
	req, err := http.NewRequest(http.MethodGet, "http://target.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
		t.Fatalf("TLS verification failure returned status %d", resp.StatusCode)
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("RoundTrip error = %v, want certificate verification failure", err)
	}
}

func TestFingerprintUpstreamErrorKeepsPinnedDialFailure(t *testing.T) {
	t.Parallel()
	state := &fingerprintUpstreamError{}
	want := errors.New("pinned target refusal")
	state.record(want)
	state.record(errors.New("Forbidden"))
	got, _ := state.load()
	if !errors.Is(got, want) {
		t.Fatalf("recorded error = %v, want first pinned dial error", got)
	}
}

func TestFingerprintTransportKeepsOriginBadGatewayResponse(t *testing.T) {
	t.Parallel()
	base := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_, _ = http.ReadRequest(bufio.NewReader(server))
			_, _ = io.WriteString(server, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 6\r\n\r\norigin")
		}()
		return client, nil
	}}
	tr := &fingerprintProxyTransport{Transport: base}
	t.Cleanup(tr.CloseIdleConnections)
	req, err := http.NewRequest(http.MethodGet, "http://target.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("actual origin 502 became transport error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("origin status = %d, want 502", resp.StatusCode)
	}
}

func TestFingerprintDoesNotUseRecorderWithMismatchedUpstream(t *testing.T) {
	t.Parallel()
	recorder, err := traffic.Open(t.TempDir(), "127.0.0.1:43191")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recorder.Close() })
	m := &Manager{traffic: recorder, trafficOn: true, globalProxy: "invalid://stored-proxy"}
	tr := (&Server{m: m}).fingerprintTransport("42", nil)
	if tr.Proxy != nil {
		t.Fatal("fingerprint selected recorder whose effective upstream did not match the configured proxy")
	}
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{Enabled: func() bool { return false }})
	if _, err := tr.DialContext(ctx, "tcp", "203.0.113.7:80"); err == nil || !strings.Contains(err.Error(), "configured global proxy is invalid") {
		t.Fatalf("mismatched recorder fallback dial error = %v", err)
	}
}

func TestFingerprintTransportReturnsRecorderOriginFailure(t *testing.T) {
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = origin.Close() })
	go func() {
		conn, err := origin.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	addr := recordingProxyTestAddr(t)
	recorder, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recorder.Close() })
	started := make(chan error, 1)
	go func() { started <- recorder.Start() }()
	waitUntil(t, "local recording proxy", func() bool {
		select {
		case err := <-started:
			t.Fatalf("recording proxy exited: %v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	})

	tr := (&Server{m: &Manager{traffic: recorder, trafficOn: true}}).fingerprintTransport("42", nil)
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{Enabled: func() bool { return false }})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+origin.Addr().String()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
		t.Fatalf("origin transport failure returned recorder response status %d", resp.StatusCode)
	}
	if err == nil {
		t.Fatal("origin transport failure returned no error")
	}
}

func TestFingerprintGlobalProxyOpensSandboxPinnedAddress(t *testing.T) {
	policy, err := sandbox.NewEgressPolicy("42", []string{"target.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}

	var opened string
	tr := fingerprintTransportVia(policy, func(_ context.Context, _, addr string) (net.Conn, error) {
		opened = addr
		client, peer := net.Pipe()
		_ = peer.Close()
		return client, nil
	})
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{Enabled: func() bool { return false }})
	conn, err := tr.DialContext(ctx, "tcp", "target.example:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if opened != "203.0.113.7:80" {
		t.Fatalf("global proxy tunnel opened %q, want sandbox-pinned target address", opened)
	}

	opened = ""
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}
	if conn, err := tr.DialContext(ctx, "tcp", "target.example:80"); err == nil {
		_ = conn.Close()
		t.Fatal("metadata-address rebound was opened through global proxy")
	}
	if opened != "" {
		t.Fatalf("global proxy opener received rebound address %q", opened)
	}
}

func assertFingerprintProxy(t *testing.T, tr *fingerprintProxyTransport, want string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://target.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := tr.Proxy(req)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.String() != want {
		t.Fatalf("fingerprint proxy = %v, want %s", got, want)
	}
}
