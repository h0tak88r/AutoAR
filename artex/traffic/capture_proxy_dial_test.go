package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

type signalHandshakeConn struct {
	net.Conn
	writes atomic.Int32
	done   chan<- struct{}
}

func (c *signalHandshakeConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	// TLS writes ClientHello first and its Finished flight second. Cancel after
	// that second write, immediately before HandshakeContext returns.
	if n > 0 && c.writes.Add(1) == 2 {
		select {
		case c.done <- struct{}{}:
		default:
		}
	}
	return n, err
}

func TestHTTPProxyDialerConnectsToPinnedAddress(t *testing.T) {
	proxyURL, err := url.Parse("http://proxy.example:3128")
	if err != nil {
		t.Fatal(err)
	}
	want := "203.0.113.7:80"
	seen := make(chan string, 1)
	connect := func(context.Context, string, string) (net.Conn, error) {
		client, proxy := net.Pipe()
		go func() {
			defer proxy.Close()
			req, err := http.ReadRequest(bufio.NewReader(proxy))
			if err != nil {
				seen <- "read error: " + err.Error()
				return
			}
			seen <- req.Host
			_, _ = proxy.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		}()
		return client, nil
	}

	conn, err := dialHTTPUpstreamProxy(t.Context(), proxyURL, want, connect)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if got := <-seen; got != want {
		t.Fatalf("HTTP proxy CONNECT target = %q, want pinned address %q", got, want)
	}
}

// The production default must reject an HTTPS proxy certificate that the
// system trust pool does not contain.
func TestHTTPSProxyDialerRejectsUntrustedProxyTLSByDefault(t *testing.T) {
	t.Setenv("ARTEX_GLOBAL_EGRESS_PROXY_INSECURE_TLS", "")
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	u, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}

	connect := func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("tcp", proxy.Listener.Addr().String())
	}
	_, err = dialHTTPUpstreamProxy(t.Context(), u, "203.0.113.7:443", connect)
	if err == nil {
		t.Fatal("expected TLS verification error for untrusted HTTPS proxy certificate")
	}
	if got := err.Error(); got != "global egress proxy: TLS handshake failed" {
		t.Fatalf("unexpected error: %v", err)
	}
}

// Run with -race. Cancellation after the HTTPS proxy's handshake bytes arrive
// overlaps the raw-to-TLS connection handoff; the callback must not read the
// interface variable being reassigned by that handoff. The test proxy uses a
// self-signed certificate, so the dial is given a root pool containing exactly
// that certificate: verification stays on and the only handshake failure left
// is the cancellation under test.
func TestHTTPSProxyDialerCancellationRace(t *testing.T) {
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	u, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())
	proxyTLS := &tls.Config{ServerName: u.Hostname(), RootCAs: roots}

	for i := 0; i < 200; i++ {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{}, 1)
		connect := func(context.Context, string, string) (net.Conn, error) {
			conn, err := net.Dial("tcp", proxy.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			return &signalHandshakeConn{Conn: conn, done: done}, nil
		}
		go func() {
			select {
			case <-done:
				cancel()
			case <-ctx.Done():
			}
		}()
		conn, err := dialHTTPUpstreamProxyWithTLS(ctx, u, "203.0.113.7:443", connect, proxyTLS)
		if conn == nil && err == nil {
			t.Fatal("HTTPS proxy dial returned neither a connection nor an error")
		}
		if conn != nil && err != nil {
			_ = conn.Close()
			t.Fatalf("HTTPS proxy dial returned both connection and error: %v", err)
		}
		if err != nil && !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("HTTPS proxy dial failed before cancellation: %v", err)
		}
		if conn != nil {
			_ = conn.Close()
		}
		cancel()
	}
}
