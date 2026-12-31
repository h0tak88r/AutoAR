package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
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

// The ordinary recorder path must verify an https:// global egress proxy's TLS
// certificate by default and must never send CONNECT or Basic proxy credentials
// to an untrusted proxy certificate.
func TestRecorderRejectsUntrustedHTTPSUpstreamProxyByDefault(t *testing.T) {
	t.Setenv("ARTEX_GLOBAL_EGRESS_PROXY_INSECURE_TLS", "")
	var (
		mu       sync.Mutex
		seenReqs []string
		seenAuth []string
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenReqs = append(seenReqs, r.Method+" "+r.Host)
		if a := r.Header.Get("Proxy-Authorization"); a != "" {
			seenAuth = append(seenAuth, a)
		}
		mu.Unlock()
		http.Error(w, "synthetic proxy stop", http.StatusBadGateway)
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("synthetic-user", "synthetic-password")

	recorder, _, recorderURL := startProxy(t)
	if err := recorder.SetUpstreamProxy(u.String()); err != nil {
		t.Fatal(err)
	}
	client := proxyClient(t, recorder, recorder.PanelProxyURL())
	client.Transport.(*http.Transport).DisableKeepAlives = true

	// Plain HTTP through ordinary recorder path must fail without sending credentials.
	if resp, gerr := client.Get("http://unresolvable.invalid/plain"); gerr == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("plain HTTP unexpectedly succeeded through untrusted HTTPS proxy")
		}
	}
	// HTTPS (CONNECT) through ordinary recorder path must also fail without sending credentials.
	if resp, gerr := client.Get("https://unresolvable.invalid/tls"); gerr == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("HTTPS unexpectedly succeeded through untrusted HTTPS proxy")
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenReqs) != 0 || len(seenAuth) != 0 {
		t.Fatalf("untrusted HTTPS upstream proxy received requests=%v auth=%v; want zero", seenReqs, seenAuth)
	}
	_ = recorderURL
}

func startSyntheticHTTPSProxy(t *testing.T, wantAuth string, onConnect func(target, auth string)) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Proxy-Authorization")
		if onConnect != nil {
			onConnect(r.Host, auth)
		}
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		if wantAuth != "" && auth != wantAuth {
			http.Error(w, "bad proxy auth", http.StatusProxyAuthRequired)
			return
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = up.Close()
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		cc, buf, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = io.WriteString(cc, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() {
			_, _ = io.Copy(up, buf)
			_ = up.Close()
		}()
		go func() {
			_, _ = io.Copy(cc, up)
			_ = cc.Close()
		}()
	}))
}

func TestRecorderAllowsTrustedHTTPSUpstreamProxyAndExplicitOptIn(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-https-proxy "+r.URL.Path)
	}))
	defer target.Close()
	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-https-proxy-tls "+r.URL.Path)
	}))
	defer tlsTarget.Close()

	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("proxy-user:proxy-pass"))

	t.Run("trusted_root_pool", func(t *testing.T) {
		t.Setenv("ARTEX_GLOBAL_EGRESS_PROXY_INSECURE_TLS", "")
		var connectCount atomic.Int32
		upstream := startSyntheticHTTPSProxy(t, wantAuth, func(_, auth string) {
			if auth == wantAuth {
				connectCount.Add(1)
			}
		})
		defer upstream.Close()

		u, err := url.Parse(upstream.URL)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword("proxy-user", "proxy-pass")

		roots := x509.NewCertPool()
		roots.AddCert(upstream.Certificate())

		recorder, _, _ := startProxy(t)
		recorder.upstreamTLSConfig.Store(&tls.Config{ServerName: u.Hostname(), RootCAs: roots})
		if err := recorder.SetUpstreamProxy(u.String()); err != nil {
			t.Fatal(err)
		}
		client := proxyClient(t, recorder, recorder.PanelProxyURL())
		client.Transport.(*http.Transport).DisableKeepAlives = true

		// Plain HTTP through verified HTTPS upstream proxy.
		resp, err := client.Get(target.URL + "/ok")
		if err != nil {
			t.Fatalf("plain HTTP via trusted HTTPS proxy: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "via-https-proxy /ok" {
			t.Fatalf("plain HTTP response = %d %q", resp.StatusCode, body)
		}

		// HTTPS target with self-signed cert still works (target SslInsecure decoupled from proxy TLS).
		tlsURL := strings.Replace(tlsTarget.URL, "127.0.0.1", "localhost", 1) + "/tls-ok"
		resp, err = client.Get(tlsURL)
		if err != nil {
			t.Fatalf("HTTPS target via trusted HTTPS proxy: %v", err)
		}
		body, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "via-https-proxy-tls /tls-ok" {
			t.Fatalf("HTTPS response = %d %q", resp.StatusCode, body)
		}
		if connectCount.Load() < 2 {
			t.Fatalf("expected >= 2 authenticated CONNECT calls, got %d", connectCount.Load())
		}
	})

	t.Run("explicit_insecure_opt_in", func(t *testing.T) {
		t.Setenv("ARTEX_GLOBAL_EGRESS_PROXY_INSECURE_TLS", "1")
		var connectCount atomic.Int32
		upstream := startSyntheticHTTPSProxy(t, wantAuth, func(_, auth string) {
			if auth == wantAuth {
				connectCount.Add(1)
			}
		})
		defer upstream.Close()

		u, err := url.Parse(upstream.URL)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword("proxy-user", "proxy-pass")

		recorder, _, _ := startProxy(t)
		if err := recorder.SetUpstreamProxy(u.String()); err != nil {
			t.Fatal(err)
		}
		client := proxyClient(t, recorder, recorder.PanelProxyURL())
		client.Transport.(*http.Transport).DisableKeepAlives = true

		resp, err := client.Get(target.URL + "/opt-in")
		if err != nil {
			t.Fatalf("opt-in HTTPS proxy failed: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "via-https-proxy /opt-in" {
			t.Fatalf("opt-in response = %d %q", resp.StatusCode, body)
		}
		if connectCount.Load() == 0 {
			t.Fatal("expected authenticated CONNECT through opt-in HTTPS proxy")
		}
	})
}
