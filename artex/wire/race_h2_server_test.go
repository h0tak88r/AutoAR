package wire

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// A shape the guards accept still has to survive a real HTTP/2 peer: the point
// of the mode is to put request frames on one connection in one write, and a
// frame the peer answers with a stream error is not a race. This runs the
// requests against golang.org/x/net/http2's server, which enforces the protocol
// on everything it reads, and checks that both requests arrive intact and are
// answered.
func TestH2SinglePacketSendsRequestsAStrictServerAccepts(t *testing.T) {
	t.Parallel()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{selfSignedForTest(t)},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	type seen struct {
		method, path, proto, host string
		probe                     string
		body                      string
	}
	got := make(chan seen, 4)
	server := &http2.Server{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read the body: a dropped or altered request body has to fail here, not
		// pass because the handler never looked.
		body, _ := io.ReadAll(r.Body)
		got <- seen{method: r.Method, path: r.URL.Path, proto: r.Proto, host: r.Host, probe: r.Header.Get("X-Probe"), body: string(body)}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// ServeConn reads the negotiated TLS state before it serves, so the
			// handshake has to be complete before the connection is handed over.
			tc, ok := conn.(*tls.Conn)
			if !ok {
				_ = conn.Close()
				continue
			}
			if err := tc.Handshake(); err != nil {
				_ = tc.Close()
				continue
			}
			go server.ServeConn(tc, &http2.ServeConnOpts{Handler: handler})
		}
	}()

	addr := ln.Addr().String()
	base := "https://" + addr
	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{
		Mode: ModeH2SinglePacket,
		Requests: []RawHTTPRequest{
			{Method: "GET", URL: base + "/first", TLSInsecure: true, TimeoutMS: 5000,
				Headers: []Header{{Name: "X-Probe", Value: "one"}}},
			{Method: "POST", URL: base + "/second", TLSInsecure: true, TimeoutMS: 5000,
				Body: []byte("a=1"), Headers: []Header{{Name: "X-Probe", Value: "two"}}},
		},
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatalf("RaceHTTP: %v", err)
	}
	if res.TransportError {
		t.Fatalf("transport error: %+v", res)
	}

	requests := map[string]seen{}
	for i := 0; i < 2; i++ {
		select {
		case s := <-got:
			requests[s.path] = s
		case <-time.After(5 * time.Second):
			t.Fatalf("the server saw %d of 2 requests", i)
		}
	}
	for _, path := range []string{"/first", "/second"} {
		s, ok := requests[path]
		if !ok {
			t.Fatalf("%s never reached the server", path)
		}
		if s.proto != "HTTP/2.0" {
			t.Errorf("%s arrived as %q, want HTTP/2.0", path, s.proto)
		}
		if s.host != addr {
			t.Errorf("%s arrived with authority %q, want %q", path, s.host, addr)
		}
	}
	if requests["/first"].method != "GET" || requests["/first"].probe != "one" {
		t.Errorf("/first arrived as %+v", requests["/first"])
	}
	if requests["/second"].method != "POST" || requests["/second"].probe != "two" {
		t.Errorf("/second arrived as %+v", requests["/second"])
	}
	if requests["/second"].body != "a=1" {
		t.Errorf("/second body arrived as %q, want %q", requests["/second"].body, "a=1")
	}
	if requests["/first"].body != "" {
		t.Errorf("/first carried a body %q", requests["/first"].body)
	}

	if len(res.Attempts) != 2 {
		t.Fatalf("got %d attempts, want 2", len(res.Attempts))
	}
	for i, a := range res.Attempts {
		if a.StatusCode != http.StatusOK {
			t.Errorf("attempt %d status = %d, want 200", i, a.StatusCode)
		}
		if a.Error != "" || a.Truncated {
			t.Errorf("attempt %d reported %q (truncated=%v)", i, a.Error, a.Truncated)
		}
		if string(a.Body) != "ok" {
			t.Errorf("attempt %d body = %q, want %q", i, a.Body, "ok")
		}
	}
}

// selfSignedForTest mints a certificate for 127.0.0.1 so the h2 server can
// negotiate ALPN without a fixture on disk.
func selfSignedForTest(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
