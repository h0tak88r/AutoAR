package recproxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// collector is a Recorder that keeps every exchange for assertions.
type collector struct {
	mu sync.Mutex
	ex []Exchange
}

func (c *collector) rec(e Exchange) {
	c.mu.Lock()
	c.ex = append(c.ex, e)
	c.mu.Unlock()
}

func (c *collector) last() Exchange {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ex[len(c.ex)-1]
}

func (c *collector) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.ex)
}

// clientThrough returns an http.Client whose requests go through proxyURL.
func clientThrough(t *testing.T, proxyURL string, roots *x509.CertPool) *http.Client {
	t.Helper()
	pu, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
}

func TestProxyRecordsHTTPRoundTrip(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Echo", "proxy-test")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("echoed:" + string(body)))
	}))
	defer backend.Close()

	c := &collector{}
	proxySrv := httptest.NewServer(New(c.rec, nil))
	defer proxySrv.Close()

	client := clientThrough(t, proxySrv.URL, nil)
	resp, err := client.Post(backend.URL+"/submit", "text/plain", strings.NewReader("payload-123"))
	if err != nil {
		t.Fatalf("POST through proxy: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if string(gotBody) != "echoed:payload-123" {
		t.Fatalf("client body = %q", gotBody)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if c.count() != 1 {
		t.Fatalf("recorded %d exchanges, want 1", c.count())
	}
	ex := c.last()
	if ex.Method != http.MethodPost {
		t.Errorf("method = %q", ex.Method)
	}
	if !strings.HasSuffix(ex.URL, "/submit") {
		t.Errorf("url = %q", ex.URL)
	}
	if string(ex.ReqBody) != "payload-123" {
		t.Errorf("req body = %q", ex.ReqBody)
	}
	if ex.Status != http.StatusCreated {
		t.Errorf("recorded status = %d", ex.Status)
	}
	if string(ex.RespBody) != "echoed:payload-123" {
		t.Errorf("resp body = %q", ex.RespBody)
	}
	if ex.RespHeaders.Get("X-Echo") != "proxy-test" {
		t.Errorf("resp header not captured: %v", ex.RespHeaders)
	}
}

func TestProxyRecordsHTTPSMITM(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "saw-auth:"+auth)
	}))
	defer backend.Close()

	ca, _, _, err := GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	proxy := New((&collector{}).rec, ca)
	// The upstream is httptest's self-signed server; the test is about MITM
	// recording, not upstream verification.
	proxy.transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec

	c := &collector{}
	proxy.recorder = c.rec
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()

	// The client trusts the operator-local CA, so the MITM leaf validates.
	roots := x509.NewCertPool()
	roots.AddCert(mustParse(t, ca.CertPEM()))
	client := clientThrough(t, proxySrv.URL, roots)

	req, _ := http.NewRequest(http.MethodGet, backend.URL+"/secret", nil)
	req.Header.Set("Authorization", "Bearer super-secret-token-xyz")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS GET through MITM proxy: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if !strings.Contains(string(gotBody), "saw-auth:Bearer super-secret-token-xyz") {
		t.Fatalf("upstream did not see forwarded request: %q", gotBody)
	}
	if c.count() != 1 {
		t.Fatalf("recorded %d exchanges, want 1", c.count())
	}
	ex := c.last()
	if !strings.HasPrefix(ex.URL, "https://") || !strings.HasSuffix(ex.URL, "/secret") {
		t.Errorf("recorded url = %q", ex.URL)
	}
	if ex.ReqHeaders.Get("Authorization") != "Bearer super-secret-token-xyz" {
		t.Errorf("auth header not recorded (raw): %v", ex.ReqHeaders)
	}
	if !strings.Contains(string(ex.RespBody), "saw-auth") {
		t.Errorf("resp body not recorded: %q", ex.RespBody)
	}
}

func mustParse(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("no PEM block in CA certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	return cert
}
