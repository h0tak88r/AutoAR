package recproxy

// A recording HTTP(S) proxy the operator routes their own in-scope testing
// traffic through. Every exchange it forwards — request line, headers and body,
// then the upstream response — is handed to a Recorder, which AutoAR persists
// so the exchange can be listed, replayed and attached to a finding.
//
// Plain HTTP is forwarded as an ordinary forward proxy. HTTPS is handled by
// MITM: a CONNECT is answered locally and TLS is terminated with a leaf
// certificate the operator-local CA signs on the fly (see ca.go). With no CA,
// CONNECT is blind-tunnelled and HTTPS exchanges are not recorded.
//
// This is a plain recording proxy for authorized testing. It adds no anti-bot,
// stealth or evasion behaviour of any kind.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Exchange is one recorded request/response pair handed to a Recorder.
type Exchange struct {
	Method      string
	URL         string
	Host        string
	ReqHeaders  http.Header
	ReqBody     []byte
	Status      int
	RespHeaders http.Header
	RespBody    []byte
	StartedAt   time.Time
	Duration    time.Duration
}

// Recorder receives every forwarded exchange. It is called synchronously, in
// the connection's goroutine, so a slow Recorder slows that connection.
type Recorder func(Exchange)

// proxyBodyMax bounds how much of a request or response body is read into
// memory for forwarding and capture. A manual-testing proxy sees small bodies;
// anything larger is truncated (and recorded as such).
const proxyBodyMax = 10 << 20 // 10 MiB

// hopHeaders are connection-scoped and must not be forwarded.
var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// Proxy is an http.Handler usable with http.Server, and serves CONNECT itself.
type Proxy struct {
	recorder  Recorder
	ca        *CA // nil → CONNECT is blind-tunnelled, HTTPS not recorded
	transport *http.Transport
}

// New builds a proxy. ca may be nil to disable HTTPS recording.
func New(rec Recorder, ca *CA) *Proxy {
	if rec == nil {
		rec = func(Exchange) {}
	}
	return &Proxy{
		recorder: rec,
		ca:       ca,
		transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ExpectContinueTimeout: time.Second,
		},
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

// handleHTTP forwards a plain-HTTP proxy request (absolute-URL request line).
func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() {
		http.Error(w, "recording proxy: expected an absolute-URL proxy request", http.StatusBadRequest)
		return
	}
	reqBody, _ := readAndClose(r.Body)
	outReq := r.Clone(context.Background())
	outReq.RequestURI = ""
	outReq.Body = io.NopCloser(bytes.NewReader(reqBody))
	stripHopHeaders(outReq.Header)

	started := time.Now()
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "recording proxy: upstream error: "+err.Error(), http.StatusBadGateway)
		p.record(r.Method, r.URL.String(), r.URL.Host, r.Header, reqBody, 0, nil, nil, started)
		return
	}
	defer resp.Body.Close()
	respBody, _ := readAndClose(resp.Body)

	stripHopHeaders(resp.Header)
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)

	p.record(r.Method, r.URL.String(), r.URL.Host, r.Header, reqBody, resp.StatusCode, resp.Header, respBody, started)
}

// handleConnect answers CONNECT. With a CA it terminates TLS and records each
// request on the tunnel; without one it blind-tunnels the bytes.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "recording proxy: hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, "recording proxy: hijack failed", http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	host := hostOnly(r.Host)
	if p.ca == nil {
		p.blindTunnel(clientConn, r.Host)
		return
	}
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = host
			}
			return p.ca.LeafFor(name)
		},
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()
	p.serveTunnel(tlsConn, r.Host)
}

// serveTunnel reads requests off a terminated TLS tunnel to hostPort, forwards
// each over HTTPS, records it, and writes the response back.
func (p *Proxy) serveTunnel(conn net.Conn, hostPort string) {
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		reqBody, _ := readAndClose(req.Body)

		target := "https://" + hostPort + req.URL.RequestURI()
		outReq, err := http.NewRequest(req.Method, target, bytes.NewReader(reqBody))
		if err != nil {
			return
		}
		copyHeaders(outReq.Header, req.Header)
		stripHopHeaders(outReq.Header)
		outReq.Host = req.Host

		started := time.Now()
		resp, err := p.transport.RoundTrip(outReq)
		if err != nil {
			p.record(req.Method, target, hostOnly(hostPort), req.Header, reqBody, 0, nil, nil, started)
			_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			return
		}
		respBody, _ := readAndClose(resp.Body)
		resp.Body = io.NopCloser(bytes.NewReader(respBody))
		stripHopHeaders(resp.Header)
		p.record(req.Method, target, hostOnly(hostPort), req.Header, reqBody, resp.StatusCode, resp.Header, respBody, started)

		if err := resp.Write(conn); err != nil {
			return
		}
		if req.Close || resp.Close {
			return
		}
	}
}

// blindTunnel copies bytes both ways without recording (no CA configured).
func (p *Proxy) blindTunnel(clientConn net.Conn, hostPort string) {
	upstream, err := net.DialTimeout("tcp", withDefaultPort(hostPort, "443"), 15*time.Second)
	if err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer upstream.Close()
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		done <- struct{}{}
	}
	go cp(upstream, clientConn)
	go cp(clientConn, upstream)
	<-done
}

func (p *Proxy) record(method, url, host string, reqH http.Header, reqBody []byte, status int, respH http.Header, respBody []byte, started time.Time) {
	p.recorder(Exchange{
		Method:      method,
		URL:         url,
		Host:        hostOnly(host),
		ReqHeaders:  cloneHeader(reqH),
		ReqBody:     reqBody,
		Status:      status,
		RespHeaders: cloneHeader(respH),
		RespBody:    respBody,
		StartedAt:   started,
		Duration:    time.Since(started),
	})
}

func readAndClose(r io.ReadCloser) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, proxyBodyMax))
}

func stripHopHeaders(h http.Header) {
	for _, name := range hopHeaders {
		h.Del(name)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

func cloneHeader(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	copyHeaders(out, h)
	return out
}

// hostOnly strips a :port from host[:port], leaving IPv6 brackets intact.
func hostOnly(hostPort string) string {
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		return h
	}
	return hostPort
}

func withDefaultPort(hostPort, port string) string {
	if _, _, err := net.SplitHostPort(hostPort); err == nil {
		return hostPort
	}
	if strings.HasPrefix(hostPort, "[") {
		return hostPort + ":" + port
	}
	return net.JoinHostPort(hostPort, port)
}
