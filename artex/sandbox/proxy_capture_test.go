package sandbox

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeRecorder stands in for the recording proxy: it records each request
// (CONNECT target or absolute URL, with its Proxy-Authorization) and, like
// the real one for a marked connection, opens every upstream connection
// through the direct leg it was given.
type fakeRecorder struct {
	t      *testing.T
	direct string // host:port of the egress proxy's direct leg
	token  string // capture token presented to the direct leg on every request
	mu     sync.Mutex
	seen   []string
	auth   []string
}

func (f *fakeRecorder) log(what, auth string) {
	f.mu.Lock()
	f.seen = append(f.seen, what)
	f.auth = append(f.auth, auth)
	f.mu.Unlock()
}

func (f *fakeRecorder) requests() ([]string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...), append([]string(nil), f.auth...)
}

// directLegAuth is the Proxy-Authorization the real recording proxy puts on
// every request it sends to the direct leg: HostOverrideUser with the password
// base64url(host) ":" token (host empty when there is no override). The direct
// leg refuses a request without it.
func directLegAuth(host, token string) string {
	pass := base64.RawURLEncoding.EncodeToString([]byte(host)) + "." + base64.RawURLEncoding.EncodeToString([]byte(token))
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(HostOverrideUser+":"+pass))
}

func (f *fakeRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		f.log("CONNECT "+r.Host, r.Header.Get("Proxy-Authorization"))
		up, err := net.Dial("tcp", f.direct)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer up.Close()
		fmt.Fprintf(up, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", r.Host, r.Host, directLegAuth("", f.token))
		br := bufio.NewReader(up)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != http.StatusOK {
			code := http.StatusBadGateway
			if resp != nil {
				code = resp.StatusCode
			}
			http.Error(w, "direct leg refused", code)
			return
		}
		c, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		relayBidirectional(c, buf, &bufferedConn{Conn: up, r: br})
		return
	}
	f.log(r.Method+" "+r.URL.Host+r.URL.RequestURI(), r.Header.Get("Proxy-Authorization"))
	host := ""
	if r.Host != "" && r.Host != r.URL.Host {
		host = r.Host
	}
	du, _ := url.Parse("http://" + f.direct)
	du.User = url.UserPassword(HostOverrideUser, base64.RawURLEncoding.EncodeToString([]byte(host))+"."+base64.RawURLEncoding.EncodeToString([]byte(f.token)))
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Authorization")
	resp, err := (&http.Transport{Proxy: http.ProxyURL(du), DisableKeepAlives: true}).RoundTrip(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// testCaptureToken is the capture token of the test chains.
const testCaptureToken = "TESTCAPTURETOKEN"

// captureChain runs a chained egress proxy (leg 1), its direct leg (leg 2)
// and a fake recorder between them, all on policy pol. It returns a worker
// client using leg 1 as its HTTP(S) proxy.
func captureChain(t *testing.T, pol *EgressPolicy) (*http.Client, *fakeRecorder, int) {
	t.Helper()
	serve := func(h http.Handler) net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		return ln
	}
	direct := NewEgressProxy(pol)
	direct.LogPrefix = "capture-"
	direct.CaptureDirectToken = testCaptureToken
	direct.FromRecorder = true
	directLn := serve(direct)
	_, directPort, _ := net.SplitHostPort(directLn.Addr().String())
	port, _ := strconv.Atoi(directPort)

	rec := &fakeRecorder{t: t, direct: directLn.Addr().String(), token: testCaptureToken}
	recLn := serve(rec)

	leg1 := NewEgressProxy(pol)
	leg1.Capture = &CaptureChain{Upstream: recLn.Addr().String(), DirectPort: port, Token: testCaptureToken}
	leg1Ln := serve(leg1)

	pu, _ := url.Parse("http://" + leg1Ln.Addr().String())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pu),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // the test target's own certificate
			DisableKeepAlives: true,
		},
		Timeout: 10 * time.Second,
	}
	return client, rec, port
}

// captureTestPolicy allows allowed.example (resolving to loopback, which only
// the 127.0.0.1/32 scope CIDR opens) and nothing else.
func captureTestPolicy(t *testing.T) (*EgressPolicy, string) {
	t.Helper()
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("cap-1", logFile, io.Discard)
	t.Cleanup(func() { logger.Close() })
	pol, err := NewEgressPolicy("cap-1", []string{"allowed.example"}, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "allowed.example", "www.allowed.example":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case "rebind.allowed.example":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	return pol, logFile
}

func auditEntries(t *testing.T, path string) []EgressLogEntry {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []EgressLogEntry
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var e EgressLogEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

// With capture on, an allowed plain-HTTP request and an allowed CONNECT go
// to the recording proxy with the capture marker, and reach the target only
// through the direct leg. The audit log keeps the entries it had (leg 1) and
// adds the direct leg's under the capture- prefix.
func TestEgressProxyCaptureChainsAllowedTraffic(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	client, rec, directPort := captureChain(t, pol)

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "plain-target "+r.Host)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls-target")
	}))
	defer secure.Close()
	_, plainPort, _ := net.SplitHostPort(strings.TrimPrefix(plain.URL, "http://"))
	_, securePort, _ := net.SplitHostPort(strings.TrimPrefix(secure.URL, "https://"))

	resp, err := client.Get("http://allowed.example:" + plainPort + "/p?q=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(string(body), "plain-target allowed.example:") {
		t.Fatalf("plain HTTP through the chain = %d %q", resp.StatusCode, body)
	}
	resp, err = client.Get("https://allowed.example:" + securePort + "/s")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "tls-target" {
		t.Fatalf("HTTPS through the chain = %d %q", resp.StatusCode, body)
	}

	seen, auth := rec.requests()
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser+":"+strconv.Itoa(directPort)+":"+testCaptureToken))
	if len(seen) == 0 {
		t.Fatal("the recording proxy saw nothing")
	}
	var sawPlain, sawConnect bool
	for i, s := range seen {
		if auth[i] != wantAuth {
			t.Fatalf("request %q carried Proxy-Authorization %q, want the capture marker", s, auth[i])
		}
		sawPlain = sawPlain || s == "GET allowed.example:"+plainPort+"/p?q=1"
		sawConnect = sawConnect || s == "CONNECT allowed.example:"+securePort
	}
	if !sawPlain || !sawConnect {
		t.Fatalf("recording proxy log = %q, want the plain request and the CONNECT", seen)
	}

	// A tunnel is logged when its relay ends, after the client has its reply.
	var protocols map[string]int
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		protocols = map[string]int{}
		for _, e := range auditEntries(t, logFile) {
			if e.Decision != "allow" {
				t.Fatalf("unexpected audit entry %+v", e)
			}
			if e.Host != "allowed.example" || e.ResolvedIP != "127.0.0.1" {
				t.Fatalf("audit entry %+v, want allowed.example at 127.0.0.1", e)
			}
			protocols[e.Protocol]++
		}
		if protocols["https-connect"] > 0 && protocols["capture-https-connect"] > 0 || time.Now().After(deadline) {
			break
		}
	}
	for _, p := range []string{"http", "https-connect", "capture-https-connect"} {
		if protocols[p] == 0 {
			t.Fatalf("audit protocols %v, missing %q", protocols, p)
		}
	}
	// The recorder's plain request reached the direct leg as plain HTTP too.
	if protocols["capture-http"] == 0 {
		t.Fatalf("audit protocols %v, missing the direct leg's plain request", protocols)
	}
}

// With capture on, a target the policy refuses is refused by the egress
// proxy before the recording proxy is asked, exactly as without capture: an
// out-of-scope name, metadata, loopback outside the scope, a private address,
// and a scoped name that resolves to metadata. A redirect from an allowed
// target to any of them is a new proxy request and is refused the same way.
func TestEgressProxyCaptureStillDeniesOutOfScope(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	client, rec, _ := captureChain(t, pol)

	other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("out-of-scope loopback target was reached: %s", r.URL)
	}))
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 unavailable: %v", err)
	}
	other.Listener = ln
	other.Start()
	defer other.Close()

	denied := []string{
		"http://evil.example/",
		"http://169.254.169.254/latest/meta-data/",
		other.URL + "/",
		"http://10.0.0.1/admin",
		"http://rebind.allowed.example/",
		"https://169.254.169.254/",
		"https://evil.example/",
	}
	for _, u := range denied {
		resp, err := client.Get(u)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: status %d, want 403", u, resp.StatusCode)
			}
		} else if !strings.Contains(err.Error(), "Forbidden") {
			t.Fatalf("%s: err %v, want the proxy's 403", u, err)
		}
	}
	if seen, _ := rec.requests(); len(seen) != 0 {
		t.Fatalf("the recording proxy was asked for denied targets: %q", seen)
	}

	for _, location := range []string{
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"http://127.0.0.2:8787/api/settings",
		other.URL + "/",
		"http://evil.example/collect",
	} {
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, location, http.StatusFound)
		}))
		_, port, _ := net.SplitHostPort(strings.TrimPrefix(redirector.URL, "http://"))
		resp, err := client.Get("http://allowed.example:" + port + "/start")
		redirector.Close()
		if err != nil {
			t.Fatalf("redirect to %s: %v", location, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("redirect to %s: final status %d, want 403 from the egress proxy", location, resp.StatusCode)
		}
		seen, _ := rec.requests()
		for _, s := range seen {
			if strings.Contains(s, strings.TrimPrefix(strings.TrimPrefix(location, "http://"), "https://")) {
				t.Fatalf("redirect target %s reached the recording proxy: %q", location, seen)
			}
		}
	}

	var denies int
	for _, e := range auditEntries(t, logFile) {
		if e.Decision == "deny" {
			denies++
			if strings.HasPrefix(e.Protocol, "capture-") {
				t.Fatalf("denial logged by the direct leg, want leg 1: %+v", e)
			}
		}
	}
	if denies < len(denied)+4 {
		t.Fatalf("%d denials logged, want at least %d", denies, len(denied)+4)
	}
}

// The recording proxy cannot widen the policy: whatever it asks the direct
// leg for is checked, pinned and dialled under the same policy.
func TestEgressProxyCaptureDirectLegEnforcesPolicy(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	direct := NewEgressProxy(pol)
	direct.LogPrefix = "capture-"
	direct.CaptureDirectToken = testCaptureToken
	direct.FromRecorder = true
	srv := httptest.NewServer(direct)
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	for _, target := range []string{"169.254.169.254:80", "127.0.0.2:8787", "evil.example:443", "rebind.allowed.example:80"} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		// Present the capture token, as the recording proxy does; the policy check
		// still refuses the out-of-scope target.
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target, directLegAuth("", testCaptureToken))
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		c.Close()
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("direct leg CONNECT %s: %v %v, want 403", target, resp, err)
		}
	}
	for _, e := range auditEntries(t, logFile) {
		if e.Decision != "deny" || e.Protocol != "capture-https-connect" {
			t.Fatalf("audit entry %+v, want a capture-https-connect denial", e)
		}
	}
}

// When the recording proxy cannot be reached, an allowed request fails with
// 502: it is never sent to the target unrecorded.
func TestEgressProxyCaptureUpstreamDownFailsClosed(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer target.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))

	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	dead.Close()
	leg1 := NewEgressProxy(pol)
	leg1.Capture = &CaptureChain{Upstream: deadAddr, DirectPort: DefaultCaptureDirectPort, Token: testCaptureToken}
	srv := httptest.NewServer(leg1)
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}

	resp, err := client.Get("http://allowed.example:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("plain HTTP with the recorder down: %d, want 502", resp.StatusCode)
	}
	if _, err := client.Get("https://allowed.example:" + port + "/"); err == nil {
		t.Fatal("CONNECT with the recorder down succeeded")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("target reached %d time(s) without the recorder", n)
	}
	var captureErrs, targetErrs int
	for _, e := range auditEntries(t, logFile) {
		if e.Decision == "allow" {
			t.Fatalf("allow logged with the recorder down: %+v", e)
		}
		if e.Decision == "error" {
			targetErrs++
		}
		if e.Decision == EgressDecisionCaptureError {
			captureErrs++
		}
	}
	if targetErrs != 0 || captureErrs != 2 {
		t.Fatalf("target errors=%d capture errors=%d, want 0 and 2", targetErrs, captureErrs)
	}
}

// A recording proxy that accepts the plain-HTTP connection and closes before
// response headers is a capture-hop failure, not a target transport failure.
func TestEgressProxyCapturePlainCloseAfterDialLogsCaptureError(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_ = conn.Close()
	}()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))
	leg1 := NewEgressProxy(pol)
	leg1.Capture = &CaptureChain{Upstream: ln.Addr().String(), DirectPort: DefaultCaptureDirectPort, Token: testCaptureToken}
	srv := httptest.NewServer(leg1)
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	resp, err := client.Get("http://allowed.example:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("plain HTTP with recorder EOF: %d, want 502", resp.StatusCode)
	}
	var captureErrs, targetErrs int
	for _, e := range auditEntries(t, logFile) {
		if e.Decision == EgressDecisionCaptureError {
			captureErrs++
		}
		if e.Decision == "error" {
			targetErrs++
		}
	}
	if captureErrs != 1 || targetErrs != 0 {
		t.Fatalf("capture errors=%d target errors=%d, want 1 and 0", captureErrs, targetErrs)
	}
}

// The direct leg serves only the recording proxy, which holds the capture
// token. The full chain records and reaches the target; a client that goes
// straight to the direct leg, with no token or a wrong one, is refused and the
// target is never reached.
func TestEgressProxyDirectLegRequiresCaptureToken(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	client, rec, directPort := captureChain(t, pol)
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))

	// The full loop reaches the target and is recorded.
	resp, err := client.Get("http://allowed.example:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || hits.Load() != 1 {
		t.Fatalf("full loop: status %d hits %d, want 200 and 1", resp.StatusCode, hits.Load())
	}
	if seen, _ := rec.requests(); len(seen) == 0 {
		t.Fatal("the recording proxy saw nothing")
	}

	direct := "127.0.0.1:" + strconv.Itoa(directPort)
	for _, tc := range []struct{ name, auth string }{
		{"no token", ""},
		{"wrong token", directLegAuth("", "WRONGTOKEN0000000")},
	} {
		c, err := net.Dial("tcp", direct)
		if err != nil {
			t.Fatal(err)
		}
		line := fmt.Sprintf("CONNECT allowed.example:%s HTTP/1.1\r\nHost: allowed.example:%s\r\n", port, port)
		if tc.auth != "" {
			line += "Proxy-Authorization: " + tc.auth + "\r\n"
		}
		_, _ = io.WriteString(c, line+"\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		c.Close()
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s straight to the direct leg: %v %v, want 403", tc.name, resp, err)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("target reached %d times, want 1 (only the recorded loop); the direct leg served an untokened client", n)
	}
}

func TestCaptureMarkerPasswordTaskID(t *testing.T) {
	c := &CaptureChain{DirectPort: 3129, Token: "tok", TaskID: "42"}
	if got := c.markerPassword(); got != "3129:tok:42" {
		t.Fatalf("marker password = %q, want 3129:tok:42", got)
	}
	const callTok = "0123456789abcdef0123456789abcdef"
	if got := c.markerPasswordFor(callTok); got != "3129:tok:42:"+callTok {
		t.Fatalf("marker password with callToken = %q, want 3129:tok:42:%s", got, callTok)
	}
	if got := c.markerPasswordFor("not-hex"); got != "3129:tok:42" {
		t.Fatalf("invalid callToken: marker password = %q, want 3129:tok:42", got)
	}
	c.TaskID = "bad/id"
	if got := c.markerPassword(); got != "3129:tok" {
		t.Fatalf("invalid task id: marker password = %q, want 3129:tok", got)
	}
	if got := c.markerPasswordFor(callTok); got != "3129:tok" {
		t.Fatalf("invalid task id with callToken: marker password = %q, want 3129:tok", got)
	}
}

func TestEgressProxyForwardsCallTokenAndStripsProxyAuth(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	serve := func(h http.Handler) net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		return ln
	}
	direct := NewEgressProxy(pol)
	direct.LogPrefix = "capture-"
	direct.CaptureDirectToken = testCaptureToken
	direct.FromRecorder = true
	directLn := serve(direct)
	_, directPortStr, _ := net.SplitHostPort(directLn.Addr().String())
	directPort, _ := strconv.Atoi(directPortStr)

	rec := &fakeRecorder{t: t, direct: directLn.Addr().String(), token: testCaptureToken}
	recLn := serve(rec)

	leg1 := NewEgressProxy(pol)
	leg1.Capture = &CaptureChain{Upstream: recLn.Addr().String(), DirectPort: directPort, Token: testCaptureToken, TaskID: "42"}
	leg1Ln := serve(leg1)

	var targetSawProxyAuth atomic.Bool
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			targetSawProxyAuth.Store(true)
		}
		_, _ = io.WriteString(w, "ok-plain")
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			targetSawProxyAuth.Store(true)
		}
		_, _ = io.WriteString(w, "ok-tls")
	}))
	defer secure.Close()
	_, plainPort, _ := net.SplitHostPort(strings.TrimPrefix(plain.URL, "http://"))
	_, securePort, _ := net.SplitHostPort(strings.TrimPrefix(secure.URL, "https://"))

	const callTok = "abcdef0123456789abcdef0123456789"
	pu, _ := url.Parse("http://" + CallTokenUser + ":" + callTok + "@" + leg1Ln.Addr().String())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pu),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
		Timeout: 10 * time.Second,
	}

	resp, err := client.Get("http://allowed.example:" + plainPort + "/a")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("plain status = %d", resp.StatusCode)
	}
	resp, err = client.Get("https://allowed.example:" + securePort + "/b")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("https status = %d", resp.StatusCode)
	}
	if targetSawProxyAuth.Load() {
		t.Fatal("target received Proxy-Authorization header")
	}

	seen, auth := rec.requests()
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser+":"+strconv.Itoa(directPort)+":"+testCaptureToken+":42:"+callTok))
	if len(seen) < 2 {
		t.Fatalf("recording proxy saw %d requests, want at least 2", len(seen))
	}
	for i, s := range seen {
		if auth[i] != wantAuth {
			t.Fatalf("request %q carried Proxy-Authorization %q, want %q", s, auth[i], wantAuth)
		}
	}
}
