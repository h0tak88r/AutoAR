package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

// releasingConn ends a pin when the pinned connection closes, as the sandbox
// dialer's connection does.
type releasingConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *releasingConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// pinRoutes is a pin's dial for tests: it records every address it is asked
// for and opens the ones in routes (name:port to a test server's address).
type pinRoutes struct {
	mu     sync.Mutex
	routes map[string]string
	dialed []string
}

func (p *pinRoutes) dial(ctx context.Context, network, addr string, open DialFunc) (net.Conn, error) {
	p.mu.Lock()
	p.dialed = append(p.dialed, addr)
	real, ok := p.routes[addr]
	p.mu.Unlock()
	if !ok {
		return nil, errors.New("egress denied: " + addr)
	}
	return open(ctx, network, real)
}

// pinnedClient is proxyClient with every connection to the proxy pinned to pin.
func pinnedClient(t *testing.T, tr *Traffic, proxyURL string, pin *pinRoutes) *http.Client {
	return pinnedClientForTask(t, tr, proxyURL, "", pin)
}

func pinnedClientForTask(t *testing.T, tr *Traffic, proxyURL, taskID string, pin *pinRoutes) *http.Client {
	return pinnedClientForTaskContext(t, tr, proxyURL, taskID, pin, func(ctx context.Context) context.Context { return ctx })
}

func pinnedFingerprintClient(t *testing.T, tr *Traffic, proxyURL, taskID string, pin *pinRoutes) *http.Client {
	return pinnedFingerprintClientWithTLSFailure(t, tr, proxyURL, taskID, pin, nil)
}

func pinnedFingerprintClientWithTLSFailure(t *testing.T, tr *Traffic, proxyURL, taskID string, pin *pinRoutes, reportTLSFailure func(error)) *http.Client {
	return pinnedFingerprintClientWithFailures(t, tr, proxyURL, taskID, pin, reportTLSFailure, nil)
}

func pinnedFingerprintClientWithFailures(t *testing.T, tr *Traffic, proxyURL, taskID string, pin *pinRoutes, reportTLSFailure, reportOriginFailure func(error)) *http.Client {
	return pinnedClientForTaskContext(t, tr, proxyURL, taskID, pin, func(ctx context.Context) context.Context {
		return WithFingerprintPin(ctx, reportTLSFailure, reportOriginFailure)
	})
}

func pinnedClientForTaskContext(t *testing.T, tr *Traffic, proxyURL, taskID string, pin *pinRoutes, pinContext func(context.Context) context.Context) *http.Client {
	t.Helper()
	client := proxyClient(t, tr, proxyURL)
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		release, err := tr.PinUpstream(pinContext(ctx), conn.LocalAddr(), taskID, pin.dial)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return &releasingConn{Conn: conn, release: release}, nil
	}
	return client
}

func (p *pinRoutes) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.dialed)
}

// For a pinned client connection the recording proxy dials no target itself:
// every upstream connection (a plain-HTTP request, one for another host on
// the same connection, a CONNECT tunnel) is opened by the pin's dial, which
// also refuses. None of the names resolves, so only the pin reaches a server.
func TestPinUpstreamOpensEveryUpstreamConnection(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "plain %s %s", r.Host, r.URL.Path)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "secure %s %s", r.Host, r.URL.Path)
	}))
	defer secure.Close()
	pin := &pinRoutes{routes: map[string]string{
		"pinned.example:80":  strings.TrimPrefix(plain.URL, "http://"),
		"other.example:80":   strings.TrimPrefix(plain.URL, "http://"),
		"pinned.example:443": strings.TrimPrefix(secure.URL, "https://"),
	}}

	tr, _, proxyURL := startProxy(t)
	client := pinnedClient(t, tr, proxyURL, pin)
	for _, tc := range []struct{ url, want string }{
		{"http://pinned.example/p", "plain pinned.example /p"},
		{"http://other.example/o", "plain other.example /o"},
		{"https://pinned.example/s", "secure pinned.example /s"},
	} {
		resp, err := client.Get(tc.url)
		if err != nil {
			t.Fatalf("%s: %v", tc.url, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != tc.want {
			t.Fatalf("%s: %d %q, want %q", tc.url, resp.StatusCode, body, tc.want)
		}
	}
	if resp, err := client.Get("http://refused.example/"); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("a target the pin refuses answered 200")
		}
	}
	want := []string{"pinned.example:80", "other.example:80", "pinned.example:443", "refused.example:80"}
	if got := pin.seen(); !slices.Equal(got, want) {
		t.Fatalf("the pin dialled %q, want %q", got, want)
	}

	// A connection that is not pinned is served as before, without the pin.
	direct := proxyClient(t, tr, tr.PanelProxyURL())
	resp, err := direct.Get(plain.URL + "/direct")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !slices.Equal(pin.seen(), want) {
		t.Fatalf("unpinned connection: status %d, pin dialled %q", resp.StatusCode, pin.seen())
	}
}

func TestPinUpstreamReleaseCancelsPendingLegDial(t *testing.T) {
	t.Parallel()
	tr := &Traffic{}
	pinCtx, release := context.WithCancel(context.Background())
	started := make(chan struct{})
	tr.pinTickets.Store("ticket", &upstreamPin{
		ctx: pinCtx,
		dial: func(ctx context.Context, _, _ string, _ DialFunc) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})

	leg := httptest.NewServer(http.HandlerFunc(tr.servePinLeg))
	defer leg.Close()
	pu, _ := url.Parse(leg.URL)
	pu.User = url.UserPassword(pinLegUser, "ticket")
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	done := make(chan error, 1)
	go func() {
		resp, err := client.Get("http://target.example/")
		if resp != nil {
			resp.Body.Close()
		}
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("pinned leg dial did not start")
	}
	release()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("releasing the pin did not cancel its pending dial")
	}
}

func TestPinnedFingerprintAuthenticatesTargetCertificate(t *testing.T) {
	t.Parallel()
	var originHits atomic.Int32
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		_, _ = io.WriteString(w, "untrusted origin")
	}))
	defer secure.Close()

	tr, _, proxyURL := startProxy(t)
	pin := &pinRoutes{routes: map[string]string{
		"example.com:443": strings.TrimPrefix(secure.URL, "https://"),
	}}
	tlsFailures := make(chan error, 1)
	resp, err := pinnedFingerprintClientWithTLSFailure(t, tr, proxyURL, "42", pin, func(err error) {
		select {
		case tlsFailures <- err:
		default:
		}
	}).Get("https://example.com/")
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil && (resp == nil || resp.StatusCode < http.StatusBadRequest) {
		t.Fatalf("pinned fingerprint request succeeded with response %+v", resp)
	}
	if hits := originHits.Load(); hits != 0 {
		t.Fatalf("untrusted origin handler was called %d times", hits)
	}
	select {
	case verificationErr := <-tlsFailures:
		var unknownAuthority x509.UnknownAuthorityError
		if !errors.As(verificationErr, &unknownAuthority) {
			t.Fatalf("TLS failure = %T %v, want x509.UnknownAuthorityError", verificationErr, verificationErr)
		}
	case <-time.After(time.Second):
		t.Fatal("fingerprint route did not report its certificate verification failure")
	}
}

func TestPinnedHTTPSFingerprintIsRecorded(t *testing.T) {
	t.Parallel()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "recorded origin")
	}))
	defer secure.Close()

	tr, _, proxyURL := startProxy(t)
	tr.verifyFingerprintTLS = func(*x509.Certificate, x509.VerifyOptions) error { return nil }
	pin := &pinRoutes{routes: map[string]string{
		"target.example:443": strings.TrimPrefix(secure.URL, "https://"),
	}}
	resp, err := pinnedFingerprintClient(t, tr, proxyURL, "42", pin).Get("https://target.example/fingerprint")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "recorded origin" {
		t.Fatalf("fingerprint response = %d %q", resp.StatusCode, body)
	}
	waitFor(t, "recorded HTTPS fingerprint", func() bool {
		var count int
		err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=? AND task_id=?`, "target.example", "42").Scan(&count)
		return err == nil && count == 1
	})
}

func TestPinnedFingerprintStreamsAndRecordsBoundedBody(t *testing.T) {
	t.Parallel()
	body := bytes.Repeat([]byte("x"), fingerprintRecordBodyLimit)
	release := make(chan struct{})
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", fmt.Sprint(1<<20))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer func() {
		close(release)
		secure.Close()
	}()

	tr, _, proxyURL := startProxy(t)
	tr.verifyFingerprintTLS = func(*x509.Certificate, x509.VerifyOptions) error { return nil }
	pin := &pinRoutes{routes: map[string]string{
		"target.example:443": strings.TrimPrefix(secure.URL, "https://"),
	}}
	client := pinnedFingerprintClient(t, tr, proxyURL, "42", pin)
	client.Timeout = 2 * time.Second
	resp, err := client.Get("https://target.example/fingerprint")
	if err != nil {
		t.Fatalf("fingerprint waited for the stalled response body: %v", err)
	}
	got, err := io.ReadAll(io.LimitReader(resp.Body, fingerprintRecordBodyLimit))
	resp.Body.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("bounded fingerprint body = %d bytes, err %v", len(got), err)
	}
	waitFor(t, "recorded bounded fingerprint stream", func() bool {
		var count int
		err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=? AND task_id=? AND status=? AND resp_len=?`,
			"target.example", "42", http.StatusOK, fingerprintRecordBodyLimit).Scan(&count)
		return err == nil && count == 1
	})
}

func TestPinnedFingerprintMidBodyFailureIsNotRecorded(t *testing.T) {
	t.Parallel()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("x"), 40<<10))
		w.(http.Flusher).Flush()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer origin.Close()

	tr, _, proxyURL := startProxy(t)
	pin := &pinRoutes{routes: map[string]string{"target.example:80": strings.TrimPrefix(origin.URL, "http://")}}
	originFailures := make(chan error, 1)
	client := pinnedFingerprintClientWithFailures(t, tr, proxyURL, "42", pin, nil, func(err error) {
		originFailures <- err
	})
	resp, err := client.Get("http://target.example/fingerprint")
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if readErr == nil {
		t.Fatal("abrupt origin close returned a complete fingerprint body")
	}
	select {
	case got := <-originFailures:
		if !errors.Is(got, readErr) {
			t.Fatalf("reported origin failure = %v, want %v", got, readErr)
		}
	case <-time.After(time.Second):
		t.Fatal("mid-body origin failure was not reported")
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, "target.example").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("mid-body origin failure recorded %d complete exchanges", count)
	}
}

func TestPinnedFingerprintClientDisconnectReleasesFlowState(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := bytes.Repeat([]byte("x"), 32<<10)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(chunk)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write(chunk)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer origin.Close()

	tr, s, proxyURL := startProxy(t)
	pin := &pinRoutes{routes: map[string]string{"target.example:80": strings.TrimPrefix(origin.URL, "http://")}}
	resp, err := pinnedFingerprintClient(t, tr, proxyURL, "42", pin).Get("http://target.example/fingerprint")
	if err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(resp.Body, one); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	time.Sleep(50 * time.Millisecond)
	close(release)

	empty := func(m *sync.Map) bool {
		empty := true
		m.Range(func(_, _ any) bool {
			empty = false
			return false
		})
		return empty
	}
	waitFor(t, "fingerprint flow cleanup after client disconnect", func() bool {
		return empty(&tr.flowTasks) && empty(&tr.flowStarts) && empty(&tr.fingerprintFlows) && empty(&s.bypass)
	})
	var count int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, "target.example").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("client-disconnected fingerprint recorded %d complete exchanges", count)
	}
}

func TestPinnedFingerprintBypassesRecorderRewrites(t *testing.T) {
	t.Parallel()
	gotMethod := make(chan string, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod <- r.Method
		_, _ = io.WriteString(w, "origin")
	}))
	defer target.Close()

	tr, _, proxyURL := startProxy(t)
	tr.SetRewriteRules(rules(t, nil, nil,
		rewrite.Rule{ID: 1, Phase: rewrite.PhaseRequest, Actions: []rewrite.Action{{Type: rewrite.ActionSetMethod, Value: http.MethodPost}}},
		rewrite.Rule{ID: 2, Phase: rewrite.PhaseResponse, Actions: []rewrite.Action{{Type: rewrite.ActionReplaceBody, Regex: "origin", Value: "rewritten"}}},
	))
	pin := &pinRoutes{routes: map[string]string{"target.example:80": strings.TrimPrefix(target.URL, "http://")}}
	resp, err := pinnedFingerprintClient(t, tr, proxyURL, "42", pin).Get("http://target.example/fingerprint")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	method := <-gotMethod
	if method != http.MethodGet || string(body) != "origin" {
		t.Fatalf("pinned fingerprint became method=%q body=%q", method, body)
	}
}

// The pin changes who checks the target, not the way out of this host: with a
// global egress proxy set, the address the pin approves is opened through it,
// as every other connection of the recording proxy is, so a target never sees
// the panel's own address.
func TestPinUpstreamOpensThroughTheGlobalProxy(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "plain %s", r.Host)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "secure %s", r.Host)
	}))
	defer secure.Close()
	plainAddr, secureAddr := strings.TrimPrefix(plain.URL, "http://"), strings.TrimPrefix(secure.URL, "https://")

	// The global egress proxy: it records each CONNECT and tunnels it.
	var mu sync.Mutex
	var connects []string
	global := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		connects = append(connects, r.Host+" "+r.Header.Get("Proxy-Authorization"))
		mu.Unlock()
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer up.Close()
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(up, client) }()
		_, _ = io.Copy(client, up)
	}))
	defer global.Close()

	tr, _, proxyURL := startProxy(t)
	gu, _ := url.Parse(global.URL)
	gu.User = url.UserPassword("u", "p")
	if err := tr.SetUpstreamProxy(gu.String()); err != nil {
		t.Fatal(err)
	}
	pin := &pinRoutes{routes: map[string]string{"pinned.example:80": plainAddr, "pinned.example:443": secureAddr}}
	client := pinnedClient(t, tr, proxyURL, pin)
	for _, tc := range []struct{ url, want string }{
		{"http://pinned.example/", "plain pinned.example"},
		{"https://pinned.example/", "secure pinned.example"},
	} {
		resp, err := client.Get(tc.url)
		if err != nil {
			t.Fatalf("%s: %v", tc.url, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != tc.want {
			t.Fatalf("%s: %d %q, want %q", tc.url, resp.StatusCode, body, tc.want)
		}
	}
	// "dTpw" is base64("u:p"): the proxy's own credentials, and the address
	// the pin approved, not the name the client asked for.
	mu.Lock()
	got := slices.Clone(connects)
	mu.Unlock()
	if want := []string{plainAddr + " Basic dTpw", secureAddr + " Basic dTpw"}; !slices.Equal(got, want) {
		t.Fatalf("the global egress proxy saw %q, want %q", got, want)
	}
}

// Once released, a pin opens nothing more: a connection that was pinned does
// not fall back to the recording proxy's own dial.
func TestPinUpstreamReleasedPinOpensNothing(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer plain.Close()
	addr := strings.TrimPrefix(plain.URL, "http://")
	pin := &pinRoutes{routes: map[string]string{"pinned.example:80": addr, "other.example:80": addr}}

	tr, _, proxyURL := startProxy(t)
	u, _ := url.Parse(proxyURL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	release, err := tr.PinUpstream(context.Background(), c.LocalAddr(), "", pin.dial)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	get := func(host string) (int, error) {
		if _, err := fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host); err != nil {
			return 0, err
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return 0, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	if got, err := get("pinned.example"); err != nil || got != http.StatusOK {
		t.Fatalf("pinned request: status %d, %v", got, err)
	}
	release()
	// The proxy answers with an error or closes the connection first.
	if got, err := get("other.example"); err == nil && got == http.StatusOK {
		t.Fatal("a request after the release was served")
	}
	if got := pin.seen(); !slices.Equal(got, []string{"pinned.example:80"}) {
		t.Fatalf("the pin dialled %q, want only the request before the release", got)
	}
}

// A pin for a connection the recording proxy does not know is an error: its
// first request would be served unpinned.
func TestPinUpstreamUnknownConnection(t *testing.T) {
	t.Parallel()
	tr, _, _ := startProxy(t)
	dial := func(context.Context, string, string, DialFunc) (net.Conn, error) { return nil, errors.New("unused") }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := tr.PinUpstream(ctx, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, "", dial); err == nil {
		t.Fatal("pinned a connection the recording proxy never accepted")
	}
	if _, err := tr.PinUpstream(context.Background(), nil, "", dial); err == nil {
		t.Fatal("pinned without a connection")
	}
	if _, err := tr.PinUpstream(context.Background(), &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, "", nil); err == nil {
		t.Fatal("pinned without a dialer")
	}
	// Nothing is left behind for a later connection from that address.
	if _, ok := tr.pinned.Load("127.0.0.1:9"); ok {
		t.Fatal("a failed pin stayed registered")
	}
}

// PinUpstream with a taskID stamps exchanges.task_id so ExchangeExistsForTask
// accepts the task's own citations while still rejecting foreign tasks and
// unowned exchanges.
func TestPinUpstreamAttributesTaskAndPassesExchangeExistsForTask(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok "+r.URL.Path)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls "+r.URL.Path)
	}))
	defer secure.Close()

	pin := &pinRoutes{routes: map[string]string{
		"pinned-task.example:80":  strings.TrimPrefix(plain.URL, "http://"),
		"pinned-task.example:443": strings.TrimPrefix(secure.URL, "https://"),
	}}
	tr, _, proxyURL := startProxy(t)

	client := pinnedClientForTask(t, tr, proxyURL, "42", pin)
	for _, target := range []string{"http://pinned-task.example/plain", "https://pinned-task.example/tls"} {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", target, resp.StatusCode)
		}
	}

	var plainID, tlsID string
	waitFor(t, "pinned task exchanges", func() bool {
		var pTask, tTask string
		err1 := tr.DB().QueryRow(`SELECT id, task_id FROM exchanges WHERE url='http://pinned-task.example/plain'`).Scan(&plainID, &pTask)
		err2 := tr.DB().QueryRow(`SELECT id, task_id FROM exchanges WHERE url='https://pinned-task.example/tls'`).Scan(&tlsID, &tTask)
		return err1 == nil && err2 == nil && pTask == "42" && tTask == "42"
	})

	ctx := context.Background()
	for name, id := range map[string]string{"plain": plainID, "tls": tlsID} {
		ok, err := tr.ExchangeExistsForTask(ctx, 42, id)
		if err != nil || !ok {
			t.Fatalf("%s: ExchangeExistsForTask(42, %s) = (%v, %v), want (true, nil)", name, id, ok, err)
		}
		okOther, err := tr.ExchangeExistsForTask(ctx, 99, id)
		if err != nil || okOther {
			t.Fatalf("%s: ExchangeExistsForTask(99, %s) = (%v, %v), want (false, nil)", name, id, okOther, err)
		}
	}

	// Unattributed PinUpstream (taskID="") records task_id="" and is still rejected.
	unownedClient := pinnedClientForTask(t, tr, proxyURL, "", pin)
	resp, err := unownedClient.Get("http://pinned-task.example/unowned")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	var unownedID, unownedTask string
	waitFor(t, "unowned pinned exchange", func() bool {
		err := tr.DB().QueryRow(`SELECT id, task_id FROM exchanges WHERE url='http://pinned-task.example/unowned'`).Scan(&unownedID, &unownedTask)
		return err == nil
	})
	if unownedTask != "" {
		t.Fatalf("unowned pinned exchange task_id = %q, want empty", unownedTask)
	}
	if ok, err := tr.ExchangeExistsForTask(ctx, 42, unownedID); err != nil || ok {
		t.Fatalf("ExchangeExistsForTask(42, unowned %s) = (%v, %v), want (false, nil)", unownedID, ok, err)
	}
}

// Local non-sandbox connections carrying TaskProxyURL credentials attribute
// exchanges to the signed task_id, never forward Proxy-Authorization to the
// target, and reject forged or unsigned credentials as unowned.
func TestTaskProxyURLAttributesLocalRequestsAndRejectsForgery(t *testing.T) {
	t.Parallel()
	var seenAuthMu sync.Mutex
	var seenAuth []string
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuthMu.Lock()
		seenAuth = append(seenAuth, r.Header.Get("Proxy-Authorization"))
		seenAuthMu.Unlock()
		_, _ = io.WriteString(w, "ok "+r.URL.Path)
	}))
	defer plain.Close()

	tr, _, proxyURL := startProxy(t)
	ctx := context.Background()

	// Paced local Bash URL (artex-pace) and unpaced local WebFetch URL (artex-task).
	for _, tc := range []struct {
		name  string
		paced bool
		path  string
	}{
		{"paced_bash", true, "/local-bash"},
		{"unpaced_webfetch", false, "/local-webfetch"},
	} {
		marked := tr.TaskProxyURL(proxyURL, "77", tc.paced)
		if marked == proxyURL {
			t.Fatalf("%s: TaskProxyURL did not mark %q", tc.name, proxyURL)
		}
		client := proxyClient(t, tr, marked)
		client.Transport.(*http.Transport).DisableKeepAlives = true
		resp, err := client.Get(plain.URL + tc.path)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		var id, gotTask string
		waitFor(t, tc.name+" exchange", func() bool {
			err := tr.DB().QueryRow(`SELECT id, task_id FROM exchanges WHERE url=?`, plain.URL+tc.path).Scan(&id, &gotTask)
			return err == nil
		})
		if gotTask != "77" {
			t.Fatalf("%s: task_id = %q, want 77", tc.name, gotTask)
		}
		if ok, err := tr.ExchangeExistsForTask(ctx, 77, id); err != nil || !ok {
			t.Fatalf("%s: ExchangeExistsForTask(77, %s) = (%v, %v), want true", tc.name, id, ok, err)
		}
		if ok, err := tr.ExchangeExistsForTask(ctx, 88, id); err != nil || ok {
			t.Fatalf("%s: ExchangeExistsForTask(88, %s) = (%v, %v), want false", tc.name, id, ok, err)
		}
	}

	// Forged task/pace credentials are refused with HTTP 407 and never recorded.
	// The legacy unsigned pace marker remains unattributed on loopback unless
	// strict auth is enabled.
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		user string
		pass string
		path string
	}{
		{"forged_task_sig", TaskMarkerUser, "77.00000000000000000000000000000000", "/forged-task"},
		{"forged_pace_sig", "artex-pace", "77.deadbeef", "/forged-pace"},
	} {
		fu := *u
		fu.User = url.UserPassword(tc.user, tc.pass)
		client := proxyClient(t, tr, fu.String())
		client.Transport.(*http.Transport).DisableKeepAlives = true
		resp, err := client.Get(plain.URL + tc.path)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("%s: status = %d, want 407", tc.name, resp.StatusCode)
		}
		var count int
		if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE url=?`, plain.URL+tc.path).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("%s: forged request was recorded (%d rows)", tc.name, count)
		}
	}

	// Legacy plain pace marker is rejected by default under RequireAuth, and
	// stays unowned (never attributed to task 77) when explicitly opted out.
	fu := *u
	fu.User = url.UserPassword("artex-pace", "artex-pace")
	client := proxyClient(t, tr, fu.String())
	client.Transport.(*http.Transport).DisableKeepAlives = true
	resp, err := client.Get(plain.URL + "/plain-pace-default")
	if err != nil {
		t.Fatalf("plain_pace_marker default: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("plain_pace_marker default: status = %d, want 407", resp.StatusCode)
	}

	tr.SetRequireAuth(false)
	resp, err = client.Get(plain.URL + "/plain-pace")
	if err != nil {
		t.Fatalf("plain_pace_marker: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("plain_pace_marker opt-out: status = %d, want 200", resp.StatusCode)
	}

	var id, gotTask string
	waitFor(t, "plain_pace_marker exchange", func() bool {
		err := tr.DB().QueryRow(`SELECT id, task_id FROM exchanges WHERE url=?`, plain.URL+"/plain-pace").Scan(&id, &gotTask)
		return err == nil
	})
	if gotTask != "" {
		t.Fatalf("plain_pace_marker: task_id = %q, want empty (unowned)", gotTask)
	}
	if ok, err := tr.ExchangeExistsForTask(ctx, 77, id); err != nil || ok {
		t.Fatalf("plain_pace_marker exchange accepted for task 77: (%v, %v)", ok, err)
	}

	// Proxy-Authorization must never leak to the target.
	seenAuthMu.Lock()
	defer seenAuthMu.Unlock()
	for i, hdr := range seenAuth {
		if hdr != "" {
			t.Fatalf("request %d leaked Proxy-Authorization %q to target", i, hdr)
		}
	}
}
