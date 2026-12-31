package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/internal/testnet"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic/rewrite"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// chainedWorker runs what a sandboxed worker's request crosses: the task's egress
// proxy, this recording proxy, and the direct leg of the egress proxy. send makes
// one plain-HTTP request as curl does, with its Host apart from the URL.
func chainedWorker(t *testing.T, tr *Traffic, recorder string) (send func(target, host string) (int, string)) {
	t.Helper()
	addr := chainedEgress(t, tr, recorder, "")
	return func(target, host string) (int, string) {
		t.Helper()
		return ask(t, addr, fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, host))
	}
}

// chainedEgress starts the egress proxy and its direct leg, both through the
// operator's proxy at upstream when it is set, and returns the address for workers.
func chainedEgress(t *testing.T, tr *Traffic, recorder, upstream string) string {
	t.Helper()
	logger := sandbox.NewEgressLogger("42", filepath.Join(t.TempDir(), "egress.jsonl"), io.Discard)
	t.Cleanup(func() { logger.Close() })
	pol, err := sandbox.NewEgressPolicy("42", nil, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if upstream != "" {
		if err := pol.UseUpstreamProxy(context.Background(), upstream); err != nil {
			t.Fatal(err)
		}
	}
	serve := func(p *sandbox.EgressProxy) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- p.ListenAndServe(ctx, addr, "") }()
		t.Cleanup(func() { stop(); <-done })
		testnet.WaitListening(t, addr)
		return addr
	}
	direct := sandbox.NewEgressProxy(pol)
	direct.LogPrefix, direct.FromRecorder = "capture-", true
	direct.CaptureDirectToken = tr.CaptureToken()
	port, err := net.ResolveTCPAddr("tcp", serve(direct))
	if err != nil {
		t.Fatal(err)
	}
	worker := sandbox.NewEgressProxy(pol)
	worker.Capture = &sandbox.CaptureChain{Upstream: strings.TrimPrefix(recorder, "http://"), DirectPort: port.Port, Token: tr.CaptureToken(), TaskID: "42"}
	return serve(worker)
}

// ask sends one raw request to the proxy at addr.
func ask(t *testing.T, addr, request string) (int, string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = io.WriteString(c, request)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// A failure of the operator's upstream proxy is not one of the target: it is
// neither reported nor stored, and interception goes on. A target that refuses the
// connection behind a working upstream proxy is still reported.
func TestUpstreamProxyFailureIsNotATransportFailureOfTheTarget(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	// Loopback is refused as the address of an upstream proxy.
	var own string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !sandbox.IsNeverAllowedIP(p.Addr()) {
			own = p.Addr().String()
		}
	}
	if own == "" {
		t.Skip("this host has no address besides loopback")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(own, "0"))
	if err != nil {
		t.Skipf("no listener on %s: %v", own, err)
	}
	defer ln.Close()
	var reply atomic.Uint32 // the SOCKS5 reply to every connect request
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 64)
				_, _ = c.Read(b)
				_, _ = c.Write([]byte{5, 0})
				_, _ = c.Read(b)
				_, _ = c.Write([]byte{5, byte(reply.Load()), 0, 1, 0, 0, 0, 0, 0, 0})
			}()
		}
	}()

	tr, _, recorder := startProxy(t)
	seen := make(chan Observed, 16)
	tr.AddTransportObserver(func(o Observed) { seen <- o })
	addr := chainedEgress(t, tr, recorder, "socks5://"+ln.Addr().String())
	for _, c := range []struct {
		reply  uint32
		target bool
	}{{1, false}, {5, true}} { // general failure; connection refused by the target
		reply.Store(c.reply)
		for name, request := range map[string]string{
			"plain HTTP":    "GET http://127.0.0.1:81/a HTTP/1.1\r\nHost: 127.0.0.1:81\r\nConnection: close\r\n\r\n",
			"a Host apart":  "POST http://127.0.0.1:81/b HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\nContent-Length: 300000\r\n\r\n" + strings.Repeat("x", 300000),
			"HTTPS CONNECT": "CONNECT 127.0.0.1:81 HTTP/1.1\r\nHost: 127.0.0.1:81\r\n\r\n",
			"a large body":  "PUT http://127.0.0.1:81/c HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\nContent-Length: 16000000\r\n\r\n" + strings.Repeat("x", 16000000),
		} {
			if c.target && name == "a large body" {
				continue // the client may lose the answer to a body that nobody reads
			}
			if code, _ := ask(t, addr, request); code != http.StatusBadGateway {
				t.Errorf("reply %d, %s: status %d, want 502", c.reply, name, code)
			}
			// The recorder reports before it answers.
			var got []Observed
			for len(seen) > 0 {
				got = append(got, <-seen)
			}
			if want := map[bool]int{true: 1}[c.target]; len(got) != want {
				t.Errorf("reply %d, %s: %d transport failures of the target, want %d: %+v", c.reply, name, len(got), want, got)
			}
			if tr.tunneling("127.0.0.1") {
				t.Errorf("reply %d, %s: the host is no longer intercepted", c.reply, name)
				tr.pass.Delete("127.0.0.1")
			}
		}
	}
	time.Sleep(100 * time.Millisecond)
	var n int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d exchanges stored (%v)", n, err)
	}

	// The text in a URL is not the answer of the direct leg.
	if upstreamProxyFailed(&url.Error{Op: "Get", URL: "http://a.example/" + upstreamProxyLine, Err: io.EOF}) {
		t.Error("a target can hide its failures behind a URL")
	}
}

func hostOrigin(t *testing.T) (origin *httptest.Server, got func() string) {
	t.Helper()
	seen := make(chan string, 8)
	origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := r.Host + "|" + r.Header.Get("Authorization") + "|" + r.Header.Get("X-Test")
		if r.Header.Get("Proxy-Authorization") != "" {
			s += "|proxy credentials"
		}
		seen <- s
		_, _ = io.WriteString(w, "site "+r.Host)
	}))
	t.Cleanup(origin.Close)
	return origin, func() string {
		select {
		case s := <-seen:
			return s
		default:
			return ""
		}
	}
}

// Every HTTPS request of a task carries its task id at the recording proxy, so
// the per-run caps (which key on the task id) apply to HTTPS too. The chained
// marker names task 42; the stored HTTPS exchange is attributed to it.
func TestChainedHTTPSExchangeCarriesTaskID(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls "+r.URL.Path)
	}))
	defer secure.Close()
	tr, _, recorder := startProxy(t)
	front := chainedEgress(t, tr, recorder, "")

	pu, _ := url.Parse("http://" + front)
	client := &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(pu),
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}, Timeout: 10 * time.Second}

	resp, err := client.Get(secure.URL + "/secure-path")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "tls /secure-path" {
		t.Fatalf("HTTPS through the chain: %d %q", resp.StatusCode, body)
	}

	var task, u string
	waitFor(t, "stored https exchange", func() bool {
		return tr.DB().QueryRow(`SELECT task_id, url FROM exchanges WHERE url LIKE 'https://%/secure-path'`).Scan(&task, &u) == nil
	})
	if task != "42" {
		t.Fatalf("HTTPS exchange %q stored for task %q, want 42: without the task id the per-run caps are skipped", u, task)
	}
}

// A worker's Host override crosses the capture chain. The target gets it, the
// exchange is stored under the address that answered, and Replay goes back there.
func TestCaptureChainKeepsTheHostHeader(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	origin, got := hostOrigin(t)
	tr, _, recorder := startProxy(t)
	send := chainedWorker(t, tr, recorder)
	authority := strings.TrimPrefix(origin.URL, "http://")

	stored := func(path string) (u, head, task string) {
		t.Helper()
		waitFor(t, "exchange "+path, func() bool {
			return tr.DB().QueryRow(`SELECT e.url, b.req_head, e.task_id FROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.url LIKE '%'||?`, path).Scan(&u, &head, &task) == nil
		})
		return u, head, task
	}
	for i, host := range []string{"app.example.test", "App.Example.test:8080", authority} {
		path := fmt.Sprintf("/v%d?q=1", i)
		if code, body := send(origin.URL+path, host); code != 200 || body != "site "+host {
			t.Fatalf("%s: %d %q", host, code, body)
		}
		if s := got(); s != host+"||" {
			t.Fatalf("%s: the target got %q", host, s)
		}
		u, head, task := stored(path)
		if u != origin.URL+path || task != "42" {
			t.Errorf("%s: stored under %q for task %q, want %q for 42", host, u, task, origin.URL+path)
		}
		if strings.Count(strings.ToLower(head), "\nhost: ") != 1 || !strings.Contains(head, "\nHost: "+host+"\n") || strings.Contains(strings.ToLower(head), "proxy-") {
			t.Errorf("%s: stored head %q", host, head)
		}
	}

	// Replay sends the stored URL to the server that answered. It still refuses a
	// Host that is not the URL's, and does not send it anywhere else.
	u, _, _ := stored("/v0?q=1")
	if res, err := tr.Replay(context.Background(), ReplayRequest{Method: "GET", URL: u}); err != nil || res.Status != 200 {
		t.Fatalf("replay: %+v %v", res, err)
	}
	if s := got(); s != authority+"||" {
		t.Fatalf("replay reached %q, want %s", s, authority)
	}
	_, err := tr.Replay(context.Background(), ReplayRequest{Method: "GET", URL: u, Headers: []ReplayHeader{{Name: "Host", Value: "app.example.test"}}})
	if !errors.Is(err, ErrReplayInvalid) || got() != "" {
		t.Fatalf("replay with another Host: %v", err)
	}

	// Without an answer of the target there is nothing to store.
	origin.Close()
	if code, _ := send(origin.URL+"/down", "app.example.test"); code != http.StatusBadGateway {
		t.Errorf("target down: status %d, want 502", code)
	}
	time.Sleep(100 * time.Millisecond)
	var n int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE url LIKE '%/down'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("target down: %d exchanges stored (%v)", n, err)
	}
}

// A rule's credential does not leave with a Host that is not the authority of the
// URL, whichever of the two the rule names.
func TestCredentialRulesAndTheHostOverride(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	origin, got := hostOrigin(t)
	tr, _, recorder := startProxy(t)
	send := chainedWorker(t, tr, recorder)
	authority := strings.TrimPrefix(origin.URL, "http://")
	_, port, _ := net.SplitHostPort(authority)
	const vhost = "app.example.test"
	set := func(host, name, value string) {
		tr.SetRewriteRules(rules(t, nil, nil, rewrite.Rule{ID: 7, Phase: rewrite.PhaseRequest, Matchers: rewrite.Matchers{Host: host},
			Actions: []rewrite.Action{{Type: rewrite.ActionSetHeader, Name: name, Value: value}}}))
	}
	for _, c := range []struct {
		rule, host string
		code       int
		want       string
	}{
		{"http://127.0.0.1", authority, 200, authority + "|Bearer k|"},
		{"http://127.0.0.1", "127.0.0.1", 200, "127.0.0.1|Bearer k|"},
		{"http://127.0.0.1", vhost, 421, ""},
		{"http://" + vhost, vhost, 421, ""},
		{"http://*.example.test", vhost + ":" + port, 421, ""},
		{"http://other.example", vhost, 200, vhost + "||"},
	} {
		set(c.rule, "Authorization", "Bearer k")
		code, body := send(origin.URL+"/", c.host)
		if s := got(); code != c.code || s != c.want {
			t.Errorf("rule for %s, Host %s: %d, the target got %q; want %d %q", c.rule, c.host, code, s, c.code, c.want)
		}
		if c.code == 421 && (!strings.Contains(body, "rule 7") || !strings.Contains(body, vhost) || strings.Contains(body, "Bearer")) {
			t.Errorf("rule for %s: refusal %q", c.rule, body)
		}
	}
	set("127.0.0.1", "X-Test", "1")
	if code, _ := send(origin.URL+"/", vhost); code != 200 || got() != vhost+"||1" {
		t.Errorf("an ordinary rule: %d", code)
	}
	set("http://"+vhost, "X-Test", "1")
	if code, _ := send(origin.URL+"/", vhost); code != 200 || got() != vhost+"||" {
		t.Errorf("an ordinary rule for the virtual host: %d", code)
	}
}

func TestMarkerHost(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	for _, c := range []struct {
		pass, host string
		ok         bool
	}{
		{"3129:tok", "", true},
		{"3129:tok:42:abcd", "", true},
		{"3129:tok:42::" + enc([]byte("a.example:81")), "a.example:81", true},
		{"3129:tok:::" + enc([]byte("a.example")), "a.example", true},
		{"3129:tok:::", "", false},
		{"3129:tok:::!", "", false},
		{"3129:tok:::" + enc([]byte("a example")), "", false},
		{"3129:tok:::" + enc([]byte("a.example\r\nX: 1")), "", false},
	} {
		auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser+":"+c.pass))
		if host, ok := markerHost(auth); host != c.host || ok != c.ok {
			t.Errorf("%q: %q %v, want %q %v", c.pass, host, ok, c.host, c.ok)
		}
		req := &http.Request{Method: http.MethodGet, URL: &url.URL{Host: "192.0.2.1"}, Host: "192.0.2.1"}
		if ok, err := restoreHost(&upstreamRoute{chained: true}, req, auth); ok != c.ok || (err == nil) != c.ok || ok && hostOverride(req) != c.host {
			t.Errorf("%q: restored %v %v, Host %q", c.pass, ok, err, req.Host)
		}
	}
	// Neither an unmarked connection nor a CONNECT takes a Host from a marker.
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser+":3129:tok:::"+enc([]byte("a.example"))))
	leg := &url.URL{Scheme: "http", Host: "10.0.0.1:3129"}
	for _, c := range []struct {
		method  string
		chained bool
	}{{http.MethodGet, false}, {http.MethodConnect, true}} {
		req := &http.Request{Method: c.method, URL: &url.URL{Host: "192.0.2.1"}, Host: "192.0.2.1"}
		if ok, err := restoreHost(&upstreamRoute{chained: c.chained}, req, auth); !ok || err != nil || req.Host != "192.0.2.1" {
			t.Errorf("%s chained=%v: %v %v, Host %q", c.method, c.chained, ok, err, req.Host)
		}
	}
	// legFor carries the capture token to the direct leg on every chained request,
	// with the Host override in the same marker when the request names another
	// authority. A leg that is not a direct leg is returned unchanged.
	wantCred := func(got *url.URL, host string) bool {
		if got == nil || got.User == nil || got.Host != leg.Host || leg.User != nil {
			return false
		}
		pw, _ := got.User.Password()
		return got.User.Username() == HostOverrideUser && pw == directLegPass(host, "tok")
	}
	req := &http.Request{Method: http.MethodGet, URL: &url.URL{Host: "192.0.2.1"}, Host: "a.example"}
	if got := (&upstreamRoute{leg: leg}).legFor(req); got != leg {
		t.Errorf("a leg that is not a direct leg got the token: %v", got)
	}
	if got := (&upstreamRoute{leg: leg, chained: true, directToken: "tok"}).legFor(req); !wantCred(got, "a.example") {
		t.Errorf("direct leg with a Host override: %v (shared one: %v)", got, leg)
	}
	if HostOverrideUser != sandbox.HostOverrideUser {
		t.Error("the two sides of the direct leg use different names")
	}
	same := &http.Request{Method: http.MethodGet, URL: &url.URL{Host: "a.example"}, Host: "a.example"}
	if got := (&upstreamRoute{leg: leg, chained: true, directToken: "tok"}).legFor(same); got == leg || !wantCred(got, "") {
		t.Errorf("a chained request with no Host override still carries the token: %v", got)
	}
	if got := hostOverride(&http.Request{Method: http.MethodConnect, URL: &url.URL{Host: "192.0.2.1:443"}, Host: "a.example"}); got != "" {
		t.Errorf("a CONNECT has the Host %q", got)
	}
	call := strings.Repeat("ab", 8)
	marker := "Basic " + base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser+":3129:tok:42:"+call+":"+enc([]byte("a.example"))))
	if got, task, tok, _ := (&Traffic{captureToken: "tok"}).captureDirectLeg(marker, "172.30.0.7:40000"); got == nil || task != "42" || tok != call {
		t.Errorf("marker with a host: leg %v, task %q, call token %q", got, task, tok)
	}
	if hostOverride(nil) != "" || misdirected(&mproxy.Flow{Request: &mproxy.Request{URL: req.URL}}) {
		t.Error("a flow without its client request has a Host of its own")
	}
}
