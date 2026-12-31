package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// These tests cover the second LINE review: base_url authority checks, the
// same-origin redirect policy, and keeping the title when a link is very long.

const (
	hardeningUser   = "alice"
	hardeningSecret = "s3cr3tPW"
)

func lineCfg(base string) map[string]any {
	return map[string]any{"channel_access_token": "tok", "to": "U123", "base_url": base}
}

// ---------------------------------------------------------------------------
// 1. base_url: embedded credentials, empty host names and invalid ports
// ---------------------------------------------------------------------------

func TestLineValidateRejectsUnsafeBaseURL(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		// embedded credentials: base_url is not a secret field, so MaskConfig
		// would hand a password in it back to the UI verbatim.
		"user and password":          "https://" + hardeningUser + ":" + hardeningSecret + "@proxy.example.com",
		"user only":                  "https://" + hardeningUser + "@proxy.example.com",
		"password only":              "https://:" + hardeningSecret + "@proxy.example.com",
		"empty userinfo":             "https://@proxy.example.com",
		"credentials on loopback":    "http://" + hardeningUser + ":" + hardeningSecret + "@localhost:8080",
		"credentials on IPv6":        "https://" + hardeningUser + ":" + hardeningSecret + "@[2001:db8::1]:8443",
		"credentials with prefix":    "https://" + hardeningUser + ":" + hardeningSecret + "@proxy.example.com/api",
		"percent-encoded credential": "https://" + hardeningUser + ":%73" + hardeningSecret[1:] + "@proxy.example.com",
		// empty host names: ":443" is a non-empty authority with no host.
		"port without host":        "https://:443",
		"port without host + path": "https://:443/prefix",
		"http port without host":   "http://:8080",
		"no authority":             "https://",
		"no authority + path":      "https:///v2",
		// ports outside 1-65535, or an empty port after the colon.
		"port 0":            "https://proxy.example.com:0",
		"port 65536":        "https://proxy.example.com:65536",
		"port 99999":        "https://proxy.example.com:99999",
		"empty port":        "https://proxy.example.com:",
		"IPv6 port 70000":   "https://[2001:db8::1]:70000",
		"IPv6 empty port":   "https://[2001:db8::1]:",
		"loopback port 0":   "http://127.0.0.1:0",
		"negative port":     "https://proxy.example.com:-1",
		"non-numeric port":  "https://proxy.example.com:abc",
		"long-digit port":   "https://proxy.example.com:000000443000",
		"port with sign":    "https://proxy.example.com:+443",
		"empty port + path": "https://proxy.example.com:/api",
	}
	for name, base := range cases {
		t.Run(name, func(t *testing.T) {
			err := (lineChannel{}).Validate(lineCfg(base))
			if err == nil {
				t.Fatalf("base_url %q should be rejected", base)
			}
			// A rejection must not repeat the credential back into the API
			// response or a log.
			for _, secret := range []string{hardeningSecret, hardeningSecret[1:], hardeningUser} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error for %q echoes %q: %v", base, secret, err)
				}
			}
		})
	}
}

func TestLineValidateRejectionReasons(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"https://" + hardeningUser + ":" + hardeningSecret + "@proxy.example.com": "user name or password",
		"https://:443":                     "missing host name",
		"https:///v2":                      "missing host name",
		"https://proxy.example.com:0":      "between 1 and 65535",
		"https://proxy.example.com:65536":  "between 1 and 65535",
		"https://proxy.example.com:":       "between 1 and 65535",
		"https://[2001:db8::1]:70000/push": "between 1 and 65535",
	}
	for base, want := range cases {
		err := (lineChannel{}).Validate(lineCfg(base))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Validate(%q) = %v, want an error mentioning %q", base, err, want)
		}
	}
}

func TestLineValidateAcceptsWellFormedBaseURL(t *testing.T) {
	t.Parallel()
	for _, base := range []string{
		"https://api.line.me",
		"https://proxy.example.com/prefix",
		"https://proxy.example.com:1",
		"https://proxy.example.com:443",
		"https://proxy.example.com:8443/api",
		"https://proxy.example.com:65535",
		"https://Proxy.Example.COM",
		"https://[2001:db8::1]",
		"https://[2001:db8::1]:443/api",
		"http://localhost:8080",
		"http://127.0.0.1:1",
		"http://[::1]:65535",
	} {
		if err := (lineChannel{}).Validate(lineCfg(base)); err != nil {
			t.Errorf("base_url %q should be accepted, got %v", base, err)
		}
	}
}

// Send re-validates, so a config stored before this check cannot deliver
// through a base_url with credentials, and nothing is sent.
func TestLineSendRefusesBaseURLWithCredentials(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	u.User = url.UserPassword(hardeningUser, hardeningSecret)

	_, err := (lineChannel{}).Send(context.Background(), lineCfg(u.String()), singleMsg())
	if err == nil {
		t.Fatal("Send with credentials in base_url should fail")
	}
	if !IsPermanent(err) {
		t.Errorf("a config error should be permanent, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("server received %d request(s); nothing should be sent", hits.Load())
	}
	assertNoSecret(t, err.Error(), hardeningSecret)
}

// ---------------------------------------------------------------------------
// 2. Redirects: same scheme, host and port only
// ---------------------------------------------------------------------------

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

func redirectReq(t *testing.T, target string) *http.Request {
	t.Helper()
	return &http.Request{URL: mustURL(t, target)}
}

func TestSameOriginRedirectPolicy(t *testing.T) {
	t.Parallel()
	allowed := [][2]string{
		{"https://api.example.com/v2/push", "https://api.example.com/v2/push/"},
		{"https://api.example.com/a", "https://api.example.com:443/b"},
		{"https://api.example.com:443/a", "https://api.example.com/b"},
		{"HTTPS://API.EXAMPLE.COM/a", "https://api.example.com/b"},
		{"http://localhost:8080/a", "http://localhost:8080/b"},
		{"http://localhost/a", "http://localhost:80/b"},
		{"https://[2001:db8::1]:8443/a", "https://[2001:db8::1]:8443/b"},
	}
	for _, c := range allowed {
		via := []*http.Request{redirectReq(t, c[0])}
		if err := sameOriginRedirect(redirectReq(t, c[1]), via); err != nil {
			t.Errorf("%s -> %s should be allowed, got %v", c[0], c[1], err)
		}
	}
	refused := [][2]string{
		// the review case: same host, https down to http.
		{"https://api.example.com/v2/push", "http://api.example.com/v2/push"},
		{"https://api.example.com/a", "http://api.example.com:443/a"},
		{"https://api.example.com:8443/a", "http://api.example.com:8443/a"},
		{"https://localhost:8443/a", "http://localhost:8443/a"},
		{"https://[2001:db8::1]/a", "http://[2001:db8::1]/a"},
		// upgrades change the origin too.
		{"http://localhost:8080/a", "https://localhost:8080/a"},
		// port changes.
		{"https://api.example.com/a", "https://api.example.com:8443/a"},
		{"https://api.example.com:443/a", "https://api.example.com:4443/a"},
		// host changes.
		{"https://api.example.com/a", "https://evil.example/a"},
		{"https://api.example.com/a", "https://api.example.com.evil.example/a"},
		{"https://api.example.com/a", "https://sub.api.example.com/a"},
		{"https://127.0.0.1:8443/a", "https://localhost:8443/a"},
	}
	for _, c := range refused {
		via := []*http.Request{redirectReq(t, c[0])}
		if err := sameOriginRedirect(redirectReq(t, c[1]), via); err == nil {
			t.Errorf("%s -> %s should be refused", c[0], c[1])
		}
	}
}

// Each hop is compared with the first request, so a chain that stays on the
// origin for one hop cannot then step away.
func TestSameOriginRedirectComparesWithFirstRequest(t *testing.T) {
	t.Parallel()
	via := []*http.Request{
		redirectReq(t, "https://api.example.com/a"),
		redirectReq(t, "https://api.example.com/b"),
	}
	if err := sameOriginRedirect(redirectReq(t, "http://api.example.com/c"), via); err == nil {
		t.Error("a downgrade on the second hop should be refused")
	}
	if err := sameOriginRedirect(redirectReq(t, "https://api.example.com/c"), via); err != nil {
		t.Errorf("a same-origin second hop should be allowed, got %v", err)
	}
}

func TestSameOriginRedirectLimitsHops(t *testing.T) {
	t.Parallel()
	via := make([]*http.Request, 5)
	for i := range via {
		via[i] = redirectReq(t, "https://api.example.com/x")
	}
	if err := sameOriginRedirect(redirectReq(t, "https://api.example.com/y"), via); err == nil {
		t.Error("a sixth hop should be refused")
	}
}

func TestSameOriginRedirectErrorOmitsSecrets(t *testing.T) {
	t.Parallel()
	via := []*http.Request{redirectReq(t, "https://api.example.com/v2/push")}
	target := "https://" + hardeningUser + ":" + hardeningSecret + "@evil.example/steal?token=" + leakProbeToken
	err := sameOriginRedirect(redirectReq(t, target), via)
	if err == nil {
		t.Fatal("a cross-origin redirect should be refused")
	}
	for _, secret := range []string{hardeningUser, hardeningSecret, leakProbeToken, "/steal"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("redirect error echoes %q: %v", secret, err)
		}
	}
}

// The shared client enforces sameOriginRedirect (same scheme, host, and effective port).
func TestSharedClientRedirectPolicySameOrigin(t *testing.T) {
	via := []*http.Request{redirectReq(t, "https://hook.example.com/send")}
	if err := httpClient.CheckRedirect(redirectReq(t, "https://hook.example.com/send/"), via); err != nil {
		t.Errorf("shared client should allow a same-origin redirect, got %v", err)
	}
	if err := httpClient.CheckRedirect(redirectReq(t, "https://hook.example.com:443/send/"), via); err != nil {
		t.Errorf("shared client should allow a same-origin default-port redirect, got %v", err)
	}
	if err := httpClient.CheckRedirect(redirectReq(t, "http://hook.example.com/send"), via); err == nil {
		t.Error("shared client should refuse a scheme-downgrading redirect")
	}
	if err := httpClient.CheckRedirect(redirectReq(t, "https://hook.example.com:8443/send"), via); err == nil {
		t.Error("shared client should refuse a cross-port redirect")
	}
	if err := httpClient.CheckRedirect(redirectReq(t, "https://other.example.com/send"), via); err == nil {
		t.Error("shared client should refuse a cross-host redirect")
	}
	if sameOriginClient.Transport != notifyTransport {
		t.Error("sameOriginClient should use the guarded notify transport")
	}
	if sameOriginClient.Timeout != httpClient.Timeout {
		t.Errorf("sameOriginClient timeout = %v, want %v", sameOriginClient.Timeout, httpClient.Timeout)
	}
}

// trustTLSServer makes sameOriginClient trust srv's test certificate for the
// duration of the test. It clones notifyTransport so the dial guard stays on.
func trustTLSServer(t *testing.T, srv *httptest.Server) {
	t.Helper()
	tr := notifyTransport.Clone()
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	old := sameOriginClient.Transport
	sameOriginClient.Transport = tr
	t.Cleanup(func() { sameOriginClient.Transport = old })
}

// End to end: an HTTPS endpoint that redirects to plain HTTP must not receive a
// second request carrying the token. This is the review's downgrade case.
func TestLineRefusesHTTPSToHTTPRedirect(t *testing.T) {
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			var hits atomic.Int32
			var sawAuth atomic.Bool
			plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Header.Get("Authorization") != "" {
					sawAuth.Store(true)
				}
				_, _ = io.WriteString(w, "{}")
			}))
			t.Cleanup(plain.Close)
			secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, plain.URL+r.URL.Path, code)
			}))
			t.Cleanup(secure.Close)
			trustTLSServer(t, secure)

			cfg := map[string]any{"channel_access_token": leakProbeToken, "to": "U123", "base_url": secure.URL}
			_, err := (lineChannel{}).Send(context.Background(), cfg, singleMsg())
			if err == nil {
				t.Fatal("an https -> http redirect should fail the send")
			}
			if !strings.Contains(err.Error(), "different origin") {
				t.Errorf("error should name the refused redirect, got %v", err)
			}
			if hits.Load() != 0 || sawAuth.Load() {
				t.Fatalf("plain-HTTP target was reached (hits=%d, auth=%v): the token left over cleartext", hits.Load(), sawAuth.Load())
			}
			assertNoSecret(t, err.Error(), leakProbeToken)
		})
	}
}

// dualProtocolListener serves TLS and plain HTTP on one port, choosing by the
// first byte of each connection (0x16 starts a TLS handshake). It lets a test
// redirect https://127.0.0.1:P to http://127.0.0.1:P, the review's exact
// downgrade: same host, same port, only the scheme changes.
type dualProtocolListener struct {
	net.Listener
	tlsConfig *tls.Config
}

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (l dualProtocolListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(c)
	first, err := r.Peek(1)
	if err != nil {
		return peekedConn{c, r}, nil
	}
	pc := peekedConn{c, r}
	if first[0] == 0x16 {
		return tls.Server(pc, l.tlsConfig), nil
	}
	return pc, nil
}

func TestLineRefusesSchemeOnlyDowngradeOnSamePort(t *testing.T) {
	// Borrow httptest's certificate (valid for 127.0.0.1) and its trust pool.
	certSrc := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certSrc.Close)
	trustTLSServer(t, certSrc)

	var plainHits atomic.Int32
	var plainAuth atomic.Value
	var tlsHits atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			tlsHits.Add(1)
			// Same host and port, scheme dropped to http.
			http.Redirect(w, r, "http://"+r.Host+r.URL.Path, http.StatusTemporaryRedirect)
			return
		}
		plainHits.Add(1)
		plainAuth.Store(r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, "{}")
	})}
	go func() { _ = srv.Serve(dualProtocolListener{ln, certSrc.TLS}) }()
	t.Cleanup(func() { _ = srv.Close() })
	base := "https://" + ln.Addr().String()

	// Sanity check: the listener really answers plain HTTP on the same port,
	// so a refusal below comes from the redirect policy, not a dead endpoint.
	resp, err := http.Get("http://" + ln.Addr().String() + "/probe")
	if err != nil {
		t.Fatalf("plain HTTP on the shared port: %v", err)
	}
	resp.Body.Close()
	plainHits.Store(0)

	cfg := map[string]any{"channel_access_token": leakProbeToken, "to": "U123", "base_url": base}
	_, err = (lineChannel{}).Send(context.Background(), cfg, singleMsg())
	if tlsHits.Load() != 1 {
		t.Fatalf("expected exactly one TLS request, got %d", tlsHits.Load())
	}
	if err == nil {
		t.Fatal("an https -> http redirect on the same host and port should fail the send")
	}
	if plainHits.Load() != 0 {
		t.Fatalf("plain HTTP was reached on the same port (Authorization=%q): the token went out in clear text", plainAuth.Load())
	}
	assertNoSecret(t, err.Error(), leakProbeToken)
}

func TestLineRefusesRedirectToAnotherPortOnSameHost(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(other.Close)
	first := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(first.Close)
	// Both servers share one test CA, so trusting one trusts both.
	trustTLSServer(t, first)

	_, err := (lineChannel{}).Send(context.Background(), lineCfg(first.URL), singleMsg())
	if err == nil {
		t.Fatal("a redirect to another port should fail the send")
	}
	if hits.Load() != 0 {
		t.Fatalf("the other port was reached %d time(s)", hits.Load())
	}
}

// A same-origin redirect (e.g. a reverse proxy adding a trailing slash) still
// works, with the token and the POST body intact.
func TestLineFollowsSameOriginRedirect(t *testing.T) {
	var gotAuth string
	var gotBody map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/") {
			http.Redirect(w, r, r.URL.Path+"/", http.StatusTemporaryRedirect)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(srv.Close)
	trustTLSServer(t, srv)

	kept, err := (lineChannel{}).Send(context.Background(), lineCfg(srv.URL), singleMsg())
	if err != nil {
		t.Fatalf("a same-origin redirect should be followed, got %v", err)
	}
	if kept != 1 {
		t.Errorf("kept = %d, want 1", kept)
	}
	if gotAuth != "Bearer tok" {
		t.Errorf("Authorization after redirect = %q, want %q", gotAuth, "Bearer tok")
	}
	if gotBody["to"] != "U123" {
		t.Errorf("POST body was not resent on the 307: %v", gotBody)
	}
}

// ---------------------------------------------------------------------------
// 3. A very long link must not push the title out of the message
// ---------------------------------------------------------------------------

const detailPrefix = "\n\nView details: "

// longDetailMsg returns singleMsg with a DetailURL sized so the whole link tail
// is tailUnits UTF-16 units.
func longDetailMsg(tailUnits int) Message {
	m := singleMsg()
	base := "https://artex.local/x?"
	m.Items[0].DetailURL = base + strings.Repeat("a", tailUnits-utf16Size(detailPrefix)-utf16Size(base))
	return m
}

func assertFits(t *testing.T, text string) {
	t.Helper()
	if n := utf16Size(text); n > lineTextLimit {
		t.Fatalf("text is %d UTF-16 units, over the %d limit", n, lineTextLimit)
	}
}

func TestLineLongDetailLinkKeepsTitle(t *testing.T) {
	t.Parallel()
	// The review's case: a link around 4,883 units, which used to leave the
	// body 17 units and cut the title.
	m := longDetailMsg(4883)
	title := markdownTitle(m)
	text, kept := lineText(m)
	assertFits(t, text)
	if kept != 1 {
		t.Errorf("kept = %d, want 1", kept)
	}
	if !strings.HasPrefix(text, title) {
		t.Fatalf("title %q was cut; text starts %q", title, text[:min(len(text), 80)])
	}
	if strings.Contains(text, "View details:") {
		t.Error("a link that does not fit beside the title should be dropped, not cut")
	}
	// With the link gone the rest of the body has room again.
	if !strings.Contains(text, "Summary:") {
		t.Errorf("summary missing after dropping the link: %q", text)
	}
}

// At the exact boundary the link is kept whole; one unit more and it is
// dropped. The title survives both ways.
func TestLineDetailLinkBoundary(t *testing.T) {
	t.Parallel()
	title := markdownTitle(singleMsg())
	fits := lineTextLimit - utf16Size(title)

	text, _ := lineText(longDetailMsg(fits))
	assertFits(t, text)
	if !strings.HasPrefix(text, title) {
		t.Errorf("title cut at the boundary: %q", text[:min(len(text), 80)])
	}
	if !strings.Contains(text, "View details: https://artex.local/x?") {
		t.Error("a link that fits exactly beside the title should be kept")
	}

	text, _ = lineText(longDetailMsg(fits + 1))
	assertFits(t, text)
	if !strings.HasPrefix(text, title) {
		t.Errorf("title cut one past the boundary: %q", text[:min(len(text), 80)])
	}
	if strings.Contains(text, "View details:") {
		t.Error("a link one unit too long should be dropped")
	}
}

// Every link length from empty to past the limit: the message always fits,
// always starts with the title, and the link is either whole or absent.
func TestLineDetailLinkAllLengths(t *testing.T) {
	t.Parallel()
	m := singleMsg()
	title := markdownTitle(m)
	minTail := utf16Size(detailPrefix) + utf16Size("https://artex.local/x?")
	for units := minTail; units <= lineTextLimit+100; units++ {
		m := longDetailMsg(units)
		link := detailPrefix + m.Items[0].DetailURL
		text, kept := lineText(m)
		if n := utf16Size(text); n > lineTextLimit {
			t.Fatalf("tail %d: text is %d units, over the limit", units, n)
		}
		if !strings.HasPrefix(text, title) {
			t.Fatalf("tail %d: title cut", units)
		}
		if kept != 1 {
			t.Fatalf("tail %d: kept = %d", units, kept)
		}
		hasLink := strings.Contains(text, "View details:")
		if hasLink && !strings.HasSuffix(text, link) {
			t.Fatalf("tail %d: link was shortened instead of kept whole or dropped", units)
		}
	}
}

// LINE counts an emoji outside the BMP as two units; the reservation must use
// the same measure.
func TestLineLongEmojiLinkKeepsTitle(t *testing.T) {
	t.Parallel()
	m := singleMsg()
	// 36 units of prefix + 2,417 emoji = a 4,870-unit tail (2,453 runes). A
	// rune count would think 2,447 units remain for the body; there are 30.
	m.Items[0].DetailURL = "https://artex.local/" + strings.Repeat("🍎", 2417)
	if got := utf16Size(detailPrefix + m.Items[0].DetailURL); got != 4870 {
		t.Fatalf("test setup: tail is %d units, want 4870", got)
	}
	title := markdownTitle(m)
	if utf16Size(title) <= lineTextLimit-4870 {
		t.Fatalf("test setup: title (%d units) must not fit in the 30 units the old code left", utf16Size(title))
	}
	text, _ := lineText(m)
	assertFits(t, text)
	if !strings.HasPrefix(text, title) {
		t.Fatalf("title cut by an emoji link: %q", text[:min(len(text), 80)])
	}
}

func TestLineLongLinkKeepsStatusChangeLine(t *testing.T) {
	t.Parallel()
	m := longDetailMsg(4883)
	m.Items[0].FromStatus, m.Items[0].ToStatus = "confirmed", "fixed"
	text, _ := lineText(m)
	assertFits(t, text)
	want := markdownTitle(m) + "\nStatus change: " + StatusLabel("confirmed") + " → " + StatusLabel("fixed")
	if !strings.HasPrefix(text, want) {
		t.Fatalf("title and status line should both survive; text starts %q", text[:min(len(text), 120)])
	}
}

func TestLineShortLinkUnchanged(t *testing.T) {
	t.Parallel()
	m := singleMsg()
	text, _ := lineText(m)
	if !strings.HasPrefix(text, markdownTitle(m)) {
		t.Errorf("title missing: %q", text)
	}
	if !strings.HasSuffix(text, detailPrefix+m.Items[0].DetailURL) {
		t.Errorf("a short link should be kept whole at the end: %q", text)
	}
}

// Digest: a long "view all" link must not push out the title or the first entry.
func TestLineLongHomeURLKeepsDigestTitleAndFirstEntry(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 3, 50} {
		m := batchMsg(n)
		// The review's 4,883 units, for the whole footer.
		footerPrefix := "\n\nView all on the platform: "
		m.HomeURL = "https://artex.local/f?" + strings.Repeat("a", 4883-utf16Size(footerPrefix)-utf16Size("https://artex.local/f?"))
		if got := utf16Size(footerPrefix + m.HomeURL); got != 4883 {
			t.Fatalf("test setup: footer is %d units, want 4883", got)
		}
		text, kept := lineText(m)
		assertFits(t, text)
		if kept < 1 {
			t.Fatalf("n=%d: kept = %d, want at least 1", n, kept)
		}
		title := digestTitle(m, m.Items[:kept], len(m.Items))
		first := digestLine(m.Items[0], 1, m.limits())
		if !strings.HasPrefix(text, title+"\n"+first) {
			t.Fatalf("n=%d: digest title or first entry cut; text starts %q", n, text[:min(len(text), 120)])
		}
		if strings.Contains(text, "View all on the platform:") {
			t.Errorf("n=%d: a footer that does not fit should be dropped", n)
		}
	}
}

func TestLineShortHomeURLUnchanged(t *testing.T) {
	t.Parallel()
	m := batchMsg(3)
	text, kept := lineText(m)
	if kept != 3 {
		t.Errorf("kept = %d, want 3", kept)
	}
	if !strings.HasSuffix(text, "\n\nView all on the platform: "+m.HomeURL) {
		t.Errorf("a short footer should be kept whole: %q", text)
	}
}

func TestLineFitReservation(t *testing.T) {
	t.Parallel()
	head := "TITLE"
	body := head + "\n" + strings.Repeat("b", 100)
	keep := utf16Size(head)

	cases := []struct {
		name     string
		keep     int
		tail     string
		wantTail bool
		wantHead string
	}{
		{"no tail", keep, "", true, head},
		{"short tail", keep, "\nlink", true, head},
		{"tail leaves exactly keep", keep, strings.Repeat("t", lineTextLimit-keep), true, head},
		{"tail one unit too long", keep, strings.Repeat("t", lineTextLimit-keep+1), false, head},
		{"tail equals limit", keep, strings.Repeat("t", lineTextLimit), false, head},
		{"tail over limit", keep, strings.Repeat("t", lineTextLimit+10), false, head},
		{"keep zero behaves as before", 0, strings.Repeat("t", lineTextLimit-1), true, "T"},
		{"negative keep treated as zero", -5, strings.Repeat("t", lineTextLimit-1), true, "T"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := lineFit(body, c.keep, c.tail)
			assertFits(t, got)
			if !strings.HasPrefix(got, c.wantHead) {
				t.Errorf("head %q missing: %q", c.wantHead, got[:min(len(got), 40)])
			}
			if c.tail != "" && strings.HasSuffix(got, c.tail) != c.wantTail {
				t.Errorf("tail kept = %v, want %v", strings.HasSuffix(got, c.tail), c.wantTail)
			}
		})
	}
}

// A title longer than the whole limit (an untrusted finding name) is cut to the
// limit and no link is added; nothing panics.
func TestLineFitOversizedTitle(t *testing.T) {
	t.Parallel()
	body := strings.Repeat("N", lineTextLimit+500)
	got := lineFit(body, utf16Size(body), "\n\nView details: https://x/")
	if utf16Size(got) != lineTextLimit {
		t.Errorf("got %d units, want exactly %d", utf16Size(got), lineTextLimit)
	}
	if strings.Contains(got, "View details") {
		t.Error("no link should be added after an oversized title")
	}
}

// End to end through Send: the delivered text carries the title even with the
// review's 4,883-unit link, so a message recorded as sent names its finding.
func TestLineSendLongLinkDeliversTitle(t *testing.T) {
	t.Parallel()
	var text string
	srv := capturePost(t, "{}", func(t *testing.T, b map[string]any, _ *http.Request) {
		msgs, _ := b["messages"].([]any)
		if len(msgs) == 1 {
			obj, _ := msgs[0].(map[string]any)
			text, _ = obj["text"].(string)
		}
	})
	m := longDetailMsg(4883)
	kept, err := (lineChannel{}).Send(context.Background(), lineCfg(srv.URL), m)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if kept != 1 {
		t.Errorf("kept = %d, want 1", kept)
	}
	if !strings.HasPrefix(text, markdownTitle(m)) {
		t.Fatalf("delivered text lost the title: %q", text[:min(len(text), 80)])
	}
	assertFits(t, text)
}
