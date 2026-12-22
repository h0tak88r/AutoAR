package api

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

const huntTestSecret = "0123456789abcdef0123456789abcdef"

// proxiedEngine records what reaches the engine and answers with handler.
type proxiedEngine struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []*http.Request
}

func (f *proxiedEngine) last(t *testing.T) *http.Request {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) == 0 {
		t.Fatal("nothing reached the engine")
	}
	return f.reqs[len(f.reqs)-1]
}

func (f *proxiedEngine) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

// huntProxyEnv starts a fake engine and AutoAR's /hunt routes in front of it.
func huntProxyEnv(t *testing.T, handler http.HandlerFunc) (*proxiedEngine, *httptest.Server, map[string]string) {
	t.Helper()
	setupUsersTestDB(t)
	mustCreateUser(t, "adm", "adm-pass-12", roleAdmin)
	mustCreateUser(t, "mbr", "mbr-pass-12", roleMember)
	adm, _ := issueLocalJWTWithRole("adm", roleAdmin)
	mbr, _ := issueLocalJWTWithRole("mbr", roleMember)

	f := &proxiedEngine{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.reqs = append(f.reqs, r.Clone(r.Context()))
		f.mu.Unlock()
		if handler != nil {
			handler(w, r)
			return
		}
		_, _ = io.WriteString(w, "engine")
	}))
	t.Cleanup(f.Close)
	t.Setenv(huntengine.URLEnv, f.URL)
	t.Setenv(huntengine.SecretEnv, huntTestSecret)

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(gin.CustomRecoveryWithWriter(io.Discard, func(c *gin.Context, _ any) { c.AbortWithStatus(500) }))
	r.Use(corsMiddleware())
	var trusted []string
	if v := os.Getenv("AUTOAR_TRUSTED_PROXIES"); v != "" {
		trusted = strings.Split(v, ",")
	}
	_ = r.SetTrustedProxies(trusted)
	registerHuntProxyRoutes(r, supabaseJWTAuth())
	r.Use(RateLimitMiddleware())
	r.GET("/hunts/*path", serveDashboardUI)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return f, srv, map[string]string{"admin": adm, "member": mbr}
}

// huntDo sends one request whose path is written on the wire exactly as given.
func huntDo(t *testing.T, srv *httptest.Server, method, rawPath, token string, hdr map[string]string, body io.Reader) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL, body)
	if err != nil {
		t.Fatal(err)
	}
	p, q, _ := strings.Cut(rawPath, "?")
	req.URL.Opaque, req.URL.RawQuery = p, q
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	cl := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := cl.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawPath, err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func huntBody(t *testing.T, res *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// checkHuntSignature verifies the identity the way the engine does.
func checkHuntSignature(t *testing.T, r *http.Request, user, role string) {
	t.Helper()
	h := r.Header
	if h.Get(huntengine.HeaderUser) != user || h.Get(huntengine.HeaderRole) != role {
		t.Fatalf("identity = %q %q, want %q %q", h.Get(huntengine.HeaderUser), h.Get(huntengine.HeaderRole), user, role)
	}
	m := hmac.New(sha256.New, []byte(huntTestSecret))
	fmt.Fprintf(m, "v1\n%s\n%s\n%s\n%s\n%s", r.Method, r.URL.EscapedPath(), user, role, h.Get(huntengine.HeaderTime))
	if got := h.Get(huntengine.HeaderSig); got != hex.EncodeToString(m.Sum(nil)) {
		t.Fatalf("bad signature for %s %s", r.Method, r.URL.EscapedPath())
	}
}

func TestHuntProxyIdentity(t *testing.T) {
	eng, srv, tok := huntProxyEnv(t, nil)
	forged := map[string]string{
		"Cookie":             "autoar_token=x",
		"X-Autoar-Role":      "service",
		"X-Autoar-User":      "root",
		"X-Autoar-Signature": "00",
		"X-Autoar-Extra":     "1",
		"X-Forwarded-For":    "6.6.6.6",
		"X-Forwarded-User":   "root",
		"X-Real-Ip":          "6.6.6.6",
		"Forwarded":          "for=6.6.6.6",
		"Connection":         "X-Autoar-Signature, X-Autoar-Role",
	}
	for _, c := range []struct{ token, user, role string }{
		{tok["admin"], "adm", "admin"}, {tok["member"], "mbr", "member"},
	} {
		res := huntDo(t, srv, "PATCH", "/hunt/api/tasks/a%20b(1)?x=1&y=%2F", c.token, forged, strings.NewReader("{}"))
		if res.StatusCode != 200 {
			t.Fatalf("status = %d", res.StatusCode)
		}
		r := eng.last(t)
		if r.URL.Path != "/api/tasks/a b(1)" || r.URL.RawQuery != "x=1&y=%2F" {
			t.Fatalf("engine saw %s ? %s", r.URL.Path, r.URL.RawQuery)
		}
		checkHuntSignature(t, r, c.user, c.role)
		for _, k := range []string{"Authorization", "Cookie", "X-Autoar-Extra", "X-Forwarded-User", "X-Real-Ip", "Forwarded"} {
			if r.Header.Get(k) != "" {
				t.Errorf("%s reached the engine", k)
			}
		}
		if got := r.Header.Values("X-Forwarded-For"); len(got) != 1 || got[0] != "127.0.0.1" {
			t.Errorf("X-Forwarded-For = %v", got)
		}
	}
}

func TestHuntProxyNeedsLogin(t *testing.T) {
	eng, srv, tok := huntProxyEnv(t, nil)
	for _, p := range []string{"/hunt/api/tasks", "/hunt/api", "/hunt/api/", "/hunt/%61pi/tasks", "/hunt/api/health", "/hunt/api/tasks?token=" + tok["admin"]} {
		for _, bad := range []string{"", "nope", (huntConfigForTest(t)).EngineToken()} {
			if res := huntDo(t, srv, "GET", p, bad, nil, nil); res.StatusCode != 401 {
				t.Errorf("GET %s with %q = %d, want 401", p, bad, res.StatusCode)
			}
		}
	}
	if eng.count() != 0 {
		t.Fatalf("%d requests reached the engine without a login", eng.count())
	}
	if res := huntDo(t, srv, "TRACE", "/hunt/api/tasks", tok["admin"], nil, nil); res.StatusCode != 405 {
		t.Errorf("TRACE = %d", res.StatusCode)
	}
}

func huntConfigForTest(t *testing.T) huntengine.Config {
	t.Helper()
	cfg, err := huntengine.Load()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestHuntProxyStaticPages(t *testing.T) {
	eng, srv, tok := huntProxyEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Set-Cookie", "autoar_token=evil; path=/")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if r.URL.Path == "/chat" {
			w.Header().Set("Location", "/chat/")
			w.WriteHeader(301)
			return
		}
		_, _ = io.WriteString(w, "page")
	})
	res := huntDo(t, srv, "GET", "/hunt/function/tasks/detail/?id=3", tok["admin"], map[string]string{
		"X-Autoar-Role": "admin", "Cookie": "a=b", "Connection": "Upgrade", "Upgrade": "websocket",
	}, nil)
	if res.StatusCode != 200 || huntBody(t, res) != "page" {
		t.Fatalf("status = %d", res.StatusCode)
	}
	r := eng.last(t)
	if r.URL.Path != "/function/tasks/detail/" || r.URL.RawQuery != "id=3" {
		t.Fatalf("engine saw %s?%s", r.URL.Path, r.URL.RawQuery)
	}
	for k := range r.Header {
		if strings.HasPrefix(k, "X-Autoar-") || k == "Authorization" || k == "Cookie" || k == "Upgrade" {
			t.Errorf("a static page request carried %s", k)
		}
	}
	if res.Header.Get("X-Frame-Options") != "SAMEORIGIN" || res.Header.Get("Set-Cookie") != "" || res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("headers = %v", res.Header)
	}
	if !strings.Contains(strings.Join(res.Header.Values("Content-Security-Policy"), ","), "connect-src 'self'") {
		t.Error("the engine's pages need the dashboard's policy")
	}
	if res := huntDo(t, srv, "GET", "/hunt/chat", "", nil, nil); res.StatusCode != 301 || res.Header.Get("Location") != "/hunt/chat/" {
		t.Errorf("redirect = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res := huntDo(t, srv, "GET", "/hunt?a=1", "", nil, nil); res.StatusCode != 307 || res.Header.Get("Location") != "/hunt/?a=1" {
		t.Errorf("/hunt = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	n := eng.count()
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		for _, p := range []string{"/hunt/function/tasks/", "/hunt", "/hunt/apix/tasks"} {
			if res := huntDo(t, srv, m, p, tok["admin"], nil, strings.NewReader("x")); res.StatusCode != 405 {
				t.Errorf("%s %s = %d, want 405", m, p, res.StatusCode)
			}
		}
	}
	if eng.count() != n {
		t.Error("a write reached the engine outside /api/")
	}
}

func TestHuntProxyPathTricks(t *testing.T) {
	eng, srv, tok := huntProxyEnv(t, nil)
	for _, p := range []string{
		"/hunt/api%2ftasks", "/hunt/x%2F..%2Fapi/tasks", "/hunt%2fapi/tasks", "/hunt/..%2fapi/users",
		"/hunt/../api/users", "/hunt/x/../api/tasks", "/hunt/%2e%2e/api/users", "/hunt/x/%2E%2e/api/tasks",
		"/hunt/./api/tasks", "/hunt//api/tasks", "/hunt/x//api/tasks", "/hunt/api//tasks",
		"/hunt/hunt/api/tasks", "/hunt/hunt/", "/hunt/hunt", "/hunt/%68unt/api/tasks", "/%68unt/api/tasks",
		`/hunt/x\..\api/tasks`, "/hunt/x%5c..%5capi/tasks", "/hunt/api/a%0ab", "/hunt/api/a%00",
		"/hunt/api/..", "/hunt/api/../x",
	} {
		for _, token := range []string{"", tok["admin"]} {
			if res := huntDo(t, srv, "GET", p, token, nil, nil); res.StatusCode < 400 {
				t.Errorf("GET %s = %d, want a refusal", p, res.StatusCode)
			}
		}
	}
	if eng.count() != 0 {
		t.Fatalf("engine saw %s", eng.last(t).URL)
	}
	// A double-encoded trick stays one literal segment on both sides, and what is
	// not under /api/ never carries an identity.
	huntDo(t, srv, "GET", "/hunt/x%252f..%252fapi", tok["admin"], nil, nil)
	if r := eng.last(t); r.URL.Path != "/x%2f..%2fapi" || r.Header.Get(huntengine.HeaderSig) != "" {
		t.Errorf("engine saw %q signed=%q", r.URL.Path, r.Header.Get(huntengine.HeaderSig))
	}
	// /hunts is AutoAR's own page, not the engine.
	n := eng.count()
	if res := huntDo(t, srv, "GET", "/hunts/function/tasks/", "", nil, nil); res.StatusCode != 200 || !strings.Contains(huntBody(t, res), `id="app-shell"`) {
		t.Errorf("/hunts/ = %d", res.StatusCode)
	}
	if eng.count() != n {
		t.Error("/hunts reached the engine")
	}
}

func TestHuntProxyStream(t *testing.T) {
	next, gone := make(chan struct{}), make(chan struct{})
	_, srv, tok := huntProxyEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 1; i <= 2; i++ {
			fmt.Fprintf(w, "data: %d\n\n", i)
			w.(http.Flusher).Flush()
			if i == 1 {
				<-next
			}
		}
		<-r.Context().Done()
		close(gone)
	})
	res := huntDo(t, srv, "GET", "/hunt/api/events", tok["member"], map[string]string{"Accept-Encoding": "gzip"}, nil)
	if res.Header.Get("Content-Encoding") != "" || res.Header.Get("X-Accel-Buffering") != "no" {
		t.Errorf("headers = %v", res.Header)
	}
	br := bufio.NewReader(res.Body)
	// The second event is held back until the first has arrived here.
	if line, err := br.ReadString('\n'); err != nil || line != "data: 1\n" {
		t.Fatalf("first event = %q, %v", line, err)
	}
	close(next)
	_, _ = br.ReadString('\n')
	if line, err := br.ReadString('\n'); err != nil || line != "data: 2\n" {
		t.Fatalf("second event = %q, %v", line, err)
	}
	_ = res.Body.Close()
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Fatal("closing the tab did not cancel the engine's request")
	}
}

// The engine dying inside an answer must not look like a complete answer.
func TestHuntProxyBrokenAnswer(t *testing.T) {
	_, srv, tok := huntProxyEnv(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "half")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	res := huntDo(t, srv, "GET", "/hunt/api/x", tok["admin"], nil, nil)
	if b, err := io.ReadAll(res.Body); err == nil {
		t.Fatalf("read %q without an error", b)
	}
}

func TestHuntProxyUploadAndWebSocket(t *testing.T) {
	up := websocket.Upgrader{} // the default check wants Origin == Host
	eng, srv, tok := huntProxyEnv(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/upload" {
			n, _ := io.Copy(io.Discard, r.Body)
			fmt.Fprint(w, n)
			return
		}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		mt, msg, err := conn.ReadMessage()
		if err == nil {
			_ = conn.WriteMessage(mt, append([]byte("echo "), msg...))
		}
	})
	if got := huntBody(t, huntDo(t, srv, "POST", "/hunt/api/upload", tok["member"], nil, bytes.NewReader(make([]byte, 8<<20)))); got != "8388608" {
		t.Fatalf("upload = %s bytes", got)
	}
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/hunt/api/ws"
	if _, res, err := websocket.DefaultDialer.Dial(wsURL, nil); err == nil || res == nil || res.StatusCode != 401 {
		t.Fatalf("websocket without a login: %v", err)
	}
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": {"Bearer " + tok["admin"]}, "Origin": {srv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	if _, msg, err := conn.ReadMessage(); err != nil || string(msg) != "echo hi" {
		t.Fatalf("websocket reply = %q, %v", msg, err)
	}
	checkHuntSignature(t, eng.last(t), "adm", "admin")
}

func TestHuntProxyEngineOffOrDown(t *testing.T) {
	_, srv, tok := huntProxyEnv(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) })
	check := func(name string, status int, text string) {
		t.Helper()
		res := huntDo(t, srv, "GET", "/hunt/api/tasks", tok["admin"], nil, nil)
		if b := huntBody(t, res); res.StatusCode != status || !strings.HasPrefix(b, `{"error":"`) || !strings.Contains(b, text) {
			t.Errorf("%s: API = %d %s", name, res.StatusCode, b)
		}
		if name == "refused" {
			return // a page needs no identity, so the engine never refuses one
		}
		res = huntDo(t, srv, "GET", "/hunt/chat/", "", nil, nil)
		if b := huntBody(t, res); res.StatusCode != status || !strings.Contains(b, "autoar-hunt-error") || !strings.Contains(b, text) {
			t.Errorf("%s: page = %d %s", name, res.StatusCode, b)
		}
	}
	check("refused", 502, "refused AutoAR's sign-in")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + l.Addr().String()
	_ = l.Close()
	t.Setenv(huntengine.URLEnv, dead)
	check("down", 502, "not answering")

	t.Setenv(huntengine.SecretEnv, "short")
	check("misconfigured", 502, "not set up correctly")

	t.Setenv(huntengine.URLEnv, "")
	check("off", 404, "not set up on this server")
}

// The pages poll several endpoints a second per open tab.
func TestHuntProxyIsNotRateLimited(t *testing.T) {
	t.Setenv("API_RATE_LIMIT", "1")
	t.Setenv("API_RATE_BURST", "1")
	t.Setenv("AUTOAR_TRUSTED_PROXIES", "127.0.0.1") // the limiter skips local callers
	eng, srv, tok := huntProxyEnv(t, nil)
	from := map[string]string{"X-Forwarded-For": "6.6.6.6, 203.0.113.5"}
	start := time.Now()
	for i := 0; i < 50; i++ {
		if res := huntDo(t, srv, "GET", "/hunt/api/tasks", tok["member"], from, nil); res.StatusCode != 200 {
			t.Fatalf("request %d = %d", i, res.StatusCode)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("50 requests took %s", d)
	}
	if got := eng.last(t).Header.Get("X-Forwarded-For"); got != "203.0.113.5" {
		t.Errorf("X-Forwarded-For = %q, want the address the trusted proxy saw", got)
	}
}

func TestHuntLocation(t *testing.T) {
	base, _ := url.Parse("http://hunt:8787")
	for in, want := range map[string]string{
		"/chat/?a=1":            "/hunt/chat/?a=1",
		"/hunt/chat/":           "/hunt/chat/",
		"/hunts":                "/hunt/hunts",
		"http://hunt:8787/a%20": "/hunt/a%20",
		"tasks/":                "tasks/",
		"https://example.com/":  "https://example.com/",
	} {
		if got := huntLocation(in, base); got != want {
			t.Errorf("huntLocation(%q) = %q, want %q", in, got, want)
		}
	}
}
