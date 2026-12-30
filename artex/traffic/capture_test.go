package traffic

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/sandbox"
)

// fakeDirectLeg stands in for a sandbox egress proxy's direct leg: it accepts
// CONNECT only, records the target, and opens it through routes (name:port ->
// the test server's real address). An unknown target is refused, as the
// policy refuses one.
type fakeDirectLeg struct {
	ln     net.Listener
	routes map[string]string
	mu     sync.Mutex
	seen   []string
}

func startDirectLeg(t *testing.T, routes map[string]string) *fakeDirectLeg {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDirectLeg{ln: ln, routes: routes}
	srv := &http.Server{Handler: d}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return d
}

func (d *fakeDirectLeg) port() int {
	return d.ln.Addr().(*net.TCPAddr).Port
}

func (d *fakeDirectLeg) targets() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.seen...)
}

func (d *fakeDirectLeg) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.seen = append(d.seen, r.Method+" "+r.Host)
	d.mu.Unlock()
	addr, ok := d.routes[r.Host]
	if r.Method != http.MethodConnect || !ok {
		http.Error(w, "egress denied", http.StatusForbidden)
		return
	}
	up, err := net.Dial("tcp", addr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	c, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go func() { _, _ = io.Copy(up, buf); up.(*net.TCPConn).CloseWrite() }()
	_, _ = io.Copy(c, up)
}

// markerURL is the proxy URL a sandbox egress proxy uses: the capture marker
// naming its direct leg's port, with tr's capture token.
func markerURL(tr *Traffic, proxyURL string, port int) string {
	u, _ := url.Parse(proxyURL)
	u.User = url.UserPassword(CaptureMarkerUser, strconv.Itoa(port)+":"+tr.CaptureToken())
	return u.String()
}

func TestCaptureMarkerMatchesSandbox(t *testing.T) {
	t.Parallel()
	if CaptureMarkerUser != sandbox.CaptureMarkerUser {
		t.Fatalf("traffic marker %q, sandbox marker %q", CaptureMarkerUser, sandbox.CaptureMarkerUser)
	}
	if upstreamProxyLine != sandbox.EnvEgressUpstreamProxy {
		t.Fatalf("traffic line %q, sandbox setting %q", upstreamProxyLine, sandbox.EnvEgressUpstreamProxy)
	}
}

func TestCaptureDirectLeg(t *testing.T) {
	t.Parallel()
	const peer = "172.30.0.7:40000"
	tr := &Traffic{captureToken: "tok"}
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	if got, task, callTok, _ := tr.captureDirectLeg(basic("artex-capture:3129:tok"), peer); got == nil || got.String() != "http://172.30.0.7:3129" || task != "" || callTok != "" {
		t.Fatalf("marker from 172.30.0.7: %v task=%q callTok=%q, want its direct leg with no task", got, task, callTok)
	}
	if got, _, _, _ := tr.captureDirectLeg(basic("artex-capture:3129:tok"), "[::ffff:172.30.0.7]:40000"); got == nil || got.String() != "http://172.30.0.7:3129" {
		t.Fatalf("marker from the mapped form of 172.30.0.7: %v, want its direct leg", got)
	}
	if got, task, callTok, _ := tr.captureDirectLeg(basic("artex-capture:3129:tok:42"), peer); got == nil || task != "42" || callTok != "" {
		t.Fatalf("attributed marker: %v task=%q callTok=%q, want the leg and task 42", got, task, callTok)
	}
	if got, task, callTok, _ := tr.captureDirectLeg(basic("artex-capture:3129:tok:bad/../id"), peer); got == nil || task != "" || callTok != "" {
		t.Fatalf("invalid task id: %v task=%q callTok=%q, want the leg and no attribution", got, task, callTok)
	}
	for _, auth := range []string{
		"", basic("artex-pace:artex-pace"), basic("artex-capture::tok"), basic("artex-capture:0:tok"),
		basic("artex-capture:70000:tok"), basic("artex-capture:x:tok"), basic("other:3129:tok"),
		"Bearer " + basic("artex-capture:3129:tok")[6:], "Basic !!!",
		// No token, another token, a prefix or an extension of the token.
		basic("artex-capture:3129"), basic("artex-capture:3129:"), basic("artex-capture:3129:nope"),
		basic("artex-capture:3129:to"), basic("artex-capture:tok:3129"),
	} {
		if got, _, _, _ := tr.captureDirectLeg(auth, peer); got != nil {
			t.Errorf("%q: direct leg %v, want none", auth, got)
		}
	}
	for _, bad := range []string{"x", "172.30.0.7", "0.0.0.0:40000", "[::]:40000"} {
		if got, _, _, _ := tr.captureDirectLeg(basic("artex-capture:3129:tok"), bad); got != nil {
			t.Fatalf("peer %q: %v, want none", bad, got)
		}
	}
	// A recording proxy without a token opens no chain, whatever the marker.
	for _, auth := range []string{basic("artex-capture:3129"), basic("artex-capture:3129:")} {
		if got, _, _, _ := (&Traffic{}).captureDirectLeg(auth, peer); got != nil {
			t.Fatalf("no token, %q: %v, want none", auth, got)
		}
	}
}

// A connection carrying the capture marker is recorded, and every upstream
// connection of it goes through the direct leg at the marking peer's address:
// the recording proxy dials no target for it. An unmarked connection is not
// sent there.
func TestCaptureChainedConnectionUsesDirectLeg(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "plain %s %s", r.Host, r.URL.Path)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "secure %s %s", r.Host, r.URL.Path)
	}))
	defer secure.Close()
	leg := startDirectLeg(t, map[string]string{
		"plain.example:80":   strings.TrimPrefix(plain.URL, "http://"),
		"secure.example:443": strings.TrimPrefix(secure.URL, "https://"),
	})
	tr, _, proxyURL := startProxy(t)
	client := proxyClient(t, tr, markerURL(tr, proxyURL, leg.port()))
	client.Transport.(*http.Transport).DisableKeepAlives = true

	for _, tc := range []struct{ url, want string }{
		{"http://plain.example/p", "plain plain.example /p"},
		{"https://secure.example/s", "secure secure.example /s"},
	} {
		resp, err := client.Get(tc.url)
		if err != nil {
			t.Fatalf("%s: %v", tc.url, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != tc.want {
			t.Fatalf("%s: %d %q, want %q", tc.url, resp.StatusCode, body, tc.want)
		}
	}
	got := leg.targets()
	if len(got) != 2 || got[0] != "CONNECT plain.example:80" || got[1] != "CONNECT secure.example:443" {
		t.Fatalf("direct leg saw %q, want the two targets", got)
	}
	for _, host := range []string{"plain.example", "secure.example"} {
		waitFor(t, "recorded "+host, func() bool {
			ex, err := tr.Search(host, 0, 10)
			return err == nil && len(ex) == 1
		})
	}

	// A target the direct leg refuses is not reached around it.
	resp, err := client.Get("http://refused.example/")
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("refused target answered 200")
		}
	}
	if got := leg.targets(); got[len(got)-1] != "CONNECT refused.example:80" {
		t.Fatalf("direct leg saw %q, want the refused target last", got)
	}

	// Unchained panel client: the direct leg is not used.
	before := len(leg.targets())
	plainClient := proxyClient(t, tr, tr.PanelProxyURL())
	resp, err = plainClient.Get(plain.URL + "/direct")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if n := len(leg.targets()); n != before {
		t.Fatalf("unmarked connection went through the direct leg: %q", leg.targets()[before:])
	}
}

// The marker is consumed by the recording proxy: the target never sees it.
func TestCaptureMarkerNotForwarded(t *testing.T) {
	t.Parallel()
	var gotAuth string
	var mu sync.Mutex
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Proxy-Authorization")
		mu.Unlock()
	}))
	defer plain.Close()
	leg := startDirectLeg(t, map[string]string{"plain.example:80": strings.TrimPrefix(plain.URL, "http://")})
	tr, _, proxyURL := startProxy(t)
	u, _ := url.Parse(proxyURL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	auth := base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser + ":" + strconv.Itoa(leg.port()) + ":" + tr.CaptureToken()))
	fmt.Fprintf(c, "GET http://plain.example/ HTTP/1.1\r\nHost: plain.example\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", auth)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if resp.StatusCode != 200 || gotAuth != "" {
		t.Fatalf("status %d, target saw Proxy-Authorization %q", resp.StatusCode, gotAuth)
	}
}

// An exchange recorded on an attributed chained connection carries the task id.
func TestRecordViewsStampsTaskID(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	u, err := url.Parse("http://task.example/")
	if err != nil {
		t.Fatal(err)
	}
	tr.recordViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: 200, header: http.Header{}}, nil, "42", 15)
	var got string
	if err := tr.DB().QueryRow(`SELECT task_id FROM exchanges`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "42" {
		t.Fatalf("task_id = %q, want 42", got)
	}
}

// A marker that names a task attributes the recorded exchange and the API
// filter selects it.
func TestCaptureMarkerAttributesTask(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "attributed")
	}))
	defer plain.Close()
	leg := startDirectLeg(t, map[string]string{"plain.example:80": strings.TrimPrefix(plain.URL, "http://")})
	tr, _, proxyURL := startProxy(t)
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(CaptureMarkerUser, strconv.Itoa(leg.port())+":"+tr.CaptureToken()+":42")
	client := proxyClient(t, tr, u.String())
	client.Transport.(*http.Transport).DisableKeepAlives = true
	resp, err := client.Get("http://plain.example/task")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	waitFor(t, "recorded task exchange", func() bool {
		var id string
		err := tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE host='plain.example'`).Scan(&id)
		return err == nil && id == "42"
	})
	rows, total, err := tr.Page(PageQuery{TaskID: "42", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 1 || len(rows) != 1 || rows[0].TaskID != "42" {
		t.Fatalf("Page(task_id=42) = %d rows, total %d, err %v", len(rows), total, err)
	}
}

// The task id is captured when the request starts; a client disconnect before
// the response is recorded must not drop the attribution.
func TestTaskIDSurvivesConnClose(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	cc := &mproxy.ClientConn{Id: uuid.New()}
	tr.routes.Store(cc.Id, &upstreamRoute{taskID: "42"})
	f := &mproxy.Flow{Id: uuid.New(), ConnContext: &mproxy.ConnContext{ClientConn: cc}}
	tr.rememberFlowTask(f)
	tr.connClosed(cc)
	if got := tr.takeFlowTaskID(f); got != "42" {
		t.Fatalf("task id after disconnect = %q, want 42", got)
	}
	if got := tr.takeFlowTaskID(f); got != "" {
		t.Fatalf("second take = %q, want empty", got)
	}
}

// The clock of a flow starts after the pacing wait: time a request spent
// queued by ARTEX itself must not be recorded as a slow target, or a paced run
// would hand the timing oracle of traffic_blind_diff a delay of its own making.
func TestFlowDurationExcludesPacingWait(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	// 2 req/s, burst 1, no jitter: the second request to a host waits 500 ms.
	egress.SetProfile(egress.Profile{Name: "test", RPS: 2, Burst: 1, MaxPerHost: 1, MaxGlobal: 8})

	tr, _ := openTraffic(t)
	s := tr.proxy.Addons[0].(*sink)
	cc := &mproxy.ClientConn{Id: uuid.New()}
	tr.routes.Store(cc.Id, &upstreamRoute{taskID: "42", chained: true}) // a chained connection is paced
	u, _ := url.Parse("https://paced.example/resource")
	for i, waited := range []bool{false, true} {
		f := &mproxy.Flow{
			Id:          uuid.New(),
			ConnContext: &mproxy.ConnContext{ClientConn: cc},
			Request:     &mproxy.Request{Method: http.MethodGet, URL: u, Header: http.Header{}},
		}
		before := time.Now()
		s.Requestheaders(f)
		spent := time.Since(before)
		if waited && spent < 300*time.Millisecond {
			t.Fatalf("request %d was not paced (%v): the test proves nothing", i, spent)
		}
		// takeFlowDurationMs gives 0 for a flow with no clock too: check there is one.
		if _, started := tr.flowStarts.Load(keyOf(f)); !started {
			t.Fatalf("request %d: no clock was started", i)
		}
		if ms := tr.takeFlowDurationMs(f); ms > 200 {
			t.Fatalf("request %d: duration %d ms after a pacing wait of %v, want the wait left out", i, ms, spent)
		}
		if ms := tr.takeFlowDurationMs(f); ms != 0 {
			t.Fatalf("request %d: second take = %d, want 0", i, ms)
		}
	}
}

// Flows that never reach Response (CONNECT tunnels, transport errors, streamed
// large bodies, incomplete responses) must not leave entries in flowTasks, and
// recorded streams must consume and stamp their task id.
func TestFlowTasksReleasedWithoutRecording(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	s := tr.proxy.Addons[0].(*sink)
	cc := &mproxy.ClientConn{Id: uuid.New()}
	tr.routes.Store(cc.Id, &upstreamRoute{taskID: "42", chained: true})

	u, _ := url.Parse("https://example.com/resource")
	newFlowForConn := func(method string) *mproxy.Flow {
		return &mproxy.Flow{
			Id:          uuid.New(),
			ConnContext: &mproxy.ConnContext{ClientConn: cc},
			Request:     &mproxy.Request{Method: method, URL: u, Header: http.Header{}},
		}
	}

	// 1. CONNECT tunnel handshake must not populate flowTasks.
	connFlow := newFlowForConn(http.MethodConnect)
	s.Requestheaders(connFlow)
	if _, leaked := tr.flowTasks.Load(keyOf(connFlow)); leaked {
		t.Fatal("CONNECT flow leaked into flowTasks")
	}

	// 2. RequestError releases flowTasks.
	errFlow := newFlowForConn(http.MethodGet)
	s.Requestheaders(errFlow)
	s.RequestError(errFlow, errors.New("connection reset"))
	if _, leaked := tr.flowTasks.Load(keyOf(errFlow)); leaked {
		t.Fatal("RequestError leaked flowTasks entry")
	}

	// 3. StreamResponseModifier (non-SSE large body) releases flowTasks.
	streamFlow := newFlowForConn(http.MethodGet)
	streamFlow.Stream = true
	s.Requestheaders(streamFlow)
	s.StreamResponseModifier(streamFlow, strings.NewReader("large"))
	if _, leaked := tr.flowTasks.Load(keyOf(streamFlow)); leaked {
		t.Fatal("StreamResponseModifier leaked flowTasks entry")
	}

	// 4. Incomplete Response (Response == nil) releases flowTasks.
	nilRespFlow := newFlowForConn(http.MethodGet)
	s.Requestheaders(nilRespFlow)
	s.Response(nilRespFlow)
	if _, leaked := tr.flowTasks.Load(keyOf(nilRespFlow)); leaked {
		t.Fatal("nil Response leaked flowTasks entry")
	}

	// 5. Recorded WebSocket stream consumes flowTasks and stamps task_id.
	wsFlow := newFlowForConn(http.MethodGet)
	s.Requestheaders(wsFlow)
	s.WebSocketStart(wsFlow)
	if _, leaked := tr.flowTasks.Load(keyOf(wsFlow)); leaked {
		t.Fatal("WebSocketStart leaked flowTasks entry")
	}
	// None of the five flows above may keep its clock either.
	tr.flowStarts.Range(func(k, _ any) bool {
		t.Errorf("flowStarts kept an entry for flow %v", k)
		return true
	})
	var gotTaskID string
	if err := tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE host='example.com'`).Scan(&gotTaskID); err != nil {
		t.Fatalf("query websocket exchange: %v", err)
	}
	if gotTaskID != "42" {
		t.Fatalf("websocket task_id = %q, want 42", gotTaskID)
	}
}

func TestAdmitRejectsUnauthenticatedClients(t *testing.T) {
	t.Run("non_loopback_peers_require_capture_marker", func(t *testing.T) {
		tr, _ := openTraffic(t)
		const peer = "172.29.0.5:54321"
		makeReq := func(auth string) (bool, error) {
			connID := uuid.New()
			tr.conns.Store(connKey(peer), connID)
			defer func() {
				tr.routes.Delete(connID)
				tr.conns.Delete(connKey(peer))
			}()
			req := httptest.NewRequest(http.MethodGet, "http://target.example/", nil)
			req.RemoteAddr = peer
			if auth != "" {
				req.Header.Set("Proxy-Authorization", auth)
			}
			return tr.admit(httptest.NewRecorder(), req)
		}

		panelU, _ := url.Parse(tr.PanelProxyURL())
		panelPass, _ := panelU.User.Password()
		taskU, _ := url.Parse(tr.TaskProxyURL("http://127.0.0.1:8788", "42", false))
		taskPass, _ := taskU.User.Password()
		basic := func(u, p string) string {
			return "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p))
		}

		for name, auth := range map[string]string{
			"missing":            "",
			"arbitrary_basic":    basic("attacker", "secret"),
			"legacy_pace":        basic("artex-pace", "artex-pace"),
			"valid_panel_cred":   basic(PanelMarkerUser, panelPass),
			"valid_task_cred":    basic(TaskMarkerUser, taskPass),
			"wrong_capture_tok":  basic(CaptureMarkerUser, "8080:wrong-token"),
			"malformed_auth_hdr": "Bearer not-basic",
		} {
			if ok, _ := makeReq(auth); ok {
				t.Errorf("non-loopback peer with %s was admitted, want 407 refusal", name)
			}
		}

		validCapture := basic(CaptureMarkerUser, "8080:"+tr.CaptureToken())
		if ok, err := makeReq(validCapture); !ok || err != nil {
			t.Fatalf("non-loopback peer with valid capture marker refused: ok=%v err=%v", ok, err)
		}
	})

	t.Run("default_auth_rejects_unmarked_and_allows_authenticated_clients", func(t *testing.T) {
		t.Setenv("ARTEX_RECORDING_PROXY_REQUIRE_AUTH", "")
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "plain-ok "+r.URL.Path)
		}))
		defer plain.Close()
		secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "tls-ok "+r.URL.Path)
		}))
		defer secure.Close()

		var echoHits atomic.Int32
		echoLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer echoLn.Close()
		go func() {
			for {
				c, aerr := echoLn.Accept()
				if aerr != nil {
					return
				}
				echoHits.Add(1)
				_, _ = io.WriteString(c, "ECHO-REPLY\n")
				_ = c.Close()
			}
		}()

		tr, _, proxyURL := startProxy(t)
		if !tr.RequireAuth() {
			t.Fatal("default Open did not enable RequireAuth")
		}
		proxyHost := strings.TrimPrefix(proxyURL, "http://")

		rawStatus := func(method, reqText string) int {
			t.Helper()
			c, derr := net.Dial("tcp", proxyHost)
			if derr != nil {
				t.Fatal(derr)
			}
			defer c.Close()
			if _, werr := io.WriteString(c, reqText); werr != nil {
				t.Fatal(werr)
			}
			resp, rerr := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
			if rerr != nil {
				t.Fatalf("%s: %v", method, rerr)
			}
			resp.Body.Close()
			return resp.StatusCode
		}

		// (a) Unmarked plain HTTP GET returns 407.
		unmarked := proxyClient(t, tr, proxyURL)
		unmarked.Transport.(*http.Transport).DisableKeepAlives = true
		resp, err := unmarked.Get(plain.URL + "/unmarked")
		if err != nil {
			t.Fatalf("unmarked GET error: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("unmarked plain HTTP status = %d, want 407", resp.StatusCode)
		}

		// (b) Unmarked CONNECT to TLS target and raw TCP echo server return 407
		// without dialing echo and before CONNECT tunnel slot acquisition.
		tlsAddr := strings.TrimPrefix(secure.URL, "https://")
		if st := rawStatus(http.MethodConnect, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", tlsAddr, tlsAddr)); st != http.StatusProxyAuthRequired {
			t.Fatalf("unmarked TLS CONNECT status = %d, want 407", st)
		}
		echoAddr := echoLn.Addr().String()
		if st := rawStatus(http.MethodConnect, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr)); st != http.StatusProxyAuthRequired {
			t.Fatalf("unmarked raw CONNECT status = %d, want 407", st)
		}
		if hits := echoHits.Load(); hits != 0 {
			t.Fatalf("unmarked CONNECT dialed echo server %d time(s), want 0", hits)
		}
		// Even with all tunnel slots saturated, unauthenticated CONNECT gets 407 (not 503).
		var fill []func()
		for range maxClientTunnels {
			release, ok := tr.tunnels.Acquire(maxClientTunnels)
			if !ok {
				t.Fatal("failed to saturate tunnel slots")
			}
			fill = append(fill, release)
		}
		stFull := rawStatus(http.MethodConnect, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr))
		for _, release := range fill {
			release()
		}
		if stFull != http.StatusProxyAuthRequired {
			t.Fatalf("unmarked CONNECT with full tunnel table = %d, want 407 before tunnel slot acquisition", stFull)
		}

		// (c) Arbitrary Basic credentials, forged panel credentials, and legacy unsigned pace marker return 407.
		for name, rawCred := range map[string]string{
			"arbitrary":    "attacker:secret",
			"forged_panel": PanelMarkerUser + ":deadbeef",
			"legacy_pace":  "artex-pace:artex-pace",
		} {
			hdr := base64.StdEncoding.EncodeToString([]byte(rawCred))
			reqText := fmt.Sprintf("GET %s/bad HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n",
				plain.URL, strings.TrimPrefix(plain.URL, "http://"), hdr)
			if st := rawStatus(http.MethodGet, reqText); st != http.StatusProxyAuthRequired {
				t.Errorf("%s plain HTTP status = %d, want 407", name, st)
			}
		}

		// (d) All authenticated paths still succeed.
		// 1. CaptureMarkerUser + CaptureToken
		leg := startDirectLeg(t, map[string]string{"plain.example:80": strings.TrimPrefix(plain.URL, "http://")})
		legClient := proxyClient(t, tr, markerURL(tr, proxyURL, leg.port()))
		legClient.Transport.(*http.Transport).DisableKeepAlives = true
		if r, gerr := legClient.Get("http://plain.example/chained"); gerr != nil || r.StatusCode != 200 {
			t.Fatalf("capture marker failed: resp=%v err=%v", r, gerr)
		} else {
			r.Body.Close()
		}

		// 2. PinUpstream
		pin := &pinRoutes{routes: map[string]string{"pinned.example:80": strings.TrimPrefix(plain.URL, "http://")}}
		pClient := pinnedClient(t, tr, proxyURL, pin)
		if r, gerr := pClient.Get("http://pinned.example/pinned"); gerr != nil || r.StatusCode != 200 {
			t.Fatalf("PinUpstream failed: resp=%v err=%v", r, gerr)
		} else {
			r.Body.Close()
		}

		// 3. TaskProxyURL (unpaced & paced), including upgrading from PanelProxyURL
		for _, paced := range []bool{false, true} {
			fromBare := tr.TaskProxyURL(proxyURL, "42", paced)
			fromPanel := tr.TaskProxyURL(tr.PanelProxyURL(), "42", paced)
			if fromPanel != fromBare {
				t.Fatalf("TaskProxyURL(PanelProxyURL, paced=%v) = %q, want %q", paced, fromPanel, fromBare)
			}
			tc := proxyClient(t, tr, fromBare)
			tc.Transport.(*http.Transport).DisableKeepAlives = true
			if r, gerr := tc.Get(plain.URL + "/task"); gerr != nil || r.StatusCode != 200 {
				t.Fatalf("TaskProxyURL(paced=%v) failed: resp=%v err=%v", paced, r, gerr)
			} else {
				r.Body.Close()
			}
		}
		if thirdParty := "http://user:pass@127.0.0.1:8788"; tr.TaskProxyURL(thirdParty, "42", false) != thirdParty {
			t.Fatalf("TaskProxyURL modified third-party credentials")
		}

		// 4. BashCallProxyURL (including upgrading from PanelProxyURL)
		call := tr.BashLoopGuard().BeginBashCall("42", func() {})
		defer call.Finish()
		bashFromBare := tr.BashCallProxyURL(proxyURL, "42", call.Token())
		if bashFromPanel := tr.BashCallProxyURL(tr.PanelProxyURL(), "42", call.Token()); bashFromPanel != bashFromBare {
			t.Fatalf("BashCallProxyURL(PanelProxyURL) = %q, want %q", bashFromPanel, bashFromBare)
		}
		bc := proxyClient(t, tr, bashFromBare)
		bc.Transport.(*http.Transport).DisableKeepAlives = true
		if r, gerr := bc.Get(plain.URL + "/bash"); gerr != nil || r.StatusCode != 200 {
			t.Fatalf("BashCallProxyURL failed: resp=%v err=%v", r, gerr)
		} else {
			r.Body.Close()
		}

		// 5. PanelProxyURL
		pc := proxyClient(t, tr, tr.PanelProxyURL())
		pc.Transport.(*http.Transport).DisableKeepAlives = true
		if r, gerr := pc.Get(plain.URL + "/panel"); gerr != nil || r.StatusCode != 200 {
			t.Fatalf("PanelProxyURL failed: resp=%v err=%v", r, gerr)
		} else {
			r.Body.Close()
		}

		// 6. Traffic.Replay
		res, err := tr.Replay(t.Context(), ReplayRequest{Method: http.MethodGet, URL: plain.URL + "/replay"})
		if err != nil || res.Status != 200 {
			t.Fatalf("Replay failed under RequireAuth: status=%d err=%v", res.Status, err)
		}
	})

	t.Run("explicit_opt_out_env_allows_unmarked_loopback_only", func(t *testing.T) {
		for _, tc := range []struct {
			env  string
			want bool
		}{
			{"", true},
			{"1", true},
			{"true", true},
			{"unexpected", true},
			{"0", false},
			{"false", false},
			{" FALSE ", false},
			{"off", false},
			{"no", false},
		} {
			t.Setenv("ARTEX_RECORDING_PROXY_REQUIRE_AUTH", tc.env)
			if got := recordingProxyRequireAuthDefault(); got != tc.want {
				t.Errorf("recordingProxyRequireAuthDefault(%q) = %v, want %v", tc.env, got, tc.want)
			}
		}

		t.Setenv("ARTEX_RECORDING_PROXY_REQUIRE_AUTH", "0")
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "optout-ok")
		}))
		defer plain.Close()

		tr, _, proxyURL := startProxy(t)
		if tr.RequireAuth() {
			t.Fatal("ARTEX_RECORDING_PROXY_REQUIRE_AUTH=0 kept RequireAuth enabled")
		}

		unmarked := proxyClient(t, tr, proxyURL)
		unmarked.Transport.(*http.Transport).DisableKeepAlives = true
		resp, err := unmarked.Get(plain.URL + "/unmarked")
		if err != nil {
			t.Fatalf("opt-out unmarked GET error: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("opt-out unmarked GET status = %d, want 200", resp.StatusCode)
		}

		// Unknown/forged credentials are still rejected even with opt-out.
		u, _ := url.Parse(proxyURL)
		u.User = url.UserPassword("attacker", "secret")
		badClient := proxyClient(t, tr, u.String())
		badClient.Transport.(*http.Transport).DisableKeepAlives = true
		badResp, err := badClient.Get(plain.URL + "/bad")
		if err != nil {
			t.Fatalf("opt-out arbitrary creds error: %v", err)
		}
		badResp.Body.Close()
		if badResp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("opt-out arbitrary creds status = %d, want 407", badResp.StatusCode)
		}
	})
}
