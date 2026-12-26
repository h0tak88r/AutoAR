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
	if CaptureMarkerUser != sandbox.CaptureMarkerUser {
		t.Fatalf("traffic marker %q, sandbox marker %q", CaptureMarkerUser, sandbox.CaptureMarkerUser)
	}
	if upstreamProxyLine != sandbox.EnvEgressUpstreamProxy {
		t.Fatalf("traffic line %q, sandbox setting %q", upstreamProxyLine, sandbox.EnvEgressUpstreamProxy)
	}
}

func TestCaptureDirectLeg(t *testing.T) {
	const peer = "172.30.0.7:40000"
	tr := &Traffic{captureToken: "tok"}
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	if got, task, callTok := tr.captureDirectLeg(basic("artex-capture:3129:tok"), peer); got == nil || got.String() != "http://172.30.0.7:3129" || task != "" || callTok != "" {
		t.Fatalf("marker from 172.30.0.7: %v task=%q callTok=%q, want its direct leg with no task", got, task, callTok)
	}
	if got, _, _ := tr.captureDirectLeg(basic("artex-capture:3129:tok"), "[::ffff:172.30.0.7]:40000"); got == nil || got.String() != "http://172.30.0.7:3129" {
		t.Fatalf("marker from the mapped form of 172.30.0.7: %v, want its direct leg", got)
	}
	if got, task, callTok := tr.captureDirectLeg(basic("artex-capture:3129:tok:42"), peer); got == nil || task != "42" || callTok != "" {
		t.Fatalf("attributed marker: %v task=%q callTok=%q, want the leg and task 42", got, task, callTok)
	}
	if got, task, callTok := tr.captureDirectLeg(basic("artex-capture:3129:tok:bad/../id"), peer); got == nil || task != "" || callTok != "" {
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
		if got, _, _ := tr.captureDirectLeg(auth, peer); got != nil {
			t.Errorf("%q: direct leg %v, want none", auth, got)
		}
	}
	for _, bad := range []string{"x", "172.30.0.7", "0.0.0.0:40000", "[::]:40000"} {
		if got, _, _ := tr.captureDirectLeg(basic("artex-capture:3129:tok"), bad); got != nil {
			t.Fatalf("peer %q: %v, want none", bad, got)
		}
	}
	// A recording proxy without a token opens no chain, whatever the marker.
	for _, auth := range []string{basic("artex-capture:3129"), basic("artex-capture:3129:")} {
		if got, _, _ := (&Traffic{}).captureDirectLeg(auth, peer); got != nil {
			t.Fatalf("no token, %q: %v, want none", auth, got)
		}
	}
}

// A connection carrying the capture marker is recorded, and every upstream
// connection of it goes through the direct leg at the marking peer's address:
// the recording proxy dials no target for it. An unmarked connection is not
// sent there.
func TestCaptureChainedConnectionUsesDirectLeg(t *testing.T) {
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

	// Unmarked: the direct leg is not used.
	before := len(leg.targets())
	plainClient := proxyClient(t, tr, proxyURL)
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
