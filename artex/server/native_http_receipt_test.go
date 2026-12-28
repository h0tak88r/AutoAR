package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

func newNativeReceiptTestServer(t *testing.T) *Server {
	t.Helper()
	addr := recordingProxyTestAddr(t)
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	started := make(chan error, 1)
	go func() { started <- tr.Start() }()
	waitUntil(t, "local recording proxy", func() bool {
		select {
		case err := <-started:
			t.Fatalf("recording proxy exited: %v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	})
	return &Server{m: &Manager{traffic: tr, trafficOn: true}}
}

func nativeReceiptTestContext(id string, emit func(db.Activity)) context.Context {
	ctx := intercept.WithTaskContext(context.Background(), id, "worker", emit)
	return intercept.WithTargetScope(ctx, intercept.TargetScope{TaskID: id})
}

func TestNativeHTTPReceiptRealSends(t *testing.T) {
	previous := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(previous) })
	egress.SetProfile(egress.Profile{Name: "off"})
	s := newNativeReceiptTestServer(t)
	const path = "/one%2Ftwo?q=sensitive"
	const ua = "CommonClient/1.0"
	received := make(chan http.Header, 8)
	var serial atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.RequestURI != path {
			t.Errorf("receiver request URI = %q", req.RequestURI)
		}
		received <- req.Header.Clone()
		w.Header().Set("X-Request-ID", fmt.Sprintf("edge-%d", serial.Add(1)))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	// Same URL, same user agent, same listener, independent clients.
	proxyURL, err := url.Parse(s.m.traffic.PanelProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	t.Cleanup(client.CloseIdleConnections)
	req, err := http.NewRequest(http.MethodGet, target.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	takeHeader := func() http.Header {
		t.Helper()
		select {
		case head := <-received:
			return head
		default:
			t.Fatal("receiver did not observe this completed send")
			return nil
		}
	}
	externalHeader := takeHeader()
	for i, id := range []string{"42", "43", "44"} {
		var activities []db.Activity
		ctx := nativeReceiptTestContext(id, func(a db.Activity) { activities = append(activities, a) })
		spec := httpExec{URL: target.URL + path, UseRecordingProxy: true}
		expectedUA := goTestUA
		if i < 2 {
			spec.Headers = map[string]string{"User-Agent": ua}
			expectedUA = ua
		}
		start := time.Now()
		result, err := s.runHTTPTool(ctx, "native_test", execJSON(t, spec), nil, nil)
		if err != nil || result.Flatten() != `{"body":"","status":204}` || len(activities) != 1 {
			t.Fatalf("task %s: result %s, error %v, activities %+v", id, result.Flatten(), err, activities)
		}
		head := takeHeader()
		if head.Get("User-Agent") != expectedUA || head.Get("X-Request-ID") != "" || head.Get("Proxy-Artex-Assessment") != "" {
			t.Fatalf("unexpected receiver headers %v (independent client %v)", head, externalHeader)
		}
		a := activities[0]
		if a.Kind != "native_http_response_id" || a.Tool != "native_test" || a.Summary != "" || a.Detail != "" || a.IsError {
			t.Fatalf("activity %+v", a)
		}
		var receipt nativeHTTPReceipt
		if err := json.Unmarshal(a.Metadata, &receipt); err != nil {
			t.Fatal(err)
		}
		wantID := fmt.Sprintf("edge-%d", i+2)
		if receipt.RequestIDSHA256 != receiptDigest(wantID) || receipt.TargetSHA256 != receiptDigest(path) ||
			receipt.Method != "GET" || receipt.Origin != target.URL || receipt.ObservedAt.Before(start) || receipt.ObservedAt.After(time.Now()) ||
			strings.Contains(string(a.Metadata), wantID) || strings.Contains(string(a.Metadata), "sensitive") {
			t.Fatalf("metadata %s", a.Metadata)
		}
	}
	if serial.Load() != 4 {
		t.Fatalf("receiver saw %d requests", serial.Load())
	}
}

// The observer must see only responses that passed the required sandbox
// transport. A task may allow the target but still forbid the recorder proxy.
func TestNativeHTTPReceiptRequiredSandbox(t *testing.T) {
	sandboxRequired(t)
	previous := egress.CurrentProfile()
	egress.SetProfile(egress.Profile{Name: "off"})
	t.Cleanup(func() { egress.SetProfile(previous) })
	s := newNativeReceiptTestServer(t)
	target, hits := canaryServer(t, "127.0.0.2", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-ID", "sandbox-allowed")
	})
	var activities []db.Activity
	base := nativeReceiptTestContext("42", func(a db.Activity) { activities = append(activities, a) })
	spec := httpExec{URL: target.URL + "/receipt", UseRecordingProxy: true}
	allowed := agent.WithSandboxRunInfo(base, agent.SandboxRunInfo{
		TaskID: "42", ScopeCIDRs: []string{"127.0.0.1/32", "127.0.0.2/32"},
	})
	runAssessmentHTTPTool(t, s, allowed, spec)
	if hits.Load() != 1 || len(activities) != 1 ||
		!strings.Contains(string(activities[0].Metadata), receiptDigest("sandbox-allowed")) {
		t.Fatalf("allowed sandbox request: hits=%d activities=%+v", hits.Load(), activities)
	}

	proxyDenied := agent.WithSandboxRunInfo(base, agent.SandboxRunInfo{
		TaskID: "42", ScopeCIDRs: []string{"127.0.0.2/32"},
	})
	result, err := s.runHTTPTool(proxyDenied, "assessment_label_test", execJSON(t, spec), nil, nil)
	if err != nil || !result.IsError || !strings.Contains(result.Flatten(), "egress denied") {
		t.Fatalf("proxy denial: result=%s err=%v", result.Flatten(), err)
	}
	if hits.Load() != 1 || len(activities) != 1 {
		t.Fatalf("denied sandbox request: hits=%d activities=%+v", hits.Load(), activities)
	}
}

func TestNativeHTTPReceiptRequiresTaskAndRecorder(t *testing.T) {
	previous := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(previous) })
	egress.SetProfile(egress.Profile{Name: "off"})
	s := newNativeReceiptTestServer(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-ID", "edge-1")
	}))
	t.Cleanup(target.Close)
	deny := func(a db.Activity) { t.Errorf("unexpected activity %s", a.Metadata) }
	bound := nativeReceiptTestContext("42", deny)
	spec := httpExec{URL: target.URL, UseRecordingProxy: true}
	for _, tc := range []struct {
		name string
		ctx  context.Context
		spec httpExec
	}{
		{"editor", context.Background(), spec},
		{"scope alone", intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "42"}), spec},
		{"runtime alone", intercept.WithTaskContext(context.Background(), "42", "worker", deny), spec},
		{"foreign scope", intercept.WithTargetScope(bound, intercept.TargetScope{TaskID: "43"}), spec},
		{"mixed scope", intercept.WithTargetScope(bound, intercept.TargetScope{TaskID: "42", ConversationID: 42}), spec},
		{"conversation", intercept.WithConvID(bound, 42), spec},
		{"noncanonical task", nativeReceiptTestContext("042", deny), spec},
		{"rebound emitter", intercept.WithTargetScope(intercept.WithTaskContext(bound, "43", "worker", nil), intercept.TargetScope{TaskID: "43"}), spec},
		{"direct route", bound, httpExec{URL: target.URL}},
		{"operator proxy at same address", bound, httpExec{URL: target.URL, Proxy: s.m.traffic.PanelProxyURL()}},
	} {
		t.Run(tc.name, func(t *testing.T) { runAssessmentHTTPTool(t, s, tc.ctx, tc.spec) })
	}
	s.m.trafficOn, s.m.globalProxy = false, s.m.traffic.PanelProxyURL()
	runAssessmentHTTPTool(t, s, bound, spec)
}

func TestNativeHTTPReceiptCacheAndRetry(t *testing.T) {
	previous := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(previous) })
	egress.SetProfile(egress.Profile{Name: "receipt test", RPS: 1000, Burst: 8, MaxGlobal: 8, MaxPerHost: 8, CacheTTL: time.Minute, MaxRetries: 1, MaxDelay: time.Second})
	s := newNativeReceiptTestServer(t)
	var sends atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := sends.Add(1)
		w.Header().Set("X-Request-ID", fmt.Sprintf("attempt-%d", n))
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(target.Close)
	var ids []string
	ctx := nativeReceiptTestContext("71", func(a db.Activity) {
		var receipt nativeHTTPReceipt
		if err := json.Unmarshal(a.Metadata, &receipt); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, receipt.RequestIDSHA256)
	})
	spec := httpExec{URL: target.URL, UseRecordingProxy: true}
	runAssessmentHTTPTool(t, s, ctx, spec)
	runAssessmentHTTPTool(t, s, ctx, spec)
	if sends.Load() != 2 || len(ids) != 2 || ids[0] != receiptDigest("attempt-1") || ids[1] != receiptDigest("attempt-2") {
		t.Fatalf("receiver saw %d sends, receipts %v", sends.Load(), ids)
	}
}

func TestNativeHTTPReceiptAmbiguousResponses(t *testing.T) {
	previous := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(previous) })
	egress.SetProfile(egress.Profile{Name: "off"})
	s := newNativeReceiptTestServer(t)
	var first, second *httptest.Server
	first = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-foreign":
			http.Redirect(w, r, second.URL+"/return", http.StatusFound)
		case "/same-origin":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/echo":
			w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
		case "/duplicate":
			w.Header().Add("X-Request-ID", "edge-1")
			w.Header().Add("X-Request-ID", "edge-2")
		case "/placeholder":
			w.Header().Set("X-Request-ID", "redacted")
		case "/auth-like":
			w.Header().Set("X-Request-ID", "session=credential")
		case "/cache-status":
			w.Header().Set("X-Request-ID", "edge-7")
			w.Header().Set("Cache-Status", "test-cache; hit")
		case "/age":
			w.Header().Set("X-Request-ID", "edge-7")
			w.Header().Set("Age", "10")
		case "/ok":
			w.Header().Set("X-Request-ID", "edge-7")
		}
	}))
	t.Cleanup(first.Close)
	second = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, first.URL+"/ok", http.StatusFound)
	}))
	t.Cleanup(second.Close)
	for _, path := range []string{"/to-foreign", "/echo", "/duplicate", "/missing", "/auth-like", "/placeholder", "/cache-status", "/age", "/same-origin"} {
		t.Run(path, func(t *testing.T) {
			var rows []db.Activity
			ctx := nativeReceiptTestContext("8", func(a db.Activity) { rows = append(rows, a) })
			spec := httpExec{URL: first.URL + path, UseRecordingProxy: true}
			if path == "/echo" {
				spec.Headers = map[string]string{"X-Request-ID": "caller-value"}
			}
			runAssessmentHTTPTool(t, s, ctx, spec)
			if path == "/same-origin" {
				if len(rows) != 1 || !strings.Contains(string(rows[0].Metadata), receiptDigest("/ok")) {
					t.Fatalf("same-origin redirect receipts: %+v", rows)
				}
			} else if len(rows) != 0 {
				t.Fatalf("unexpected receipts: %+v", rows)
			}
		})
	}
	ctx := nativeReceiptTestContext("8", func(a db.Activity) { t.Errorf("unexpected credential-origin receipt %s", a.Metadata) })
	runAssessmentHTTPTool(t, s, ctx, httpExec{URL: strings.Replace(first.URL, "://", "://test:fixture@", 1) + "/ok", UseRecordingProxy: true})
}

func TestNativeHTTPReceiptConcurrentTLS(t *testing.T) {
	previous := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(previous) })
	egress.SetProfile(egress.Profile{Name: "test", RPS: 1000, Burst: 8, MaxGlobal: 8, MaxPerHost: 8})
	s := newNativeReceiptTestServer(t)
	entered := make(chan int32, 2)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if r.TLS == nil || r.UserAgent() != "CommonClient/1.0" {
			t.Errorf("receiver TLS=%t User-Agent=%q", r.TLS != nil, r.UserAgent())
		}
		entered <- n
		<-release
		w.Header().Set("X-Request-ID", fmt.Sprintf("tls-%d", n))
		fmt.Fprint(w, "same response")
	}))
	t.Cleanup(target.Close)
	t.Cleanup(unblock)
	// The recorder issues DNS-name leaf certificates. Use localhost so the
	// native client exercises its ordinary CA and SAN validation.
	targetURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1) + "/same"
	raw := execJSON(t, httpExec{URL: targetURL, UseRecordingProxy: true, Headers: map[string]string{"User-Agent": "CommonClient/1.0"}, TimeoutMs: 5000})
	type result struct {
		task string
		err  error
	}
	finished := make(chan result, 2)
	for index, task := range []string{"101", "102"} {
		go func() {
			var receipts []db.Activity
			ctx := nativeReceiptTestContext(task, func(a db.Activity) { receipts = append(receipts, a) })
			res, err := s.runHTTPTool(ctx, "tls_fixture", raw, nil, nil)
			expected := receiptDigest(fmt.Sprintf("tls-%d", index+1))
			if err == nil && (res.Flatten() != `{"body":"same response","status":200}` || len(receipts) != 1 || !strings.Contains(string(receipts[0].Metadata), expected)) {
				err = fmt.Errorf("result %s, receipts %+v", res.Flatten(), receipts)
			}
			finished <- result{task: task, err: err}
		}()
		// Establish which task reached the receiver, while keeping the first
		// transaction open until the second identical request is also there.
		select {
		case n := <-entered:
			if int(n) != index+1 {
				t.Fatalf("receiver order %d", n)
			}
		case early := <-finished:
			t.Fatalf("task %s returned before reaching TLS receiver: %v", early.task, early.err)
		case <-time.After(5 * time.Second):
			t.Fatal("TLS receiver timed out")
		}
	}
	unblock()
	for range 2 {
		if r := <-finished; r.err != nil {
			t.Fatalf("task %s: %v", r.task, r.err)
		}
	}
	waitUntil(t, "two decrypted HTTPS captures", func() bool {
		rows, _, err := s.m.traffic.Page(traffic.PageQuery{Path: "/same", RespMin: -1, RespMax: -1}, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows) == 2 && rows[0].URL == targetURL && rows[1].URL == targetURL
	})
}

// At the egress transport boundary the follower selects on the request's Done
// channel while waiting for the leader's flight. Signal that point so the
// receiver can release the leader without relying on a scheduling delay.
type nativeReceiptWaitContext struct {
	context.Context
	onWait func()
}

func (ctx nativeReceiptWaitContext) Done() <-chan struct{} {
	ctx.onWait()
	return ctx.Context.Done()
}

func TestNativeHTTPReceiptCoalescedFollower(t *testing.T) {
	s := newNativeReceiptTestServer(t)
	g := egress.New(egress.Profile{Name: "test", RPS: 1000, Burst: 8, MaxGlobal: 8, MaxPerHost: 8})
	arrived, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			close(arrived)
		}
		<-release
		w.Header().Set("X-Request-ID", "flight-1")
	}))
	t.Cleanup(target.Close)
	t.Cleanup(unblock)
	ctx, cancel := context.WithTimeout(nativeReceiptTestContext("77", nil), 5*time.Second)
	t.Cleanup(cancel)
	origin, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	start := func(ctx context.Context) (*nativeHTTPObserver, <-chan error) {
		req, err := http.NewRequestWithContext(ctx, "GET", target.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		tr, recorder := s.httpToolTransport(ctx, "flight", s.chooseHTTPToolProxy(httpExec{URL: target.URL, UseRecordingProxy: true}))
		if !recorder {
			t.Fatal("expected local recorder")
		}
		observer := &nativeHTTPObserver{base: tr, origin: origin}
		done := make(chan error, 1)
		go func() {
			resp, err := g.Transport("flight", observer).RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()
				if resp.Header.Get("X-Request-ID") != "flight-1" {
					err = fmt.Errorf("response is missing the shared ID")
				}
			}
			done <- err
		}()
		return observer, done
	}
	leader, leaderDone := start(ctx)
	select {
	case <-arrived:
	case <-ctx.Done():
		t.Fatal("leader did not arrive")
	}
	waiting := make(chan struct{})
	follower, followerDone := start(nativeReceiptWaitContext{ctx, sync.OnceFunc(func() { close(waiting) })})
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("follower did not enter flight")
	}
	unblock()
	for _, done := range []<-chan error{leaderDone, followerDone} {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if hits.Load() != 1 || len(leader.receipts) != 1 || len(follower.receipts) != 0 {
		t.Fatalf("receiver %d, leader receipts %d, follower receipts %d", hits.Load(), len(leader.receipts), len(follower.receipts))
	}
}
