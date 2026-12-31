package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

func TestLoopbackRecordingProxyAuthInternalCallers(t *testing.T) {
	t.Setenv("ARTEX_RECORDING_PROXY_REQUIRE_AUTH", "")
	prevProfile := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prevProfile) })
	egress.SetProfile(egress.Profile{Name: "off"})

	addr := recordingProxyTestAddr(t)
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	if !tr.RequireAuth() {
		t.Fatal("recording proxy must require loopback authentication by default")
	}
	t.Cleanup(func() { _ = tr.Close() })
	started := make(chan error, 1)
	go func() { started <- tr.Start() }()
	waitUntil(t, "default-auth recording proxy", func() bool {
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

	agent.SetSandboxRecordingProxy(tr.ProxyAddr(), tr.PinUpstream)
	agent.SetRecordingProxyTaskURL(tr.TaskProxyURL)
	agent.SetRecordingProxyPanelURL(tr.PanelProxyURL)
	t.Cleanup(func() { agent.SetSandboxRecordingProxy("", nil) })

	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok "+r.URL.Path)
	}))
	defer target.Close()

	m := &Manager{traffic: tr, trafficOn: true, globalProxy: "http://10.0.0.1:3128"}
	s := &Server{m: m}

	if got := m.PanelProxyAddr(); got != tr.PanelProxyURL() {
		t.Fatalf("PanelProxyAddr() with capture on = %q, want %q", got, tr.PanelProxyURL())
	}
	if got := m.ProxyAddr(); got != tr.ProxyAddr() {
		t.Fatalf("ProxyAddr() with capture on = %q, want bare %q", got, tr.ProxyAddr())
	}

	// Unauthenticated loopback client must be rejected with 407.
	bareProxy, err := url.Parse(tr.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	bareClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(bareProxy), DisableKeepAlives: true}}
	resp, err := bareClient.Get(target.URL + "/unauthenticated")
	if err != nil {
		t.Fatalf("bare client GET error: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("bare client status = %d, want 407", resp.StatusCode)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("unauthenticated request reached target (%d hits)", targetHits.Load())
	}

	waitExchangeTask := func(path, wantTask string) {
		t.Helper()
		wantURL := target.URL + path
		waitUntil(t, "recorded exchange "+path, func() bool {
			var gotTask string
			if err := tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE url=?`, wantURL).Scan(&gotTask); err != nil {
				return false
			}
			if gotTask != wantTask {
				t.Errorf("%s task_id = %q, want %q", path, gotTask, wantTask)
			}
			return true
		})
	}

	// 1. Custom HTTP tool with use_recording_proxy: unattributed (/api/tools/custom/test),
	// task-attributed, retest-attributed, and sandbox-required all succeed.
	noSandbox(t)
	rawSpec, _ := json.Marshal(httpExec{Method: "GET", URL: target.URL + "/{path}", UseRecordingProxy: true})

	res, err := s.runHTTPTool(context.Background(), "test", rawSpec, map[string]any{"path": "custom-test-unattributed"}, nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "ok /custom-test-unattributed") {
		t.Fatalf("unattributed custom HTTP tool failed: err=%v out=%s", err, res.Flatten())
	}
	waitExchangeTask("/custom-test-unattributed", "")

	taskCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42})
	res, err = s.runHTTPTool(taskCtx, "task_tool", rawSpec, map[string]any{"path": "custom-task"}, nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "ok /custom-task") {
		t.Fatalf("task custom HTTP tool failed: err=%v out=%s", err, res.Flatten())
	}
	waitExchangeTask("/custom-task", "42")

	retestCtx := agent.WithTrafficTaskID(context.Background(), "retest-99")
	res, err = s.runHTTPTool(retestCtx, "retest_tool", rawSpec, map[string]any{"path": "custom-retest"}, nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "ok /custom-retest") {
		t.Fatalf("retest custom HTTP tool failed: err=%v out=%s", err, res.Flatten())
	}
	waitExchangeTask("/custom-retest", "retest-99")

	// 2. Chat WebFetch wired with Manager.PanelProxyAddr() works both standalone
	// (unattributed) and for retest conversations (upgraded to task attribution).
	standaloneWF := agent.NewWebFetchTool(context.Background(), m.PanelProxyAddr(), m.ProxyCACert())
	res, err = standaloneWF.Call(context.Background(), []byte(`{"url":"`+target.URL+`/chat-standalone"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "ok /chat-standalone") {
		t.Fatalf("standalone chat WebFetch failed: err=%v out=%s", err, res.Flatten())
	}
	waitExchangeTask("/chat-standalone", "")

	retestWF := agent.NewWebFetchTool(retestCtx, m.PanelProxyAddr(), m.ProxyCACert())
	res, err = retestWF.Call(retestCtx, []byte(`{"url":"`+target.URL+`/chat-retest"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "ok /chat-retest") {
		t.Fatalf("retest chat WebFetch failed: err=%v out=%s", err, res.Flatten())
	}
	waitExchangeTask("/chat-retest", "retest-99")

	// 3. Asset enrichment engine wired with Manager.PanelProxyAddr succeeds.
	enr := enrich.New(nil, m.PanelProxyAddr, 1)
	defer enr.Close()
	probeCtx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "42", Enabled: func() bool { return false }})
	beforeHits := targetHits.Load()
	enr.ProbeSite(probeCtx, 1, target.URL+"/enrich-probe")
	waitUntil(t, "enrich probe hit target through authenticated recording proxy", func() bool {
		return targetHits.Load() > beforeHits
	})
	waitExchangeTask("/enrich-probe", "")

	// 4. Sandbox-required custom HTTP tool with use_recording_proxy still pins upstream
	// and succeeds under default RequireAuth.
	sandboxRequired(t)
	sbCtx := agent.WithSandboxRunInfo(taskCtx, agent.SandboxRunInfo{
		TaskID:     "42",
		ScopeCIDRs: []string{"127.0.0.1/32"},
	})
	res, err = s.runHTTPTool(sbCtx, "sb_tool", rawSpec, map[string]any{"path": "custom-sandbox"}, nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "ok /custom-sandbox") {
		t.Fatalf("sandbox custom HTTP tool failed: err=%v out=%s", err, res.Flatten())
	}
	waitExchangeTask("/custom-sandbox", "42")

	// 5. Capture off falls back to globalProxy for PanelProxyAddr().
	m.trafficOn = false
	if got := m.PanelProxyAddr(); got != "http://10.0.0.1:3128" {
		t.Fatalf("PanelProxyAddr() with capture off = %q, want global proxy", got)
	}
}
