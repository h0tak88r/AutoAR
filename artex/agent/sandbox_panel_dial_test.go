package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

func readAgentAuditEntries(t *testing.T, path string) []sandbox.EgressLogEntry {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read audit log %s: %v", path, err)
	}
	var out []sandbox.EgressLogEntry
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e sandbox.EgressLogEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("invalid jsonl %q: %v", line, err)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan audit log: %v", err)
	}
	return out
}

func randomHexToken(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

type trackedHijackRW struct {
	http.ResponseWriter
	onConn func(net.Conn)
}

func (w *trackedHijackRW) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacking unsupported")
	}
	c, rw, err := hj.Hijack()
	if err == nil && w.onConn != nil {
		w.onConn(c)
	}
	return c, rw, err
}

// inProcessPanelProxy wraps one httptest.Server running sandbox.NewPanelDialProxy
// so Close deterministically closes every hijacked tunnel and waits for all
// proxy handlers (including their final audit log writes) to exit before
// returning. Without draining hijacked handlers, httptest.Server.Close returns
// while relay goroutines are still writing egress.jsonl into t.TempDir().
type inProcessPanelProxy struct {
	srv    *httptest.Server
	logger *sandbox.EgressLogger

	wg     sync.WaitGroup
	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

func (p *inProcessPanelProxy) trackConn(c net.Conn) {
	if c == nil {
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = c.Close()
		return
	}
	if p.conns == nil {
		p.conns = make(map[net.Conn]struct{})
	}
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}

func (p *inProcessPanelProxy) close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	conns := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	clear(p.conns)
	p.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
	if p.srv != nil {
		p.srv.CloseClientConnections()
		p.srv.Close()
	}
	p.wg.Wait()
	if p.logger != nil {
		p.logger.Close()
	}
}

// inProcessPanelDialBackend implements sandbox.Backend + sandbox.EgressDialRunner
// using a real sandbox.NewPanelDialProxy writing to auditPath.
type inProcessPanelDialBackend struct {
	t            *testing.T
	auditPath    string
	targetAddr   string
	proxyResolve func(context.Context, string) ([]netip.Addr, error)
	tunnelsPath  string

	mu            sync.Mutex
	failNext      error
	overrideAddr  string
	overrideToken string
	ensureCalls   int
	dialedTargets []string
	lastReq       sandbox.EgressDialRequest
	proxy         *inProcessPanelProxy
	proxyToken    string
	proxyPolicyFP string
}

func (b *inProcessPanelDialBackend) Ping(context.Context) error           { return nil }
func (b *inProcessPanelDialBackend) Recover(context.Context) (int, error) { return 0, nil }
func (b *inProcessPanelDialBackend) WorkerCount() int                     { return 0 }
func (b *inProcessPanelDialBackend) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}
func (b *inProcessPanelDialBackend) CancelExec(context.Context, string, string) error { return nil }
func (b *inProcessPanelDialBackend) Kill(context.Context, string) error               { return nil }
func (b *inProcessPanelDialBackend) Delete(context.Context, string) error             { return nil }

func (b *inProcessPanelDialBackend) detachProxyLocked() *inProcessPanelProxy {
	old := b.proxy
	b.proxy = nil
	return old
}

func (b *inProcessPanelDialBackend) Close() {
	b.mu.Lock()
	old := b.detachProxyLocked()
	b.mu.Unlock()
	old.close()
}

func (b *inProcessPanelDialBackend) rotateToken() {
	b.mu.Lock()
	b.proxyPolicyFP = "" // force proxy recreation with a fresh token on next EnsureEgressDial
	old := b.detachProxyLocked()
	b.mu.Unlock()
	old.close()
}

func (b *inProcessPanelDialBackend) EnsureEgressDial(_ context.Context, taskID string, req sandbox.EgressDialRequest) (sandbox.EgressDialResponse, error) {
	b.mu.Lock()
	b.ensureCalls++
	b.lastReq = req
	if b.failNext != nil {
		err := b.failNext
		b.mu.Unlock()
		return sandbox.EgressDialResponse{}, err
	}
	if b.overrideAddr != "" {
		tok := b.overrideToken
		if tok == "" {
			tok = b.proxyToken
		}
		if tok == "" {
			tok = randomHexToken(b.t)
			b.proxyToken = tok
		}
		addr := b.overrideAddr
		b.mu.Unlock()
		return sandbox.EgressDialResponse{Addr: addr, Token: tok}, nil
	}
	fp := egressDialPolicyFingerprint(req)
	if b.proxy != nil && b.proxy.srv != nil && b.proxyPolicyFP == fp && sandbox.IsValidPanelDialToken(b.proxyToken) {
		resp := sandbox.EgressDialResponse{Addr: b.proxy.srv.Listener.Addr().String(), Token: b.proxyToken}
		b.mu.Unlock()
		return resp, nil
	}
	old := b.detachProxyLocked()
	b.mu.Unlock()
	old.close()

	logger := sandbox.NewAppendEgressLogger(taskID, b.auditPath, io.Discard)
	pol, err := sandbox.NewEgressPolicy(taskID, req.ScopeDomains, req.ScopeCIDRs, logger)
	if err != nil {
		logger.Close()
		return sandbox.EgressDialResponse{}, err
	}
	if err := pol.SetDeny(req.DenyRules); err != nil {
		logger.Close()
		return sandbox.EgressDialResponse{}, err
	}
	proxy := &inProcessPanelProxy{logger: logger}
	pol.Resolver = b.proxyResolve
	pol.TunnelsPath = b.tunnelsPath
	pol.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		b.mu.Lock()
		b.dialedTargets = append(b.dialedTargets, addr)
		b.mu.Unlock()
		var d net.Dialer
		c, derr := d.DialContext(ctx, network, b.targetAddr)
		if derr == nil {
			proxy.trackConn(c)
		}
		return c, derr
	}
	tok := randomHexToken(b.t)
	ep, err := sandbox.NewPanelDialProxy(pol, tok)
	if err != nil {
		logger.Close()
		return sandbox.EgressDialResponse{}, err
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.wg.Add(1)
		defer proxy.wg.Done()
		ep.ServeHTTP(&trackedHijackRW{ResponseWriter: w, onConn: proxy.trackConn}, r)
	}))
	proxy.srv = srv

	b.mu.Lock()
	oldAfter := b.proxy
	b.proxy = proxy
	b.proxyToken = tok
	b.proxyPolicyFP = fp
	addr := srv.Listener.Addr().String()
	b.mu.Unlock()
	oldAfter.close()
	return sandbox.EgressDialResponse{Addr: addr, Token: tok}, nil
}

func TestPanelToolsRouteThroughPerTaskEgressProxyInRequiredMode(t *testing.T) {
	// Target HTTP server handling RawHTTP/TRACE, Desync, WAF, Race, WebFetch,
	// AuthMatrix, GraphQL, and JWT/OIDC endpoints.
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		switch {
		case r.Method == http.MethodTrace:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "TRACE-OK")
		case r.URL.Path == "/graphql":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"data":{"__typename":"Query"}}`)
		case r.URL.Path == "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"issuer":"http://%s","jwks_uri":"http://%s/keys"}`, r.Host, r.Host)
		case r.URL.Path == "/keys":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"keys":[]}`)
		case r.URL.Path == "/api/me":
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.Header.Get("Cookie"), aliceSession) || strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				_, _ = io.WriteString(w, `{"login":"alice-login","email":"alice@shop.test"}`)
			} else {
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			}
		case r.URL.Path == "/search":
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte("UNION+SELECT")) {
				http.Error(w, "WAF blocked", http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, "baseline-ok")
		case r.URL.Path == "/fetch":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "FETCH-VIA-PROXY")
		default:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "ok")
		}
	}))
	defer targetSrv.Close()
	targetPort := targetSrv.Listener.Addr().(*net.TCPAddr).Port
	const targetHost = "panel-target.example.test"
	targetBase := fmt.Sprintf("http://%s:%d", targetHost, targetPort)

	auditDir := t.TempDir()
	auditPath := filepath.Join(auditDir, "7", "egress.jsonl")
	proxyResolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		if strings.EqualFold(strings.TrimSuffix(host, "."), targetHost) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.42")}, nil
		}
		return nil, errors.New("nxdomain")
	}

	backend := &inProcessPanelDialBackend{
		t:            t,
		auditPath:    auditPath,
		targetAddr:   targetSrv.Listener.Addr().String(),
		proxyResolve: proxyResolve,
	}
	defer backend.Close()

	const runnerTok = "test-runner-token-panel-dial-e2e"
	rs, err := sandbox.NewRunnerServer(runnerTok, "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	runnerSrv := httptest.NewServer(rs.Handler())
	defer runnerSrv.Close()
	client := sandbox.NewClient(runnerSrv.URL, runnerTok)

	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: client})
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	store, err := openTestTraffic(t, t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	tr := &matrixStore{Traffic: store}

	// Note: panel resolver returns RFC 5737 TEST-NET-2 IP (198.51.100.42), which
	// is unreachable directly from the panel. Only the panel-dial proxy maps it
	// to targetSrv!
	ctx := context.Background()
	ctx = sandbox.WithResolver(ctx, proxyResolve)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:       "7",
		AuditLogPath: auditPath,
		ScopeDomains: []string{targetHost},
	})
	ctx = WithWireRecorder(ctx, tr)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: 7, IntentID: 1})

	ts := NewToolSet(nil, "worker")

	// 1. RawHTTP (using TRACE to prove raw wire fidelity through CONNECT tunnel!).
	rawIn, _ := json.Marshal(map[string]any{
		"method": "TRACE",
		"url":    targetBase + "/trace",
	})
	rawRes, err := ts.rawHTTPTool().Call(ctx, rawIn, &actool.ToolContext{})
	if err != nil || rawRes.IsError || !strings.Contains(rawRes.Flatten(), "TRACE-OK") {
		t.Fatalf("RawHTTP TRACE failed: err=%v res=%s", err, rawRes.Flatten())
	}

	// 2. DesyncProbe (via raw_http tool).
	desyncIn, _ := json.Marshal(map[string]any{
		"desync_probe": map[string]any{
			"carrier": map[string]any{
				"method":  "POST",
				"url":     targetBase + "/car",
				"headers": []map[string]string{{"name": "Content-Length", "value": "1"}},
				"body":    "x",
			},
			"smuggled": map[string]any{"method": "GET", "url": "/admin"},
			"follower": map[string]any{"method": "GET", "url": "/witness"},
			"variants": []string{"cl_te"},
		},
	})
	desyncRes, err := ts.rawHTTPTool().Call(ctx, desyncIn, &actool.ToolContext{})
	if err != nil || desyncRes.IsError {
		t.Fatalf("DesyncProbe failed: err=%v res=%s", err, desyncRes.Flatten())
	}

	// 3. WAFDifferential (via raw_http tool).
	wafIn, _ := json.Marshal(map[string]any{
		"waf_differential": map[string]any{
			"benign_baseline": map[string]any{
				"method":  "POST",
				"url":     targetBase + "/search",
				"headers": []map[string]string{{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
				"body":    "q=hello",
			},
			"blocked_probe": map[string]any{
				"method":  "POST",
				"url":     targetBase + "/search",
				"headers": []map[string]string{{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
				"body":    "q=UNION+SELECT",
			},
			"variants": []string{wire.WAFChunkedSplit},
		},
	})
	wafRes, err := ts.rawHTTPTool().Call(ctx, wafIn, &actool.ToolContext{})
	if err != nil || wafRes.IsError {
		t.Fatalf("WAFDifferential failed: err=%v res=%s", err, wafRes.Flatten())
	}

	// 4. RaceHTTP.
	raceIn, _ := json.Marshal(map[string]any{
		"requests": []map[string]any{
			{"method": "GET", "url": targetBase + "/race1"},
			{"method": "GET", "url": targetBase + "/race2"},
		},
	})
	raceRes, err := ts.raceHTTPTool().Call(ctx, raceIn, &actool.ToolContext{})
	if err != nil || raceRes.IsError {
		t.Fatalf("RaceHTTP failed: err=%v res=%s", err, raceRes.Flatten())
	}

	// 5. WebFetch (direct through sandbox dialer -> panel-dial proxy).
	wfTool := NewWebFetchTool(ctx, "", "")
	wfIn, _ := json.Marshal(map[string]any{"url": targetBase + "/fetch"})
	wfRes, err := wfTool.Call(ctx, wfIn, &actool.ToolContext{})
	if err != nil || wfRes.IsError || !strings.Contains(wfRes.Flatten(), "FETCH-VIA-PROXY") {
		t.Fatalf("WebFetch failed: err=%v res=%s", err, wfRes.Flatten())
	}

	// 6. AuthMatrix (record one baseline exchange via RawHTTP first, then run AuthMatrix).
	recIn, _ := json.Marshal(map[string]any{
		"method":  "GET",
		"url":     targetBase + "/api/me",
		"headers": []wire.Header{session(aliceSession)},
	})
	recRes, err := ts.rawHTTPTool().Call(ctx, recIn, &actool.ToolContext{})
	if err != nil || recRes.IsError {
		t.Fatalf("record /api/me: err=%v res=%s", err, recRes.Flatten())
	}
	var recOut struct {
		ID string `json:"exchange_id"`
	}
	if err := json.Unmarshal([]byte(recRes.Flatten()), &recOut); err != nil || recOut.ID == "" {
		t.Fatalf("unmarshal exchange_id: %v %s", err, recRes.Flatten())
	}
	amIn, _ := json.Marshal(map[string]any{
		"endpoints": []string{recOut.ID},
	})
	amRes, err := ts.authMatrixTool().Call(ctx, amIn, &actool.ToolContext{})
	if err != nil || amRes.IsError {
		t.Fatalf("AuthMatrix failed: err=%v res=%s", err, amRes.Flatten())
	}

	// 7. verify_graphql.
	gqlRecIn, _ := json.Marshal(map[string]any{
		"method":  "POST",
		"url":     targetBase + "/graphql",
		"headers": []wire.Header{{Name: "Content-Type", Value: "application/json"}},
		"body":    `{"query":"{ __typename }"}`,
	})
	gqlRecRes, err := ts.rawHTTPTool().Call(ctx, gqlRecIn, &actool.ToolContext{})
	if err != nil || gqlRecRes.IsError {
		t.Fatalf("record /graphql: err=%v res=%s", err, gqlRecRes.Flatten())
	}
	var gqlRecOut struct {
		ID string `json:"exchange_id"`
	}
	if err := json.Unmarshal([]byte(gqlRecRes.Flatten()), &gqlRecOut); err != nil || gqlRecOut.ID == "" {
		t.Fatalf("unmarshal gql exchange_id: %v %s", err, gqlRecRes.Flatten())
	}
	gqlIn, _ := json.Marshal(map[string]any{
		"exchange_id": gqlRecOut.ID,
		"checks":      []string{"introspection"},
	})
	gqlRes, err := ts.verifyGraphQLTool().Call(ctx, gqlIn, &actool.ToolContext{})
	if err != nil || gqlRes.IsError {
		t.Fatalf("verify_graphql failed: err=%v res=%s", err, gqlRes.Flatten())
	}

	// 8. verify_jwt_oidc.
	hb := b64([]byte(`{"alg":"HS256","typ":"JWT"}`))
	cb := b64([]byte(fmt.Sprintf(`{"iss":%q,"sub":"u1","exp":%d}`, targetBase, time.Now().Add(time.Hour).Unix())))
	tok := hb + "." + cb + "." + b64(jwtMAC([]byte("k"), hb+"."+cb))
	jwtIn, _ := json.Marshal(map[string]any{
		"request": map[string]any{
			"url":     targetBase + "/api/me",
			"headers": []wire.Header{{Name: "Authorization", Value: "Bearer " + tok}},
		},
		"checks": []string{"signature"},
	})
	jwtRes, err := ts.verifyJWTTool().Call(ctx, jwtIn, &actool.ToolContext{})
	if err != nil || jwtRes.IsError {
		t.Fatalf("verify_jwt_oidc failed: err=%v res=%s", err, jwtRes.Flatten())
	}

	if targetHits.Load() == 0 {
		t.Fatal("target server received 0 hits")
	}

	// Wait briefly for proxy relay goroutines to finish writing final allow lines.
	wantProtos := []string{
		"panel-rawhttp",
		"panel-desync_probe",
		"panel-waf_differential",
		"panel-racehttp",
		"panel-webfetch",
		"panel-auth_matrix",
		"panel-verify_graphql",
		"panel-verify_jwt_oidc",
	}
	deadline := time.Now().Add(3 * time.Second)
	var seenAllow map[string]int64
	for time.Now().Before(deadline) {
		entries := readAgentAuditEntries(t, auditPath)
		seenAllow = map[string]int64{}
		for _, e := range entries {
			if e.Decision == "allow" && e.Bytes > 0 {
				seenAllow[e.Protocol] += e.Bytes
			}
		}
		allPresent := true
		for _, p := range wantProtos {
			if seenAllow[p] <= 0 {
				allPresent = false
				break
			}
		}
		if allPresent {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	for _, p := range wantProtos {
		if seenAllow[p] <= 0 {
			t.Errorf("egress.jsonl missing allow entry with bytes>0 for protocol %q (seen: %v)", p, seenAllow)
		}
	}
}

func TestPanelEgressDialReconcilesScopeDenyRotatesTokenAndDefersProxyDNS(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "PROXY-DNS-OK")
	}))
	defer targetSrv.Close()
	targetPort := targetSrv.Listener.Addr().(*net.TCPAddr).Port

	const targetHost = "panel-target.example.test"
	const proxyOnlyHost = "egress-only.example.test"
	auditPath := filepath.Join(t.TempDir(), "task-dyn", "egress.jsonl")

	proxyResolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch strings.ToLower(strings.TrimSuffix(host, ".")) {
		case targetHost:
			return []netip.Addr{netip.MustParseAddr("198.51.100.42")}, nil
		case proxyOnlyHost:
			return []netip.Addr{netip.MustParseAddr("198.51.100.43")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}
	// Panel DNS knows targetHost, but does NOT know proxyOnlyHost (simulating an
	// egress-net container or ARTEX_TASK_EXTRA_HOSTS entry visible only to the proxy).
	panelResolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		if strings.EqualFold(strings.TrimSuffix(host, "."), targetHost) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.42")}, nil
		}
		return nil, errors.New("panel nxdomain")
	}

	backend := &inProcessPanelDialBackend{
		t:            t,
		auditPath:    auditPath,
		targetAddr:   targetSrv.Listener.Addr().String(),
		proxyResolve: proxyResolve,
	}
	defer backend.Close()

	const runnerTok = "test-runner-token-reconcile"
	rs, err := sandbox.NewRunnerServer(runnerTok, "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	runnerSrv := httptest.NewServer(rs.Handler())
	defer runnerSrv.Close()
	client := sandbox.NewClient(runnerSrv.URL, runnerTok)

	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: client})
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	var denyMu sync.Mutex
	var denyRules []sandbox.DenyRule
	ctx := sandbox.WithResolver(context.Background(), panelResolve)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:       "task-dyn",
		AuditLogPath: auditPath,
		ScopeDomains: []string{targetHost, proxyOnlyHost},
		ResolveDeny: func(context.Context) ([]sandbox.DenyRule, error) {
			denyMu.Lock()
			defer denyMu.Unlock()
			return slices.Clone(denyRules), nil
		},
	})
	ctx = WithWireRecorder(ctx, &fakeWireRecorder{})

	ts := NewToolSet(nil, "worker")

	// 1. Initial call succeeds through panel-dial proxy.
	callRaw := func(host string) (actool.Result, error) {
		in, _ := json.Marshal(map[string]any{"method": "GET", "url": fmt.Sprintf("http://%s:%d/ping", host, targetPort)})
		return ts.rawHTTPTool().Call(ctx, in, &actool.ToolContext{})
	}
	if res, err := callRaw(targetHost); err != nil || res.IsError || !strings.Contains(res.Flatten(), "PROXY-DNS-OK") {
		t.Fatalf("initial RawHTTP failed: err=%v res=%s", err, res.Flatten())
	}

	// 2. Proxy-only DNS hostname (panel gets NXDOMAIN) succeeds via both RawHTTP and WebFetch
	// with ZERO spurious resolve_failed audit entries!
	if res, err := callRaw(proxyOnlyHost); err != nil || res.IsError || !strings.Contains(res.Flatten(), "PROXY-DNS-OK") {
		t.Fatalf("proxy-only DNS RawHTTP failed: err=%v res=%s", err, res.Flatten())
	}
	wf := NewWebFetchTool(ctx, "", "")
	wfIn, _ := json.Marshal(map[string]any{"url": fmt.Sprintf("http://%s:%d/ping", proxyOnlyHost, targetPort)})
	if res, err := wf.Call(ctx, wfIn, &actool.ToolContext{}); err != nil || res.IsError || !strings.Contains(res.Flatten(), "PROXY-DNS-OK") {
		t.Fatalf("proxy-only DNS WebFetch failed: err=%v res=%s", err, res.Flatten())
	}
	for _, e := range readAgentAuditEntries(t, auditPath) {
		if e.Decision == sandbox.EgressDecisionResolveFailed {
			t.Errorf("unexpected resolve_failed audit entry for proxy-resolvable host: %+v", e)
		}
	}

	// 3. Rotate proxy token & restart proxy behind the scenes: cached endpoint is
	// now stale, and SandboxTaskDial must invalidate + refresh once via EnsureEgressDial.
	backend.rotateToken()
	if res, err := callRaw(targetHost); err != nil || res.IsError || !strings.Contains(res.Flatten(), "PROXY-DNS-OK") {
		t.Fatalf("RawHTTP after token rotation failed: err=%v res=%s", err, res.Flatten())
	}
	backend.mu.Lock()
	callsAfterRotate := backend.ensureCalls
	backend.mu.Unlock()
	if callsAfterRotate < 2 {
		t.Fatalf("ensureCalls = %d after token rotation, want >= 2", callsAfterRotate)
	}

	// 4. Add a block rule mid-task -> immediate refusal!
	denyMu.Lock()
	denyRules = []sandbox.DenyRule{{Kind: "exact_domain", Pattern: targetHost}}
	denyMu.Unlock()
	if res, err := callRaw(targetHost); err == nil && !res.IsError {
		t.Fatalf("RawHTTP succeeded after deny rule added: %s", res.Flatten())
	}
	wfDeniedIn, _ := json.Marshal(map[string]any{"url": fmt.Sprintf("http://%s:%d/ping", targetHost, targetPort)})
	if res, err := wf.Call(ctx, wfDeniedIn, &actool.ToolContext{}); err == nil && !res.IsError {
		t.Fatalf("WebFetch succeeded after deny rule added: %s", res.Flatten())
	}
}

// The tools of the panel reach an address behind a tunnel as the worker does. A listener
// that is gone is no failure of the target, which can pause the task.
func TestPanelToolsUseTheTunnelsOfTheTask(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "BEHIND-THE-TUNNEL")
	}))
	defer srv.Close()
	unused, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	unused.Close()
	dir := t.TempDir()
	backend := &inProcessPanelDialBackend{t: t, auditPath: filepath.Join(dir, "egress.jsonl"), targetAddr: unused.Addr().String(), tunnelsPath: filepath.Join(dir, sandbox.TunnelsFile)}
	defer backend.Close()
	const runnerTok = "test-runner-token-tunnel"
	rs, err := sandbox.NewRunnerServer(runnerTok, "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	runnerSrv := httptest.NewServer(rs.Handler())
	defer runnerSrv.Close()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: sandbox.NewClient(runnerSrv.URL, runnerTok)})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	rec := &fakeTransportRecorder{}
	// The name resolves in the egress proxy only.
	ctx := sandbox.WithResolver(t.Context(), func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("nxdomain") })
	backend.proxyResolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.20.0.5")}, nil
	}
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"files.corp.example"}, ScopeCIDRs: []string{"10.20.0.0/16:80"}})
	ctx = WithWireRecorder(WithRunInfo(ctx, RunInfo{TaskID: 7}), rec)
	ts := NewToolSet(nil, "worker")
	call := func(tool actool.CoreTool, in string) string {
		res, err := tool.Call(ctx, json.RawMessage(in), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	raw := func() string { return call(ts.rawHTTPTool(), `{"method":"GET","url":"http://10.20.0.5/a"}`) }
	name := func() string { return call(ts.rawHTTPTool(), `{"method":"GET","url":"http://files.corp.example/a"}`) }
	race := func() string {
		return call(ts.raceHTTPTool(), `{"requests":[{"method":"GET","url":"http://10.20.0.5/b"},{"method":"GET","url":"http://10.20.0.5/c"}]}`)
	}
	forwardTo := func(port int) {
		// A plain port that leads to the target: here it is the one of the target itself.
		list := fmt.Sprintf(`{"worker":"127.0.0.1","tunnels":[{"type":"forward","port":%d,"to":"10.20.0.5:80"}]}`, port)
		if err := os.WriteFile(backend.tunnelsPath, []byte(list), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	forwardTo(srv.Listener.Addr().(*net.TCPAddr).Port)
	for _, out := range []string{raw(), name()} {
		if !strings.Contains(out, "BEHIND-THE-TUNNEL") {
			t.Errorf("RawHTTP: %s", out)
		}
	}
	if out := race(); strings.Count(out, `"status":200,"exchange_id"`) != 2 {
		t.Errorf("RaceHTTP: %s", out)
	}
	forwardTo(unused.Addr().(*net.TCPAddr).Port)
	for tool, out := range map[string]string{"RawHTTP": raw(), "RawHTTP by name": name(), "RaceHTTP": race()} {
		if !strings.Contains(out, "task tunnel: the forward on port") {
			t.Errorf("%s without a listener: %s", tool, out)
		}
	}
	if len(rec.transport) != 0 {
		t.Errorf("a missing listener counts as a failure of the target: %v", rec.transport)
	}
	// Without the tunnel the same address does not answer, and that counts.
	if err := os.Remove(backend.tunnelsPath); err != nil {
		t.Fatal(err)
	}
	if raw(); len(rec.transport) != 1 {
		t.Errorf("failures of the target %v, want one", rec.transport)
	}
}

func TestPanelToolsFailClosedWhenEgressDialFailsInRequiredMode(t *testing.T) {
	// Target runs on 127.0.0.1 and is explicitly in panel ScopeCIDRs so a broken
	// fallback to direct panel dial WOULD succeed!
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = io.WriteString(w, "DIRECT-LEAK")
	}))
	defer targetSrv.Close()

	auditPath := filepath.Join(t.TempDir(), "task-fc", "egress.jsonl")
	backend := &inProcessPanelDialBackend{
		t:          t,
		auditPath:  auditPath,
		targetAddr: targetSrv.Listener.Addr().String(),
		failNext:   sandbox.ErrDockerUnavailable,
	}
	defer backend.Close()

	const runnerTok = "test-runner-token-fail-closed"
	rs, err := sandbox.NewRunnerServer(runnerTok, "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	runnerSrv := httptest.NewServer(rs.Handler())
	defer runnerSrv.Close()
	client := sandbox.NewClient(runnerSrv.URL, runnerTok)

	var unavailableCalls atomic.Int32
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: client,
		OnUnavailable: func(string, error) {
			unavailableCalls.Add(1)
		},
	})
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "task-fc",
		AuditLogPath: auditPath,
		ScopeCIDRs:   []string{"127.0.0.1/32"},
	})
	ctx = WithWireRecorder(ctx, &fakeWireRecorder{})
	ts := NewToolSet(nil, "worker")

	// Case A: runner returns 503 (ErrRunnerUnavailable).
	rawIn, _ := json.Marshal(map[string]any{"method": "GET", "url": targetSrv.URL + "/secret"})
	if res, err := ts.rawHTTPTool().Call(ctx, rawIn, &actool.ToolContext{}); err == nil && !res.IsError {
		t.Fatalf("RawHTTP bypassed failed runner: %s", res.Flatten())
	}
	raceIn, _ := json.Marshal(map[string]any{"requests": []map[string]any{{"method": "GET", "url": targetSrv.URL + "/r1"}, {"method": "GET", "url": targetSrv.URL + "/r2"}}})
	if res, err := ts.raceHTTPTool().Call(ctx, raceIn, &actool.ToolContext{}); err == nil && !res.IsError {
		t.Fatalf("RaceHTTP bypassed failed runner: %s", res.Flatten())
	}
	wf := NewWebFetchTool(ctx, "", "")
	wfIn, _ := json.Marshal(map[string]any{"url": targetSrv.URL + "/wf"})
	if res, err := wf.Call(ctx, wfIn, &actool.ToolContext{}); err == nil && !res.IsError && strings.Contains(res.Flatten(), "DIRECT-LEAK") {
		t.Fatalf("WebFetch bypassed failed runner: %s", res.Flatten())
	}
	// AuthMatrix sender dials through wirePolicyDial too.
	sender := &authMatrixSender{ctx: ctx, tool: authMatrixTool}
	_, ans := sender.deliver(wire.RawHTTPRequest{Method: "GET", URL: targetSrv.URL + "/am"}, false)
	if ans.Error == "" || ans.Status != 0 {
		t.Fatalf("AuthMatrix bypassed failed runner: %+v", ans)
	}
	if unavailableCalls.Load() == 0 {
		t.Error("OnUnavailable callback was not invoked when runner failed")
	}

	// Case B: runner succeeds but points to a closed/unreachable proxy port.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	backend.mu.Lock()
	backend.failNext = nil
	backend.overrideAddr = deadAddr
	backend.mu.Unlock()

	if res, err := ts.rawHTTPTool().Call(ctx, rawIn, &actool.ToolContext{}); err == nil && !res.IsError {
		t.Fatalf("RawHTTP fell back to direct dial on unreachable proxy: %s", res.Flatten())
	}
	if res, err := wf.Call(ctx, wfIn, &actool.ToolContext{}); err == nil && !res.IsError && strings.Contains(res.Flatten(), "DIRECT-LEAK") {
		t.Fatalf("WebFetch fell back to direct dial on unreachable proxy: %s", res.Flatten())
	}

	if targetHits.Load() != 0 {
		t.Fatalf("fail-closed violated: target received %d direct requests!", targetHits.Load())
	}
}

func TestLocalPanelAuditLoggerWritesAllowDenyRedactsSecretsAndBoundsCache(t *testing.T) {
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(nil) // non-sandbox / local mode
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	auditRoot := t.TempDir()
	t.Setenv(sandbox.EnvAuditRoot, auditRoot)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "LOCAL-AUDIT-OK")
	}))
	defer targetSrv.Close()

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:     "local-task-1",
		ScopeCIDRs: []string{"127.0.0.1/32"},
	})
	ctx = WithWireRecorder(ctx, &fakeWireRecorder{})
	ts := NewToolSet(nil, "worker")

	// 1. Allowed local RawHTTP writes allow + bytes > 0 to ARTEX_AUDIT_ROOT/<id>/egress.jsonl.
	rawIn, _ := json.Marshal(map[string]any{"method": "GET", "url": targetSrv.URL + "/ok"})
	if res, err := ts.rawHTTPTool().Call(ctx, rawIn, &actool.ToolContext{}); err != nil || res.IsError {
		t.Fatalf("local RawHTTP failed: err=%v res=%s", err, res.Flatten())
	}

	// 2. Denied URL with credentials + query secret logs ONLY host/port (never leaks secrets!).
	badIn, _ := json.Marshal(map[string]any{"method": "GET", "url": "http://alice:hunter2secret@blocked.example.test:8443/private?token=topsecret999"})
	if res, err := ts.rawHTTPTool().Call(ctx, badIn, &actool.ToolContext{}); err == nil && !res.IsError {
		t.Fatalf("blocked URL succeeded: %s", res.Flatten())
	}

	logPath := filepath.Join(auditRoot, "local-task-1", "egress.jsonl")
	rawBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read local audit log: %v", err)
	}
	if strings.Contains(string(rawBytes), "hunter2secret") || strings.Contains(string(rawBytes), "topsecret999") || strings.Contains(string(rawBytes), "alice") {
		t.Fatalf("audit log leaked URL secrets: %s", string(rawBytes))
	}
	entries := readAgentAuditEntries(t, logPath)
	sawAllow, sawDeny := false, false
	for _, e := range entries {
		if e.Protocol == "panel-rawhttp" && e.Decision == "allow" && e.Bytes > 0 {
			sawAllow = true
		}
		if e.Protocol == "panel-rawhttp" && e.Decision == "deny" && e.Host == "blocked.example.test" && e.Port == 8443 {
			sawDeny = true
		}
	}
	if !sawAllow || !sawDeny {
		t.Fatalf("expected both allow (bytes>0) and deny entries in %+v", entries)
	}

	// 3. Bounded cache holds <= panelAuditCacheMax entries across > panelAuditCacheMax tasks.
	totalTasks := panelAuditCacheMax + 20
	for i := 0; i < totalTasks; i++ {
		tid := fmt.Sprintf("cache-task-%03d", i)
		tctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: tid})
		pol := SandboxEgressPolicy(tctx)
		if pol == nil || pol.Logger == nil {
			t.Fatalf("task %s: nil policy or logger", tid)
		}
		_ = pol.CheckURLProtocol(tctx, "http://denied.example.test/", "panel-rawhttp")
	}
	panelAuditCacheMu.Lock()
	cacheLen := len(panelAuditCache)
	panelAuditCacheMu.Unlock()
	if cacheLen > panelAuditCacheMax {
		t.Fatalf("panelAuditCache grew to %d, want <= %d", cacheLen, panelAuditCacheMax)
	}
	for i := 0; i < totalTasks; i++ {
		tid := fmt.Sprintf("cache-task-%03d", i)
		p := filepath.Join(auditRoot, tid, "egress.jsonl")
		if got := readAgentAuditEntries(t, p); len(got) != 1 || got[0].Decision != "deny" {
			t.Fatalf("task %s audit entries = %+v, want 1 deny", tid, got)
		}
	}
}

func TestScopedWebFetchFailsClosedWhenTargetScopeMissingFromDialCtx(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "SCOPED-LEAK")
	}))
	defer targetSrv.Close()
	targetPort := targetSrv.Listener.Addr().(*net.TCPAddr).Port
	const targetHost = "scoped-target.example.test"

	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		if strings.EqualFold(strings.TrimSuffix(host, "."), targetHost) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.42")}, nil
		}
		return nil, errors.New("nxdomain")
	}

	auditPath := filepath.Join(t.TempDir(), "task-scoped", "egress.jsonl")
	backend := &inProcessPanelDialBackend{
		t:            t,
		auditPath:    auditPath,
		targetAddr:   targetSrv.Listener.Addr().String(),
		proxyResolve: resolve,
	}
	defer backend.Close()

	const runnerTok = "test-runner-token-scoped-wf"
	rs, err := sandbox.NewRunnerServer(runnerTok, "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	runnerSrv := httptest.NewServer(rs.Handler())
	defer runnerSrv.Close()
	client := sandbox.NewClient(runnerSrv.URL, runnerTok)

	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: client})
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	// 1. Direct dialer built with scoped=true invoked with a context missing
	// TargetScope MUST fail closed with TARGET_GATE_UNAVAILABLE without calling
	// EnsureEgressDial or dialling the panel proxy (both resolvable and proxy-only hosts!).
	runInfo := SandboxRunInfo{
		TaskID:       "task-scoped",
		AuditLogPath: auditPath,
		ScopeDomains: []string{targetHost, "proxy-only.example.test"},
	}
	unscopedDialCtx := sandbox.WithResolver(WithSandboxRunInfo(context.Background(), runInfo), resolve)
	policyFn := func(callCtx context.Context) *sandbox.EgressPolicy {
		return SandboxEgressPolicy(callCtx)
	}
	scopedDialer := sandboxScopeDialContextDynamicScoped("WebFetch", policyFn, "", true, nil)

	for _, addr := range []string{
		fmt.Sprintf("%s:%d", targetHost, targetPort),
		fmt.Sprintf("proxy-only.example.test:%d", targetPort),
	} {
		_, err := scopedDialer(unscopedDialCtx, "tcp", addr)
		code, blocked := intercept.IsTargetBlocked(err)
		if !blocked || code != intercept.TargetGateUnavailable {
			t.Fatalf("scoped dialer(%s) err = %v (code=%q blocked=%t), want TARGET_GATE_UNAVAILABLE", addr, err, code, blocked)
		}
	}

	// 2. WebFetch built from a scoped session context invoked with a context
	// missing TargetScope MUST also fail closed with TARGET_GATE_UNAVAILABLE
	// and never call EnsureEgressDial.
	scopedSessionCtx := intercept.WithTargetScope(unscopedDialCtx, intercept.TargetScope{
		TaskID:  "task-scoped",
		Enabled: func() bool { return true },
	})
	wf := NewWebFetchTool(scopedSessionCtx, "", "")
	wfIn, _ := json.Marshal(map[string]any{"url": fmt.Sprintf("http://%s:%d/secret", targetHost, targetPort)})
	res, err := wf.Call(unscopedDialCtx, wfIn, &actool.ToolContext{})
	if err == nil && !res.IsError {
		t.Fatalf("scoped WebFetch succeeded without TargetScope on call ctx: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), intercept.TargetGateUnavailable) {
		t.Fatalf("scoped WebFetch error = %q, want %s", res.Flatten(), intercept.TargetGateUnavailable)
	}
	backend.mu.Lock()
	ensureCalls := backend.ensureCalls
	backend.mu.Unlock()
	if ensureCalls != 0 {
		t.Fatalf("EnsureEgressDial called %d times on missing TargetScope, want 0", ensureCalls)
	}

	// 3. Legitimate unscoped WebFetch (scoped=false) still works cleanly.
	unscopedWF := NewWebFetchTool(unscopedDialCtx, "", "")
	resOK, err := unscopedWF.Call(unscopedDialCtx, wfIn, &actool.ToolContext{})
	if err != nil || resOK.IsError || !strings.Contains(resOK.Flatten(), "SCOPED-LEAK") {
		t.Fatalf("unscoped WebFetch failed: err=%v res=%s", err, resOK.Flatten())
	}
}

func TestPanelDialPreservesPinnedIPAndRefusesDNSDriftEndToEnd(t *testing.T) {
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = io.WriteString(w, "PIN-E2E-OK")
	}))
	defer targetSrv.Close()
	targetPort := targetSrv.Listener.Addr().(*net.TCPAddr).Port
	const targetHost = "drift.example.test"

	panelResolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		if strings.EqualFold(strings.TrimSuffix(host, "."), targetHost) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	var proxyDNSmu sync.Mutex
	proxyAddrs := []netip.Addr{
		netip.MustParseAddr("198.51.100.20"),
		netip.MustParseAddr("198.51.100.10"),
	}
	proxyResolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		if strings.EqualFold(strings.TrimSuffix(host, "."), targetHost) {
			proxyDNSmu.Lock()
			defer proxyDNSmu.Unlock()
			return slices.Clone(proxyAddrs), nil
		}
		return nil, errors.New("nxdomain")
	}

	auditPath := filepath.Join(t.TempDir(), "task-drift", "egress.jsonl")
	backend := &inProcessPanelDialBackend{
		t:            t,
		auditPath:    auditPath,
		targetAddr:   targetSrv.Listener.Addr().String(),
		proxyResolve: proxyResolve,
	}
	defer backend.Close()

	const runnerTok = "test-runner-token-pin-drift"
	rs, err := sandbox.NewRunnerServer(runnerTok, "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	runnerSrv := httptest.NewServer(rs.Handler())
	defer runnerSrv.Close()
	client := sandbox.NewClient(runnerSrv.URL, runnerTok)

	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: client})
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	ctx := sandbox.WithResolver(context.Background(), panelResolve)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:       "task-drift",
		AuditLogPath: auditPath,
		ScopeDomains: []string{targetHost}, // domain-only scope!
	})
	ctx = WithWireRecorder(ctx, &fakeWireRecorder{})
	ts := NewToolSet(nil, "worker")
	wf := NewWebFetchTool(ctx, "", "")
	targetURL := fmt.Sprintf("http://%s:%d/check", targetHost, targetPort)

	// 1. Panel pinned 198.51.100.10; proxy resolves [.20, .10] and MUST dial .10!
	rawIn, _ := json.Marshal(map[string]any{"method": "GET", "url": targetURL})
	if res, err := ts.rawHTTPTool().Call(ctx, rawIn, &actool.ToolContext{}); err != nil || res.IsError || !strings.Contains(res.Flatten(), "PIN-E2E-OK") {
		t.Fatalf("RawHTTP matching pin failed: err=%v res=%s", err, res.Flatten())
	}
	wfIn, _ := json.Marshal(map[string]any{"url": targetURL})
	if res, err := wf.Call(ctx, wfIn, &actool.ToolContext{}); err != nil || res.IsError || !strings.Contains(res.Flatten(), "PIN-E2E-OK") {
		t.Fatalf("WebFetch matching pin failed: err=%v res=%s", err, res.Flatten())
	}
	wantDialed := fmt.Sprintf("198.51.100.10:%d", targetPort)
	backend.mu.Lock()
	dialed := slices.Clone(backend.dialedTargets)
	backend.dialedTargets = nil
	backend.mu.Unlock()
	if len(dialed) != 2 || dialed[0] != wantDialed || dialed[1] != wantDialed {
		t.Fatalf("proxy dialed %v, want two dials to exact pinned IP %s", dialed, wantDialed)
	}

	// 2. DNS drift: proxy now resolves ONLY 198.51.100.20 while panel pinned .10.
	// Both RawHTTP and WebFetch MUST be refused with 403 and NEVER dial .20!
	proxyDNSmu.Lock()
	proxyAddrs = []netip.Addr{netip.MustParseAddr("198.51.100.20")}
	proxyDNSmu.Unlock()
	hitsBefore := targetHits.Load()

	if res, err := ts.rawHTTPTool().Call(ctx, rawIn, &actool.ToolContext{}); err == nil && !res.IsError {
		t.Fatalf("RawHTTP silently connected across DNS drift: %s", res.Flatten())
	}
	if res, err := wf.Call(ctx, wfIn, &actool.ToolContext{}); err == nil && !res.IsError {
		t.Fatalf("WebFetch silently connected across DNS drift: %s", res.Flatten())
	}
	if targetHits.Load() != hitsBefore {
		t.Fatalf("target received hits during DNS drift: before=%d after=%d", hitsBefore, targetHits.Load())
	}
	sawMismatch := false
	for _, e := range readAgentAuditEntries(t, auditPath) {
		if e.Decision == "deny_pinned_mismatch" {
			sawMismatch = true
			break
		}
	}
	if !sawMismatch {
		t.Fatalf("audit log missing deny_pinned_mismatch entry")
	}
}

func TestSandboxTaskDialStartupReadinessRetryAndNoRetryOn403(t *testing.T) {
	// Target echo server.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "STARTUP-RETRY-OK")
			}(c)
		}
	}()

	// Subtest A: listener starts ~120ms after EnsureEgressDial returns its port.
	t.Run("retries transient ECONNREFUSED until proxy binds", func(t *testing.T) {
		reserved, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		delayedAddr := reserved.Addr().String()
		_ = reserved.Close()

		tok := randomHexToken(t)
		pol, err := sandbox.NewEgressPolicy("task-startup", nil, []string{"127.0.0.1/32"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ep, err := sandbox.NewPanelDialProxy(pol, tok)
		if err != nil {
			t.Fatal(err)
		}

		backend := &inProcessPanelDialBackend{
			t:             t,
			auditPath:     filepath.Join(t.TempDir(), "egress.jsonl"),
			overrideAddr:  delayedAddr,
			overrideToken: tok,
		}
		defer backend.Close()

		const runnerTok = "test-runner-token-startup-retry"
		rs, err := sandbox.NewRunnerServer(runnerTok, "test", backend)
		if err != nil {
			t.Fatal(err)
		}
		runnerSrv := httptest.NewServer(rs.Handler())
		defer runnerSrv.Close()
		client := sandbox.NewClient(runnerSrv.URL, runnerTok)

		SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: client})
		t.Cleanup(func() { SetSandboxExecutor(nil) })

		var delayedSrv *http.Server
		var srvMu sync.Mutex
		started := make(chan error, 1)
		go func() {
			time.Sleep(120 * time.Millisecond)
			ln, lerr := net.Listen("tcp", delayedAddr)
			if lerr != nil {
				started <- lerr
				return
			}
			srv := &http.Server{Handler: ep}
			srvMu.Lock()
			delayedSrv = srv
			srvMu.Unlock()
			started <- nil
			_ = srv.Serve(ln)
		}()
		t.Cleanup(func() {
			srvMu.Lock()
			srv := delayedSrv
			srvMu.Unlock()
			if srv != nil {
				_ = srv.Close()
			}
		})

		ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
			TaskID:     "task-startup",
			ScopeCIDRs: []string{"127.0.0.1/32"},
		})
		conn, err := SandboxTaskDial(ctx, "RawHTTP", "tcp", targetLn.Addr().String())
		if serr := <-started; serr != nil {
			t.Skipf("reserved port %s reclaimed concurrently before delayed bind: %v", delayedAddr, serr)
		}
		if err != nil {
			t.Fatalf("SandboxTaskDial failed across 120ms startup delay: %v", err)
		}
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil || string(got) != "STARTUP-RETRY-OK" {
			t.Fatalf("reply = %q, err = %v, want STARTUP-RETRY-OK", string(got), err)
		}
	})

	// Subtest B: HTTP 403 policy denial MUST fail immediately with 0 retries!
	t.Run("never retries 403 policy denial", func(t *testing.T) {
		tok := randomHexToken(t)
		pol, err := sandbox.NewEgressPolicy("task-403", []string{"only-allowed.example.test"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		ep, err := sandbox.NewPanelDialProxy(pol, tok)
		if err != nil {
			t.Fatal(err)
		}
		var proxyAttempts atomic.Int32
		countingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proxyAttempts.Add(1)
			ep.ServeHTTP(w, r)
		}))
		defer countingSrv.Close()

		backend := &inProcessPanelDialBackend{
			t:             t,
			auditPath:     filepath.Join(t.TempDir(), "egress.jsonl"),
			overrideAddr:  countingSrv.Listener.Addr().String(),
			overrideToken: tok,
		}
		defer backend.Close()

		const runnerTok = "test-runner-token-no-retry-403"
		rs, err := sandbox.NewRunnerServer(runnerTok, "test", backend)
		if err != nil {
			t.Fatal(err)
		}
		runnerSrv := httptest.NewServer(rs.Handler())
		defer runnerSrv.Close()
		client := sandbox.NewClient(runnerSrv.URL, runnerTok)

		SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: client})
		t.Cleanup(func() { SetSandboxExecutor(nil) })

		ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
			TaskID:       "task-403",
			ScopeDomains: []string{"only-allowed.example.test"},
		})
		_, err = SandboxTaskDial(ctx, "RawHTTP", "tcp", "blocked.example.test:443")
		if !errors.Is(err, sandbox.ErrEgressDenied) {
			t.Fatalf("err = %v, want ErrEgressDenied", err)
		}
		if got := proxyAttempts.Load(); got != 1 {
			t.Fatalf("proxyAttempts = %d on 403 policy denial, want 1 (no retries)", got)
		}
	})
}
