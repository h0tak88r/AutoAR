package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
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
)

func readAuditEntries(t *testing.T, path string) []EgressLogEntry {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit log %s: %v", path, err)
	}
	var out []EgressLogEntry
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e EgressLogEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("invalid jsonl line %q: %v", line, err)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan audit log: %v", err)
	}
	return out
}

func TestPanelDialTokenAndToolSanitization(t *testing.T) {
	tok, err := newPanelDialToken()
	if err != nil {
		t.Fatalf("newPanelDialToken: %v", err)
	}
	if len(tok) != 64 || !IsValidPanelDialToken(tok) {
		t.Fatalf("generated token invalid: len=%d tok=%q", len(tok), tok)
	}
	for _, good := range []string{
		strings.Repeat("a", 32),
		strings.Repeat("0123456789abcdef", 4),
		strings.Repeat("f", 128),
	} {
		if !IsValidPanelDialToken(good) {
			t.Errorf("IsValidPanelDialToken(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{
		"",
		strings.Repeat("a", 31),
		strings.Repeat("a", 129),
		strings.Repeat("A", 32),
		strings.Repeat("g", 32),
		strings.Repeat("a", 31) + ":",
		strings.Repeat("a", 31) + " ",
	} {
		if IsValidPanelDialToken(bad) {
			t.Errorf("IsValidPanelDialToken(%q) = true, want false", bad)
		}
	}

	toolCases := []struct {
		in   string
		tool string
		prot string
	}{
		{"rawhttp", "rawhttp", "panel-rawhttp"},
		{"RAWHTTP", "rawhttp", "panel-rawhttp"},
		{"desync_probe", "desync_probe", "panel-desync_probe"},
		{"waf_differential", "waf_differential", "panel-waf_differential"},
		{"racehttp", "racehttp", "panel-racehttp"},
		{"auth_matrix", "auth_matrix", "panel-auth_matrix"},
		{"webfetch", "webfetch", "panel-webfetch"},
		{"verify_graphql", "verify_graphql", "panel-verify_graphql"},
		{"verify_jwt_oidc", "verify_jwt_oidc", "panel-verify_jwt_oidc"},
		{"panel", "panel", "panel"},
		{"", "panel", "panel"},
		{"bad tool name", "panel", "panel"},
		{"inject\r\nheader", "panel", "panel"},
		{"tool/slash", "panel", "panel"},
		{strings.Repeat("x", 33), "panel", "panel"},
		{strings.Repeat("x", 32), strings.Repeat("x", 32), "panel-" + strings.Repeat("x", 32)},
	}
	for _, tc := range toolCases {
		if got := SanitizePanelDialTool(tc.in); got != tc.tool {
			t.Errorf("SanitizePanelDialTool(%q) = %q, want %q", tc.in, got, tc.tool)
		}
		if got := PanelDialProtocol(tc.in); got != tc.prot {
			t.Errorf("PanelDialProtocol(%q) = %q, want %q", tc.in, got, tc.prot)
		}
	}

	pol, _ := NewEgressPolicy("t1", nil, nil, nil)
	if _, err := NewPanelDialProxy(nil, tok); err == nil {
		t.Fatal("NewPanelDialProxy(nil, tok) succeeded, want error")
	}
	if _, err := NewPanelDialProxy(pol, "short"); err == nil {
		t.Fatal("NewPanelDialProxy(pol, short) succeeded, want error")
	}
}

func TestPanelDialProxyAuthAndMethodEnforcement(t *testing.T) {
	var targetDialed atomic.Int32
	pol, err := NewEgressPolicy("t-auth", []string{"app.example.test"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	pol.Dialer = func(context.Context, string, string) (net.Conn, error) {
		targetDialed.Add(1)
		return nil, errors.New("should not dial")
	}

	token := strings.Repeat("0123456789abcdef", 4)
	ep, err := NewPanelDialProxy(pol, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(ep)
	defer srv.Close()
	proxyAddr := srv.Listener.Addr().String()

	// 1. Plain HTTP GET and POST must be refused with 405 Method Not Allowed.
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req, _ := http.NewRequest(method, "http://"+proxyAddr+"/secret", nil)
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(PanelDialUser+":"+token)))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s request: %v", method, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s status = %d, want 405", method, resp.StatusCode)
		}
	}

	// 2. CONNECT without Proxy-Authorization -> 407 + X-Artex-Auth-Error: 1.
	sendRawConnect := func(authHeader string) *http.Response {
		conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		var sb strings.Builder
		sb.WriteString("CONNECT app.example.test:80 HTTP/1.1\r\nHost: app.example.test:80\r\n")
		if authHeader != "" {
			sb.WriteString("Proxy-Authorization: " + authHeader + "\r\n")
		}
		sb.WriteString("\r\n")
		if _, err := io.WriteString(conn, sb.String()); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		return resp
	}

	resp := sendRawConnect("")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("missing auth status = %d, want 407", resp.StatusCode)
	}
	if resp.Header.Get(PanelDialAuthErrHeader) != "1" {
		t.Errorf("missing auth missing %s header", PanelDialAuthErrHeader)
	}

	// 3. CONNECT with wrong token -> 403 + X-Artex-Auth-Error: 1.
	wrongTok := strings.Repeat("fedcba9876543210", 4)
	resp = sendRawConnect("Basic " + base64.StdEncoding.EncodeToString([]byte(PanelDialUser+":"+wrongTok)))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get(PanelDialAuthErrHeader) != "1" {
		t.Errorf("wrong token status=%d header=%q, want 403 + %s=1", resp.StatusCode, resp.Header.Get(PanelDialAuthErrHeader), PanelDialAuthErrHeader)
	}

	// 4. CONNECT with wrong username -> 403 + X-Artex-Auth-Error: 1.
	resp = sendRawConnect("Basic " + base64.StdEncoding.EncodeToString([]byte("other:"+token)))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get(PanelDialAuthErrHeader) != "1" {
		t.Errorf("wrong user status=%d header=%q, want 403 + %s=1", resp.StatusCode, resp.Header.Get(PanelDialAuthErrHeader), PanelDialAuthErrHeader)
	}

	// 5. DialPanelProxy with wrong token returns ErrPanelDialAuth and never leaks token.
	_, err = DialPanelProxy(context.Background(), proxyAddr, wrongTok, "rawhttp", "app.example.test:80")
	if !errors.Is(err, ErrPanelDialAuth) {
		t.Fatalf("DialPanelProxy wrong token err = %v, want ErrPanelDialAuth", err)
	}
	if strings.Contains(err.Error(), wrongTok) || strings.Contains(err.Error(), token) {
		t.Fatalf("DialPanelProxy error leaked token: %v", err)
	}

	if targetDialed.Load() != 0 {
		t.Fatalf("targetDialed = %d, want 0", targetDialed.Load())
	}
}

func TestPanelDialProxyRawWireFidelityNoCaptureChainAndAudit(t *testing.T) {
	// Raw TCP echo server that records exact bytes received (including malformed
	// HTTP, TRACE, duplicate CL/TE headers that an HTTP proxy would reject/rewrite).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	targetPort := ln.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	var received [][]byte
	const replyPayload = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPONG"
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 4096)
				n, _ := conn.Read(buf)
				if n > 0 {
					mu.Lock()
					received = append(received, slices.Clone(buf[:n]))
					mu.Unlock()
					_, _ = io.WriteString(conn, replyPayload)
				}
			}(c)
		}
	}()

	auditPath := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("t-wire", auditPath, io.Discard)
	defer logger.Close()

	pol, err := NewEgressPolicy("t-wire", []string{"target.example.test"}, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	// Resolve target.example.test to a public RFC 5737 IP so policy passes, and
	// route Dialer to our local raw TCP server.
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
	}
	pol.Dialer = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}

	token, err := newPanelDialToken()
	if err != nil {
		t.Fatal(err)
	}
	ep, err := NewPanelDialProxy(pol, token)
	if err != nil {
		t.Fatal(err)
	}
	// Even if CaptureChain is set on the struct, panel-dial MUST NEVER route through it.
	var captureHit atomic.Int32
	capSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captureHit.Add(1)
		http.Error(w, "must not chain panel dial", http.StatusTeapot)
	}))
	defer capSrv.Close()
	ep.Capture = &CaptureChain{Upstream: capSrv.Listener.Addr().String(), DirectPort: DefaultCaptureDirectPort, Token: "tok-cap"}

	srv := httptest.NewServer(ep)
	defer srv.Close()
	proxyAddr := srv.Listener.Addr().String()

	rawWire := "TRACE /smuggle HTTP/1.1\r\nHost: target.example.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
	tools := []string{"rawhttp", "desync_probe", "waf_differential", "racehttp", "auth_matrix", "webfetch", "verify_graphql", "verify_jwt_oidc"}

	for _, tool := range tools {
		conn, err := DialPanelProxy(context.Background(), proxyAddr, token, tool, fmt.Sprintf("target.example.test:%d", targetPort))
		if err != nil {
			t.Fatalf("DialPanelProxy(%s): %v", tool, err)
		}
		if _, err := io.WriteString(conn, rawWire); err != nil {
			_ = conn.Close()
			t.Fatalf("write raw wire (%s): %v", tool, err)
		}
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("read reply (%s): %v", tool, err)
		}
		if string(got) != replyPayload {
			t.Fatalf("%s reply = %q, want %q", tool, string(got), replyPayload)
		}
	}

	if captureHit.Load() != 0 {
		t.Fatalf("CaptureChain was invoked %d times on panel-dial, want 0", captureHit.Load())
	}

	mu.Lock()
	if len(received) != len(tools) {
		t.Fatalf("target received %d payloads, want %d", len(received), len(tools))
	}
	for i, payload := range received {
		if string(payload) != rawWire {
			t.Errorf("payload[%d] = %q, want exact raw wire %q", i, string(payload), rawWire)
		}
	}
	mu.Unlock()

	// Wait briefly for proxy goroutines to flush final audit lines after Close.
	deadline := time.Now().Add(3 * time.Second)
	var entries []EgressLogEntry
	for time.Now().Before(deadline) {
		entries = readAuditEntries(t, auditPath)
		if len(entries) >= len(tools) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(entries) != len(tools) {
		t.Fatalf("audit entries = %d, want %d: %+v", len(entries), len(tools), entries)
	}
	wantBytes := int64(len(rawWire) + len(replyPayload))
	gotProtos := make(map[string]EgressLogEntry, len(entries))
	for _, e := range entries {
		gotProtos[e.Protocol] = e
	}
	for _, tool := range tools {
		wantProto := "panel-" + tool
		e, ok := gotProtos[wantProto]
		if !ok {
			t.Errorf("missing audit entry for protocol %q in %+v", wantProto, entries)
			continue
		}
		if e.TaskID != "t-wire" || e.Host != "target.example.test" || e.Port != targetPort ||
			e.ResolvedIP != "198.51.100.10" || e.Decision != "allow" || e.Bytes != wantBytes {
			t.Errorf("audit entry for %s = %+v, want task=t-wire host=target.example.test port=%d ip=198.51.100.10 decision=allow bytes=%d",
				wantProto, e, targetPort, wantBytes)
		}
	}
}

func TestPanelDialProxyPolicyEnforcementAndUpstreamProxy(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("t-pol", auditPath, io.Discard)
	defer logger.Close()

	pol, err := NewEgressPolicy("t-pol", []string{"allowed.example.test"}, []string{"198.51.100.0/24"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{
		{Kind: "exact_domain", Pattern: "blocked.allowed.example.test"},
		{Kind: "cidr", Pattern: "198.51.100.99/32"},
	}); err != nil {
		t.Fatal(err)
	}
	pol.Never = []netip.Prefix{netip.MustParsePrefix("198.51.100.200/32")}
	pol.ADBEndpoints = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.55:5037")}
	pol.ADBSerial = "emulator-5554"
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "allowed.example.test":
			return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
		case "never.allowed.example.test":
			return []netip.Addr{netip.MustParseAddr("198.51.100.200")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	// Fake upstream HTTP CONNECT proxy verifying ARTEX_EGRESS_UPSTREAM_PROXY is honored.
	var upstreamTargets []string
	var upMu sync.Mutex
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		upMu.Lock()
		upstreamTargets = append(upstreamTargets, r.Host)
		upMu.Unlock()
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		c, _, err := hj.Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_, _ = io.WriteString(c, "VIA-UPSTREAM")
	}))
	defer upSrv.Close()
	upAddr := upSrv.Listener.Addr().(*net.TCPAddr)
	pol.upstream = &upstreamProxy{
		scheme:  "http",
		addr:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(upAddr.Port)),
		timeout: upstreamProxyTimeout,
	}

	token, err := newPanelDialToken()
	if err != nil {
		t.Fatal(err)
	}
	ep, err := NewPanelDialProxy(pol, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(ep)
	defer srv.Close()
	proxyAddr := srv.Listener.Addr().String()

	// 1. Out-of-scope domain -> ErrEgressDenied.
	if _, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", "evil.other.test:443"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("out-of-scope err = %v, want ErrEgressDenied", err)
	}
	// 2. Deny rule domain -> ErrEgressDenied.
	if _, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", "blocked.allowed.example.test:443"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("deny domain err = %v, want ErrEgressDenied", err)
	}
	// 3. Deny rule IP -> ErrEgressDenied.
	if _, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", "198.51.100.99:80"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("deny CIDR err = %v, want ErrEgressDenied", err)
	}
	// 4. Never CIDR -> ErrEgressDenied.
	if _, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", "198.51.100.200:80"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("never CIDR err = %v, want ErrEgressDenied", err)
	}
	// 5. ADB endpoint -> ErrEgressDenied + logged as deny_adb.
	if _, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", "198.51.100.55:5037"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("ADB endpoint err = %v, want ErrEgressDenied", err)
	}
	// 6. Allowed domain routes through upstream proxy using pinned IP!
	conn, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", "allowed.example.test:8080")
	if err != nil {
		t.Fatalf("allowed domain via upstream proxy: %v", err)
	}
	body, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(body) != "VIA-UPSTREAM" {
		t.Fatalf("body = %q, err = %v, want VIA-UPSTREAM", string(body), err)
	}

	upMu.Lock()
	if !slices.Equal(upstreamTargets, []string{"198.51.100.10:8080"}) {
		t.Fatalf("upstreamTargets = %v, want [198.51.100.10:8080]", upstreamTargets)
	}
	upMu.Unlock()

	deadline := time.Now().Add(3 * time.Second)
	var entries []EgressLogEntry
	for time.Now().Before(deadline) {
		entries = readAuditEntries(t, auditPath)
		if len(entries) >= 7 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	decisions := make([]string, 0, len(entries))
	for _, e := range entries {
		decisions = append(decisions, e.Decision)
	}
	for _, want := range []string{"deny", "deny_adb", EgressDecisionUpstreamProxy, "allow"} {
		if !slices.Contains(decisions, want) {
			t.Errorf("audit decisions %v missing %q", decisions, want)
		}
	}
}

type fakeEgressDialBackend struct {
	mu    sync.Mutex
	calls []struct {
		taskID string
		req    EgressDialRequest
	}
	resp EgressDialResponse
	err  error
}

func (f *fakeEgressDialBackend) Ping(context.Context) error           { return nil }
func (f *fakeEgressDialBackend) Recover(context.Context) (int, error) { return 0, nil }
func (f *fakeEgressDialBackend) WorkerCount() int                     { return 0 }
func (f *fakeEgressDialBackend) Exec(context.Context, string, ExecRequest) (ExecResponse, error) {
	return ExecResponse{}, nil
}
func (f *fakeEgressDialBackend) CancelExec(context.Context, string, string) error { return nil }
func (f *fakeEgressDialBackend) Kill(context.Context, string) error               { return nil }
func (f *fakeEgressDialBackend) Delete(context.Context, string) error             { return nil }
func (f *fakeEgressDialBackend) EnsureEgressDial(_ context.Context, taskID string, req EgressDialRequest) (EgressDialResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, struct {
		taskID string
		req    EgressDialRequest
	}{taskID: taskID, req: req})
	if f.err != nil {
		return EgressDialResponse{}, f.err
	}
	return f.resp, nil
}

func TestRunnerEgressDialEndpointAndClient(t *testing.T) {
	const runnerTok = "runner-secret-token-for-egress-dial"
	panelTok, err := newPanelDialToken()
	if err != nil {
		t.Fatal(err)
	}
	fb := &fakeEgressDialBackend{
		resp: EgressDialResponse{Addr: "172.31.7.10:3130", Token: panelTok},
	}
	rs, err := NewRunnerServer(runnerTok, "test", fb)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()

	// 1. Missing or wrong Bearer token -> 401.
	badClient := NewClient(srv.URL, "wrong-token")
	if _, err := badClient.EnsureEgressDial(context.Background(), "task-1", EgressDialRequest{}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong runner token err = %v, want ErrUnauthorized", err)
	}
	reqNoAuth, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks/task-1/egress-dial", strings.NewReader(`{}`))
	respNoAuth, err := http.DefaultClient.Do(reqNoAuth)
	if err != nil {
		t.Fatal(err)
	}
	_ = respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing auth status = %d, want 401", respNoAuth.StatusCode)
	}

	// 2. Unknown JSON field rejected with 400.
	reqBadField, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks/task-1/egress-dial", strings.NewReader(`{"unknown_field":true}`))
	reqBadField.Header.Set("Authorization", "Bearer "+runnerTok)
	respBadField, err := http.DefaultClient.Do(reqBadField)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBadField.Body.Close()
	if respBadField.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d, want 400", respBadField.StatusCode)
	}

	// 3. Valid Client.EnsureEgressDial round-trip.
	client := NewClient(srv.URL, runnerTok)
	ca, _ := testCert(t, true)
	got, err := client.EnsureEgressDial(context.Background(), "task-1", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		ScopeCIDRs:   []string{"198.51.100.0/24"},
		DenyRules:    []DenyRule{{Kind: "exact_domain", Pattern: "admin.app.example.test"}},
		Capture:      &ExecCapture{CACertPEM: ca, Token: "cap-tok-1"},
	})
	if err != nil {
		t.Fatalf("EnsureEgressDial: %v", err)
	}
	if got.Addr != "172.31.7.10:3130" || got.Token != panelTok {
		t.Fatalf("got = %+v, want addr=172.31.7.10:3130 token=%s", got, panelTok)
	}
	fb.mu.Lock()
	if len(fb.calls) != 1 || fb.calls[0].taskID != "task-1" || !slices.Equal(fb.calls[0].req.ScopeDomains, []string{"app.example.test"}) || len(fb.calls[0].req.DenyRules) != 1 {
		t.Fatalf("recorded backend calls = %+v", fb.calls)
	}
	fb.mu.Unlock()

	// 4. Invalid deny rule rejected with 400 before hitting backend.
	if _, err := client.EnsureEgressDial(context.Background(), "task-1", EgressDialRequest{
		DenyRules: []DenyRule{{Kind: "bogus", Pattern: "x"}},
	}); err == nil {
		t.Fatal("invalid deny rule succeeded, want error")
	}
}

type panelDialDockerFake struct {
	captureDocker
	proxySeq int
	proxyIPs map[string]string // container ID -> capture-net IP
	attached map[string]bool   // container ID -> connected to DefaultCaptureNet
}

func (f *panelDialDockerFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/containers/create" && strings.HasPrefix(r.URL.Query().Get("name"), "artex-egress-"):
		var spec struct {
			Env        []string
			Labels     map[string]string
			HostConfig struct {
				Binds      []string
				ExtraHosts []string
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&spec)
		f.mu.Lock()
		f.proxySeq++
		id := fmt.Sprintf("proxy-%d", f.proxySeq)
		if f.proxyIPs == nil {
			f.proxyIPs = map[string]string{}
			f.attached = map[string]bool{}
		}
		f.proxyIPs[id] = fmt.Sprintf("172.31.7.%d", 10+f.proxySeq)
		f.proxies = append(f.proxies, spec.Env)
		f.proxyExtraHosts = append(f.proxyExtraHosts, spec.HostConfig.ExtraHosts)
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
		return
	case r.Method == http.MethodPost && p == "/networks/"+DefaultCaptureNet+"/connect":
		var body struct {
			Container string `json:"Container"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		if f.attached == nil {
			f.attached = map[string]bool{}
		}
		f.attached[body.Container] = true
		f.connects = append(f.connects, DefaultCaptureNet)
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		return
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/proxy-") && strings.HasSuffix(p, "/json"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/json")
		f.mu.Lock()
		ip := f.proxyIPs[id]
		onCap := f.attached[id]
		f.mu.Unlock()
		nets := map[string]any{
			DefaultEgressNet: map[string]any{"IPAddress": "172.30.0.10"},
		}
		if onCap && ip != "" {
			nets[DefaultCaptureNet] = map[string]any{"IPAddress": ip}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":    id,
			"State": map[string]any{"Running": true},
			"NetworkSettings": map[string]any{
				"Networks": nets,
			},
		})
		return
	}
	f.captureDocker.ServeHTTP(w, r)
}

func TestDockerBackendEnsureEgressDial(t *testing.T) {
	f := &panelDialDockerFake{}
	b, _ := newCaptureBackend(t, f, "")
	ctx := context.Background()

	// 1. EnsureEgressDial creates ONLY the proxy (no worker), attaches capture-net,
	// sets ARTEX_PANEL_DIAL_PORT + ARTEX_PANEL_DIAL_TOKEN, and puts capture-net on NeverCIDRs.
	resp1, err := b.EnsureEgressDial(ctx, "t1", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
	})
	if err != nil {
		t.Fatalf("EnsureEgressDial #1: %v", err)
	}
	if resp1.Addr != "172.31.7.11:3130" {
		t.Fatalf("addr = %q, want 172.31.7.11:3130", resp1.Addr)
	}
	if !IsValidPanelDialToken(resp1.Token) {
		t.Fatalf("invalid token: %q", resp1.Token)
	}
	proxies, workers, _ := f.snapshot()
	if len(workers) != 0 {
		t.Fatalf("EnsureEgressDial created %d workers, want 0", len(workers))
	}
	if len(proxies) != 1 {
		t.Fatalf("proxies created = %d, want 1", len(proxies))
	}
	if envValue(proxies[0], EnvPanelDialPort) != "3130" || envValue(proxies[0], EnvPanelDialToken) != resp1.Token {
		t.Fatalf("proxy env missing panel dial port/token: %v", proxies[0])
	}
	if never := envValue(proxies[0], "ARTEX_NEVER_CIDRS"); !strings.Contains(never, "172.31.7.0/24") {
		t.Fatalf("ARTEX_NEVER_CIDRS = %q, want capture-net 172.31.7.0/24", never)
	}
	if got := f.networkConnects(); !slices.Equal(got, []string{DefaultEgressNet, DefaultCaptureNet}) {
		t.Fatalf("network connects = %v, want [egress-net capture-net]", got)
	}

	// 2. Unchanged policy reuses proxy and token.
	resp2, err := b.EnsureEgressDial(ctx, "t1", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
	})
	if err != nil {
		t.Fatalf("EnsureEgressDial #2: %v", err)
	}
	if resp2 != resp1 {
		t.Fatalf("unchanged scope changed endpoint: %+v vs %+v", resp2, resp1)
	}
	proxies, _, _ = f.snapshot()
	if len(proxies) != 1 {
		t.Fatalf("unchanged scope recreated proxy: count=%d", len(proxies))
	}

	// 3. Updated DenyRules recreates proxy with a fresh token (zero split-brain).
	resp3, err := b.EnsureEgressDial(ctx, "t1", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		DenyRules:    []DenyRule{{Kind: "exact_domain", Pattern: "admin.app.example.test"}},
	})
	if err != nil {
		t.Fatalf("EnsureEgressDial #3: %v", err)
	}
	if resp3.Token == resp1.Token || !IsValidPanelDialToken(resp3.Token) {
		t.Fatalf("scope/deny change did not rotate token: old=%q new=%q", resp1.Token, resp3.Token)
	}
	if resp3.Addr != "172.31.7.12:3130" {
		t.Fatalf("recreated proxy addr = %q, want 172.31.7.12:3130", resp3.Addr)
	}

	// 4. Open (non-internal) capture-net fails closed.
	fOpen := &panelDialDockerFake{}
	fOpen.openCaptureNet = true
	bOpen, _ := newCaptureBackend(t, fOpen, "")
	if _, err := bOpen.EnsureEgressDial(ctx, "t-open", EgressDialRequest{ScopeDomains: []string{"app.example.test"}}); err == nil {
		t.Fatal("open capture-net accepted, want fail-closed error")
	}

	// 5. Missing capture-net subnet fails closed.
	fNoCap := &panelDialDockerFake{}
	fNoCap.noCaptureSubnet = true
	bNoCap, _ := newCaptureBackend(t, fNoCap, "")
	if _, err := bNoCap.EnsureEgressDial(ctx, "t-nocap", EgressDialRequest{ScopeDomains: []string{"app.example.test"}}); err == nil {
		t.Fatal("missing capture-net subnet accepted, want fail-closed error")
	}
}

func TestDockerBackendEnsureEgressDialAttachesExistingUnchainedProxy(t *testing.T) {
	f := &panelDialDockerFake{}
	b, _ := newCaptureBackend(t, f, "")
	ctx := context.Background()

	// Start task via ensureTaskCapture with capture OFF (so proxy joins egress-net
	// only, while capture-net subnet is already in ARTEX_NEVER_CIDRS).
	if _, err := b.ensureTaskCapture(ctx, "t-attach", []string{"app.example.test"}, nil, nil, &captureRequest{}); err != nil {
		t.Fatalf("ensureTaskCapture: %v", err)
	}
	if got := f.networkConnects(); !slices.Equal(got, []string{DefaultEgressNet}) {
		t.Fatalf("initial connects = %v, want [egress-net]", got)
	}
	_, _, removedBefore := f.snapshot()

	// EnsureEgressDial should attach the existing proxy to capture-net in place
	// without recreating it!
	resp, err := b.EnsureEgressDial(ctx, "t-attach", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
	})
	if err != nil {
		t.Fatalf("EnsureEgressDial: %v", err)
	}
	if resp.Addr != "172.31.7.11:3130" || !IsValidPanelDialToken(resp.Token) {
		t.Fatalf("resp = %+v", resp)
	}
	proxies, _, removedAfter := f.snapshot()
	if len(proxies) != 1 || len(removedAfter) != len(removedBefore) {
		t.Fatalf("existing proxy should be attached in place, not recreated: proxies=%d removedBefore=%v removedAfter=%v", len(proxies), removedBefore, removedAfter)
	}
	if got := f.networkConnects(); !slices.Equal(got, []string{DefaultEgressNet, DefaultCaptureNet}) {
		t.Fatalf("connects after EnsureEgressDial = %v, want [egress-net capture-net]", got)
	}
}

func TestKubernetesBackendEnsureEgressDial(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	panelLabels := map[string]string{"app.kubernetes.io/name": "artex", "app.kubernetes.io/component": "panel"}
	// CaptureUpstream is intentionally empty: panel-dial works even with capture off!
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.CapturePodLabels = panelLabels
	})
	ctx := context.Background()

	// 1. EnsureEgressDial creates proxy pod + Service + NetworkPolicy, NO worker pod.
	resp1, err := b.EnsureEgressDial(ctx, "task-pd", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		ScopeCIDRs:   []string{"198.51.100.0/24"},
	})
	if err != nil {
		t.Fatalf("EnsureEgressDial #1: %v", err)
	}
	kt := b.getTask("task-pd")
	if kt == nil || kt.proxyPod == "" || kt.workerPod != "" {
		t.Fatalf("unexpected task state after EnsureEgressDial: %+v", kt)
	}
	wantAddr := net.JoinHostPort(kt.proxyIP, "3130")
	if resp1.Addr != wantAddr || !IsValidPanelDialToken(resp1.Token) {
		t.Fatalf("resp1 = %+v, want addr=%s and valid token", resp1, wantAddr)
	}

	proxyPod := f.obj("pods", kt.proxyPod)
	proxyEnv := kubePodEnvMap(proxyPod)
	if proxyEnv[EnvPanelDialPort] != "3130" || proxyEnv[EnvPanelDialToken] != resp1.Token {
		t.Fatalf("proxy pod env missing panel dial vars: %v", proxyEnv)
	}
	if ports := kubePodPorts(proxyPod); !slices.Contains(ports, DefaultPanelDialPort) {
		t.Fatalf("proxy pod ports = %v, want %d", ports, DefaultPanelDialPort)
	}

	h := kubeTaskHash("task-pd")
	proxySvc := f.obj("services", "artex-p-"+h)
	svcPorts, _ := dig(proxySvc, "spec", "ports").([]any)
	hasSvc3130 := false
	for _, p := range svcPorts {
		if port, ok := dig(p, "port").(float64); ok && int(port) == DefaultPanelDialPort {
			hasSvc3130 = true
		}
	}
	if !hasSvc3130 {
		t.Fatalf("proxy Service missing port 3130: %v", proxySvc)
	}

	proxyPol := f.obj("networkpolicies", "artex-p-"+h)
	if !kubePolicyHasPeerPort(proxyPol, "ingress", "from", panelLabels, DefaultPanelDialPort) {
		t.Fatalf("proxy NetworkPolicy missing panel ingress on 3130: %v", proxyPol)
	}
	if kubePolicyHasPeerPort(proxyPol, "ingress", "from", panelLabels, DefaultProxyPort) {
		t.Fatalf("proxy NetworkPolicy must NOT allow panel ingress on worker proxy port 3128")
	}
	if kubePolicyHasPeerPort(proxyPol, "ingress", "from", panelLabels, DefaultCaptureDirectPort) {
		t.Fatalf("proxy NetworkPolicy must NOT allow capture direct port 3129 when capture is off")
	}

	// 2. Subsequent Exec reuses the proxy pod and creates the worker pod cleanly.
	req := execReq("id")
	req.ScopeDomains = []string{"app.example.test"}
	req.ScopeCIDRs = []string{"198.51.100.0/24"}
	if _, err := b.Exec(ctx, "task-pd", req); err != nil {
		t.Fatalf("Exec after EnsureEgressDial: %v", err)
	}
	kt = b.getTask("task-pd")
	if kt == nil || kt.workerPod == "" {
		t.Fatal("Exec did not create worker pod")
	}
	if kt.proxyPod != dig(proxyPod, "metadata", "name") {
		t.Fatalf("Exec unexpectedly recreated proxy pod: %s vs %v", kt.proxyPod, dig(proxyPod, "metadata", "name"))
	}

	// 3. Updating DenyRules via EnsureEgressDial recreates the proxy pod with a fresh token.
	oldProxyName := kt.proxyPod
	resp2, err := b.EnsureEgressDial(ctx, "task-pd", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		ScopeCIDRs:   []string{"198.51.100.0/24"},
		DenyRules:    []DenyRule{{Kind: "exact_domain", Pattern: "admin.app.example.test"}},
	})
	if err != nil {
		t.Fatalf("EnsureEgressDial #2: %v", err)
	}
	kt = b.getTask("task-pd")
	if kt == nil || kt.proxyPod == oldProxyName || resp2.Token == resp1.Token || !IsValidPanelDialToken(resp2.Token) {
		t.Fatalf("scope/deny update should recreate proxy pod and rotate token: oldPod=%s newPod=%s oldTok=%s newTok=%s",
			oldProxyName, kt.proxyPod, resp1.Token, resp2.Token)
	}

	// 4. Without CapturePodLabels, EnsureEgressDial fails closed.
	fNoLabels, srvNoLabels := newFakeKubeAPI(t)
	bNoLabels := newTestKubeBackend(t, fNoLabels, srvNoLabels)
	if _, err := bNoLabels.EnsureEgressDial(ctx, "task-no-labels", EgressDialRequest{}); err == nil {
		t.Fatal("EnsureEgressDial without CapturePodLabels succeeded, want fail-closed error")
	}
}

func TestAppendEgressLoggerAppendsAndRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "task-1", "egress.jsonl")
	l := NewAppendEgressLogger("task-1", logPath, io.Discard)
	defer l.Close()

	l.Log(EgressLogEntry{Host: "app.example.test", Port: 443, ResolvedIP: "198.51.100.1", Protocol: "panel-rawhttp", Decision: "allow", Bytes: 123})
	l.Log(EgressLogEntry{Host: "evil.example.test", Port: 80, Protocol: "panel-webfetch", Decision: "deny", Bytes: 0})

	entries := readAuditEntries(t, logPath)
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	if entries[0].Protocol != "panel-rawhttp" || entries[0].Decision != "allow" || entries[0].Bytes != 123 {
		t.Errorf("entry[0] = %+v", entries[0])
	}
	if entries[1].Protocol != "panel-webfetch" || entries[1].Decision != "deny" {
		t.Errorf("entry[1] = %+v", entries[1])
	}

	// Symlink target must be refused rather than written through.
	target := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(dir, "symlink.jsonl")
	if err := os.Symlink(target, symPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	ls := NewAppendEgressLogger("task-sym", symPath, io.Discard)
	ls.Log(EgressLogEntry{Host: "x", Port: 80, Protocol: "panel-rawhttp", Decision: "allow", Bytes: 1})
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "untouched" {
		t.Fatalf("append logger wrote through symlink: %q", string(raw))
	}
}

func TestPanelDialStopsWireConnOnRejectedKeepAliveRequests(t *testing.T) {
	pol, err := NewEgressPolicy("t-wireconn", []string{"app.example.test"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := newPanelDialToken()
	if err != nil {
		t.Fatal(err)
	}
	ep, err := NewPanelDialProxy(pol, token)
	if err != nil {
		t.Fatal(err)
	}

	wires := make(chan *wireConn, 4)
	ep.httpServer.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if wc, ok := c.(*wireConn); ok {
			wires <- wc
		}
		return withWireConn(ctx, c)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = ep.httpServer.Serve(wireListener{ln}) }()
	t.Cleanup(func() { _ = ep.Close(); _ = ln.Close() })

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	br := bufio.NewReader(conn)
	pad := strings.Repeat("A", 8192)
	const reqCount = 128
	for i := 0; i < reqCount; i++ {
		req := fmt.Sprintf("GET /reject-%d HTTP/1.1\r\nHost: panel.local\r\nX-Pad: %s\r\nConnection: keep-alive\r\n\r\n", i, pad)
		if _, err := io.WriteString(conn, req); err != nil {
			t.Fatalf("write request %d: %v", i, err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read response %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("request %d status = %d, want 405", i, resp.StatusCode)
		}
	}

	wc := <-wires
	wc.mu.Lock()
	off := wc.off
	retained := len(wc.head)
	wc.mu.Unlock()
	if !off || retained != 0 {
		t.Fatalf("wireConn after %d rejected keep-alive GETs: off=%t retained=%d bytes, want off=true retained=0", reqCount, off, retained)
	}
}

func TestPanelDialProxyPinnedIPEnforcement(t *testing.T) {
	// Raw TCP echo server verifying we actually dial the target when allowed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	targetPort := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "PINNED-OK")
			}(c)
		}
	}()

	auditPath := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("t-pin", auditPath, io.Discard)
	defer logger.Close()

	// Domain-only scope (no ScopeCIDRs!) to prove X-Artex-Pinned-IP works with
	// domain-scoped targets without widening scope.
	pol, err := NewEgressPolicy("t-pin", []string{"app.example.test"}, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{
		{Kind: "cidr", Pattern: "198.51.100.99/32"},
	}); err != nil {
		t.Fatal(err)
	}
	pol.Never = []netip.Prefix{netip.MustParsePrefix("198.51.100.200/32")}
	pol.ADBEndpoints = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.55:5037")}
	pol.ADBSerial = "emulator-5554"

	var resolveMu sync.Mutex
	resolvedAddrs := []netip.Addr{
		netip.MustParseAddr("198.51.100.11"),
		netip.MustParseAddr("198.51.100.22"),
		netip.MustParseAddr("198.51.100.55"),
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if strings.EqualFold(strings.TrimSuffix(host, "."), "app.example.test") {
			resolveMu.Lock()
			defer resolveMu.Unlock()
			return slices.Clone(resolvedAddrs), nil
		}
		return nil, errors.New("nxdomain")
	}

	var dialMu sync.Mutex
	var dialed []string
	pol.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialMu.Lock()
		dialed = append(dialed, addr)
		dialMu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}

	token, err := newPanelDialToken()
	if err != nil {
		t.Fatal(err)
	}
	ep, err := NewPanelDialProxy(pol, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(ep)
	defer srv.Close()
	proxyAddr := srv.Listener.Addr().String()
	targetHostPort := fmt.Sprintf("app.example.test:%d", targetPort)

	// 1. Valid domain-only scope + matching X-Artex-Pinned-IP selects that exact
	// IP (198.51.100.22 instead of first answer 198.51.100.11).
	conn, err := DialPanelProxyPinned(context.Background(), proxyAddr, token, "rawhttp", targetHostPort, "198.51.100.22")
	if err != nil {
		t.Fatalf("valid pinned dial failed: %v", err)
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(got) != "PINNED-OK" {
		t.Fatalf("valid pinned dial reply = %q, err = %v", string(got), err)
	}
	dialMu.Lock()
	if !slices.Equal(dialed, []string{fmt.Sprintf("198.51.100.22:%d", targetPort)}) {
		t.Fatalf("dialed = %v, want [198.51.100.22:%d]", dialed, targetPort)
	}
	dialed = nil
	dialMu.Unlock()

	// 2. Spoofed X-Artex-Pinned-IP cases MUST ALL be refused with 403 and never dial.
	for _, tc := range []struct {
		name   string
		target string
		pinned string
	}{
		{"private IP on allowed domain", targetHostPort, "10.0.0.1"},
		{"never CIDR on allowed domain", targetHostPort, "198.51.100.200"},
		{"deny CIDR on allowed domain", targetHostPort, "198.51.100.99"},
		{"unrelated public IP not in DNS", targetHostPort, "203.0.113.55"},
		{"out-of-scope domain with allowed IP", fmt.Sprintf("evil.other.test:%d", targetPort), "198.51.100.22"},
		{"ADB endpoint via pinned IP", "app.example.test:5037", "198.51.100.55"},
		{"literal IP host mismatch", fmt.Sprintf("198.51.100.11:%d", targetPort), "198.51.100.22"},
	} {
		if _, err := DialPanelProxyPinned(context.Background(), proxyAddr, token, "rawhttp", tc.target, tc.pinned); !errors.Is(err, ErrEgressDenied) {
			t.Errorf("%s: err = %v, want ErrEgressDenied", tc.name, err)
		}
	}

	// 3. DNS drift: panel pinned 198.51.100.22, proxy now resolves only 198.51.100.77.
	resolveMu.Lock()
	resolvedAddrs = []netip.Addr{netip.MustParseAddr("198.51.100.77")}
	resolveMu.Unlock()
	if _, err := DialPanelProxyPinned(context.Background(), proxyAddr, token, "rawhttp", targetHostPort, "198.51.100.22"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("DNS drift err = %v, want ErrEgressDenied", err)
	}

	// 4. Malformed / duplicate X-Artex-Pinned-IP -> 400 Bad Request.
	sendWithRawPinned := func(hdrLines string) int {
		c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer c.Close()
		auth := base64.StdEncoding.EncodeToString([]byte(PanelDialUser + ":" + token))
		raw := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n%s\r\n", targetHostPort, targetHostPort, auth, hdrLines)
		_, _ = io.WriteString(c, raw)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for _, bad := range []string{
		PanelDialPinnedIPHeader + ": not-an-ip\r\n",
		PanelDialPinnedIPHeader + ": fe80::1%eth0\r\n",
		PanelDialPinnedIPHeader + ": 198.51.100.77\r\n" + PanelDialPinnedIPHeader + ": 198.51.100.77\r\n",
	} {
		if code := sendWithRawPinned(bad); code != http.StatusBadRequest {
			t.Errorf("bad header %q status = %d, want 400", bad, code)
		}
	}

	dialMu.Lock()
	if len(dialed) != 0 {
		t.Fatalf("refused/drift/malformed pinned requests dialed target: %v", dialed)
	}
	dialMu.Unlock()

	// 5. Proxy-only hostname (no X-Artex-Pinned-IP) still connects via proxy DNS.
	conn2, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", targetHostPort)
	if err != nil {
		t.Fatalf("unpinned proxy-DNS dial failed: %v", err)
	}
	got2, err := io.ReadAll(conn2)
	_ = conn2.Close()
	if err != nil || string(got2) != "PINNED-OK" {
		t.Fatalf("unpinned dial reply = %q, err = %v", string(got2), err)
	}
	dialMu.Lock()
	if !slices.Equal(dialed, []string{fmt.Sprintf("198.51.100.77:%d", targetPort)}) {
		t.Fatalf("unpinned dialed = %v, want [198.51.100.77:%d]", dialed, targetPort)
	}
	dialMu.Unlock()

	// 6. Upstream proxy honors matching pinned IP and refuses mismatched pinned IP.
	var upMu sync.Mutex
	var upTargets []string
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		upTargets = append(upTargets, r.Host)
		upMu.Unlock()
		hj, _ := w.(http.Hijacker)
		c, _, err := hj.Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\nUPSTREAM-PINNED")
	}))
	defer upSrv.Close()
	upTCP := upSrv.Listener.Addr().(*net.TCPAddr)
	pol.upstream = &upstreamProxy{
		scheme:  "http",
		addr:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(upTCP.Port)),
		timeout: upstreamProxyTimeout,
	}
	if _, err := DialPanelProxyPinned(context.Background(), proxyAddr, token, "rawhttp", targetHostPort, "198.51.100.22"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("upstream mismatched pin err = %v, want ErrEgressDenied", err)
	}
	conn3, err := DialPanelProxyPinned(context.Background(), proxyAddr, token, "rawhttp", targetHostPort, "198.51.100.77")
	if err != nil {
		t.Fatalf("upstream matching pin failed: %v", err)
	}
	got3, err := io.ReadAll(conn3)
	_ = conn3.Close()
	if err != nil || string(got3) != "UPSTREAM-PINNED" {
		t.Fatalf("upstream reply = %q, err = %v", string(got3), err)
	}
	upMu.Lock()
	if !slices.Equal(upTargets, []string{fmt.Sprintf("198.51.100.77:%d", targetPort)}) {
		t.Fatalf("upstream targets = %v, want [198.51.100.77:%d]", upTargets, targetPort)
	}
	upMu.Unlock()

	// Verify deny_pinned_mismatch was audited.
	deadline := time.Now().Add(3 * time.Second)
	sawMismatch := false
	for time.Now().Before(deadline) {
		for _, e := range readAuditEntries(t, auditPath) {
			if e.Decision == "deny_pinned_mismatch" {
				sawMismatch = true
				break
			}
		}
		if sawMismatch {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawMismatch {
		t.Errorf("egress.jsonl missing deny_pinned_mismatch entry")
	}
}
