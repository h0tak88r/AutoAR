package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

func TestBrowserMCPRowWithProxyScopedCopy(t *testing.T) {
	row := &db.MCPServer{
		Name: "browser", Transport: "stdio", Command: "playwright-mcp",
		Args: encodeJSON([]string{"--headless", "--browser", "chromium", "--proxy-server", "http://127.0.0.1:8788"}),
		Env:  encodeJSON(map[string]string{"NODE_EXTRA_CA_CERTS": "/ca.pem"}),
	}
	authURL := "http://artex-task:101.token@127.0.0.1:43210"
	scoped := browserMCPRowWithProxy(row, authURL)
	if scoped == row {
		t.Fatal("browserMCPRowWithProxy must copy the row")
	}
	args := decodeStrSlice(scoped.Args)
	if len(args) < 2 || args[len(args)-2] != "--proxy-server" || args[len(args)-1] != authURL {
		t.Fatalf("scoped args = %v", args)
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--proxy-server=") {
			t.Fatalf("stale --proxy-server= arg kept: %v", args)
		}
	}
	env := decodeStrMap(scoped.Env)
	if env["NODE_EXTRA_CA_CERTS"] != "/ca.pem" {
		t.Fatalf("CA env lost: %v", env)
	}
	if strings.Contains(string(row.Args), "token") || strings.Contains(string(row.Env), "token") {
		t.Fatalf("stored row changed/leaked credentials: %s %s", row.Args, row.Env)
	}
}

func TestBrowserMCPRowWithCaptureCAPin(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ARTEX Test Capture CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	row := &db.MCPServer{
		Name: "browser", Transport: "stdio", Command: "playwright-mcp",
		Args: encodeJSON([]string{"--headless", "--browser", "chromium"}),
		Env:  encodeJSON(map[string]string{"NODE_EXTRA_CA_CERTS": caPath}),
	}
	pinned, cleanup, err := browserMCPRowWithCaptureCAPin(row)
	if err != nil {
		t.Fatal(err)
	}
	if pinned == row || cleanup == nil {
		t.Fatal("expected a per-run copy with cleanup")
	}
	env := decodeStrMap(pinned.Env)
	cfgPath := env["PLAYWRIGHT_MCP_CONFIG"]
	if cfgPath == "" || env["NODE_EXTRA_CA_CERTS"] != caPath {
		t.Fatalf("pinned env = %v", env)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := certSPKIHash(caPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "--ignore-certificate-errors-spki-list="+spki) {
		t.Fatalf("capture config lacks CA SPKI pin: %s", raw)
	}
	if strings.Contains(string(raw), `"--ignore-certificate-errors"`) {
		t.Fatalf("capture config disables TLS verification globally: %s", raw)
	}
	if strings.Contains(string(row.Env), "PLAYWRIGHT_MCP_CONFIG") {
		t.Fatal("stored row was mutated")
	}
	cleanup()
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("capture config not removed: %v", err)
	}

	admin := &db.MCPServer{
		Name: "browser", Transport: "stdio", Command: "playwright-mcp",
		Args: encodeJSON([]string{"--config", "/admin/playwright.json"}),
		Env:  encodeJSON(map[string]string{"NODE_EXTRA_CA_CERTS": caPath}),
	}
	got, clean, err := browserMCPRowWithCaptureCAPin(admin)
	if err != nil || got != admin || clean != nil {
		t.Fatalf("admin config was replaced: gotSame=%v hasCleanup=%v err=%v", got == admin, clean != nil, err)
	}
}

func TestSharedBrowserEnsureTaskSerializesWithStop(t *testing.T) {
	entered := make(chan string, 2)
	release := make(chan struct{})
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{
		ProfileDir: t.TempDir(),
		TaskProxy: func(taskID string) (*traffic.BrowserProxy, error) {
			entered <- taskID
			if taskID == "1" {
				<-release
			}
			return nil, errors.New("factory stop")
		},
	})
	err1 := make(chan error, 1)
	go func() {
		err1 <- b.EnsureTask(context.Background(), "task-1", "http://127.0.0.1:8788", "", "h1", "1")
	}()
	if got := <-entered; got != "1" {
		t.Fatalf("first factory call = %q", got)
	}
	err2 := make(chan error, 1)
	go func() {
		err2 <- b.EnsureTask(context.Background(), "task-2", "http://127.0.0.1:8788", "", "h2", "2")
	}()
	select {
	case got := <-entered:
		t.Fatalf("second EnsureTask entered the factory while the first still owned the proxy: %q", got)
	case <-time.After(50 * time.Millisecond):
	}
	stopDone := make(chan struct{})
	go func() { b.Stop(); close(stopDone) }()
	select {
	case <-stopDone:
		t.Fatal("Stop completed while EnsureTask still owned the task proxy")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-err1; err == nil {
		t.Fatal("first EnsureTask succeeded despite factory error")
	}
	if got := <-entered; got != "2" {
		t.Fatalf("second factory call = %q", got)
	}
	if err := <-err2; err == nil {
		t.Fatal("second EnsureTask succeeded despite factory error")
	}
	select {
	case <-stopDone:
	case <-time.After(time.Second):
		t.Fatal("Stop did not finish after EnsureTask released the proxy")
	}
}

type stubNetConn struct{ net.Conn }

func TestBrowserTaskPinDialResolvesPinnedAddress(t *testing.T) {
	orig := browserLookupNetIP
	t.Cleanup(func() { browserLookupNetIP = orig })
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("LLM_BASE_URL", "")
	m := &Manager{tasks: map[string]*Task{"42": {ID: "42"}}}
	dial := m.browserTaskPinDial("42")
	var dialed []string
	open := func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		if addr == "203.0.113.7:8443" {
			return nil, errors.New("first address down")
		}
		return stubNetConn{}, nil
	}
	browserLookupNetIP = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, err := dial(context.Background(), "tcp", "rebind.example.test:443", open); err == nil || !strings.Contains(err.Error(), "resolves to a local") {
		t.Fatalf("mixed local/public DNS answer err = %v, want refusal", err)
	}
	if len(dialed) != 0 {
		t.Fatalf("refused target reached open: %v", dialed)
	}
	browserLookupNetIP = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.8")}, nil
	}
	conn, err := dial(context.Background(), "tcp", "target.example.test:8443", open)
	if err != nil || conn == nil {
		t.Fatalf("fallback dial = (%v, %v)", conn, err)
	}
	if len(dialed) != 2 || dialed[0] != "203.0.113.7:8443" || dialed[1] != "203.0.113.8:8443" {
		t.Fatalf("browser dialed %v, want both validated IPs in order", dialed)
	}
}

func TestBrowserTaskPinDialHardDeniesGatewayAliases(t *testing.T) {
	orig := browserLookupNetIP
	t.Cleanup(func() { browserLookupNetIP = orig })
	t.Setenv("ARTEX_LLM_BASE_URL", "https://gateway.example.test/v1")
	m := &Manager{tasks: map[string]*Task{"42": {ID: "42"}}}
	dial := m.browserTaskPinDial("42")
	browserLookupNetIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "gateway.example.test", "alias.example.test":
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		default:
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		}
	}
	var opened bool
	open := func(context.Context, string, string) (net.Conn, error) {
		opened = true
		return stubNetConn{}, nil
	}
	for _, target := range []string{"alias.example.test:443", "[::ffff:10.0.0.5]:443", "10.0.0.5:443", "gateway.example.test:443"} {
		if _, err := dial(context.Background(), "tcp", target, open); err == nil {
			t.Fatalf("gateway alias target %s was allowed", target)
		}
	}
	if opened {
		t.Fatal("a gateway address reached the upstream dial")
	}
}

func TestBrowserTaskPinDialFailsClosedOnGatewayResolveFailure(t *testing.T) {
	orig := browserLookupNetIP
	t.Cleanup(func() { browserLookupNetIP = orig })
	t.Setenv("ARTEX_LLM_BASE_URL", "https://gateway.example.test/v1")
	m := &Manager{tasks: map[string]*Task{"42": {ID: "42"}}}
	dial := m.browserTaskPinDial("42")
	browserLookupNetIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "gateway.example.test" {
			return nil, errors.New("dns down")
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}
	var opened bool
	open := func(context.Context, string, string) (net.Conn, error) {
		opened = true
		return stubNetConn{}, nil
	}
	if _, err := dial(context.Background(), "tcp", "target.example.test:443", open); err == nil || !strings.Contains(err.Error(), "cannot determine LLM gateway addresses") {
		t.Fatalf("gateway resolve failure err = %v, want fail-closed denial", err)
	}
	if opened {
		t.Fatal("browser dialed with unresolved gateway addresses")
	}
}

func TestSharedBrowserArgsKeepPasswordStoreAndDisableBackgroundNoise(t *testing.T) {
	args := sharedBrowserArgs("/tmp/profile", "http://127.0.0.1:9999", "spki", "linux", false)
	want := map[string]bool{
		"--password-store=basic": false, "--disable-background-networking": false,
		"--disable-component-update": false, "--proxy-server=http://127.0.0.1:9999": false,
	}
	for _, a := range args {
		if _, ok := want[a]; ok {
			want[a] = true
		}
	}
	for flag, ok := range want {
		if !ok {
			t.Fatalf("sharedBrowserArgs missing %q: %v", flag, args)
		}
	}
}

func TestBrowserHardDeniedHost(t *testing.T) {
	for _, host := range []string{"localhost", "app.localhost", "127.0.0.1", "127.8.8.8", "::1", "[::1]", "169.254.169.254", "fe80::1", "0.0.0.0",
		"100.100.100.200", "168.63.129.16", "fd00:ec2::254", "[fd20:ce::254]", "64:ff9b::6464:64c8", "64:ff9b::a9fe:a9fe"} {
		if !browserHardDeniedHostName(host) {
			t.Errorf("host %q should be hard denied", host)
		}
	}
	for _, host := range []string{"app.example.test", "203.0.113.7", "10.0.0.5"} {
		if browserHardDeniedHostName(host) {
			t.Errorf("host %q should not be hard denied by the local/platform rule", host)
		}
	}
	t.Setenv("ARTEX_LLM_BASE_URL", "https://llm.internal.example/v1/chat")
	m := &Manager{}
	if !m.browserHardDeniedHost("llm.internal.example") {
		t.Fatal("configured LLM host was not hard denied")
	}
	if m.browserHardDeniedHost("app.example.test") {
		t.Fatal("unrelated target was hard denied")
	}
	if got := browserHostFromEndpoint("http://user:pass@api.example.test:8080/v1"); got != "api.example.test" {
		t.Fatalf("browserHostFromEndpoint = %q", got)
	}
	t.Setenv("ARTEX_LLM_BASE_URL", "https://10.0.0.5/v1")
	if !m.browserHardDeniedHost("::ffff:10.0.0.5") {
		t.Fatal("IPv4-mapped configured gateway address was not hard denied")
	}
}

func TestSharedBrowserEnsureTaskFailsClosedOnProxyFactoryError(t *testing.T) {
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{
		ProfileDir: t.TempDir(),
		TaskProxy: func(string) (*traffic.BrowserProxy, error) {
			return nil, errors.New("recording proxy unavailable")
		},
	})
	err := b.EnsureTask(context.Background(), "task-1", "http://127.0.0.1:8788", "", "t1/worker", "1")
	if err == nil || !strings.Contains(err.Error(), "task browser proxy") {
		t.Fatalf("EnsureTask error = %v, want fail-closed task browser proxy error", err)
	}
	if bp, err := (&Server{}).browserProxyForTask("1"); bp != nil || err != nil {
		t.Fatalf("browserProxyForTask without manager = (%v, %v), want nil", bp, err)
	}
}

func TestBrowserTaskPinDialHardDeniesBeforeDialing(t *testing.T) {
	m := &Manager{}
	dial := m.browserTaskPinDial("42")
	var opened bool
	open := func(context.Context, string, string) (net.Conn, error) {
		opened = true
		return nil, errors.New("unexpected dial")
	}
	for _, target := range []string{"localhost:80", "127.0.0.1:8080", "[::1]:443", "169.254.169.254:80"} {
		if _, err := dial(context.Background(), "tcp", target, open); err == nil || !strings.Contains(err.Error(), "local or platform host") {
			t.Fatalf("dial(%s) err = %v, want hard-deny", target, err)
		}
	}
	if opened {
		t.Fatal("hard-denied target reached the open callback")
	}
}

func TestBrowserTaskPinDialAppliesTargetGate(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	on := true
	task, err := m.CreateTaskWithOptions("browser target gate", "goal", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	task.targetGate.Store(true)
	dial := m.browserTaskPinDial(task.ID)
	open := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unexpected dial")
	}
	_, err = dial(context.Background(), "tcp", "203.0.113.7:80", open)
	if err == nil || !strings.Contains(err.Error(), intercept.TargetApprovalPending) {
		t.Fatalf("gated browser target err = %v, want %s", err, intercept.TargetApprovalPending)
	}
}

func waitTrafficProxy(t *testing.T, tr *traffic.Traffic) {
	t.Helper()
	u, err := url.Parse(tr.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, derr := net.DialTimeout("tcp", u.Host, 100*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("recording proxy did not start on %s", u.Host)
}

func TestScopedFindingRecorderSeesBrowserProxyTraffic(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- tr.Start() }()
	t.Cleanup(func() {
		_ = tr.Close()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Error("recording proxy did not stop")
		}
	})
	waitTrafficProxy(t, tr)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "browser-ok")
	}))
	defer target.Close()

	bp, err := traffic.StartBrowserProxy(traffic.BrowserProxyConfig{
		Traffic: tr, TaskID: "42",
		Dial: func(ctx context.Context, network, target string, open traffic.DialFunc) (net.Conn, error) {
			return open(ctx, network, target)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bp.Close()
	proxyURL, err := url.Parse(bp.AuthURL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get(target.URL + "/spa/api/items")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("browser proxy target status = %d", resp.StatusCode)
	}
	var id string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		err = tr.DB().QueryRow(`SELECT id FROM exchanges WHERE task_id='42' AND url LIKE ? ORDER BY ts DESC LIMIT 1`, "%/spa/api/items").Scan(&id)
		if err == nil && id != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || id == "" {
		t.Fatalf("browser exchange not recorded for task 42: id=%q err=%v", id, err)
	}
	rec := scopedFindingRecorder{Store: evidence.New(nil, tr, filepath.Join(t.TempDir(), "evidence"))}
	scope, found, err := rec.TrafficScopeForTask(context.Background(), 42, id)
	if err != nil || !found {
		t.Fatalf("TrafficScopeForTask(42) = (%+v, %v, %v), want found", scope, found, err)
	}
	if scope.Method != "GET" || scope.Status != 200 || scope.Host != "127.0.0.1" || !strings.Contains(scope.RouteTemplate, "/spa/api/items") {
		t.Fatalf("unexpected browser VerifiedScope: %+v", scope)
	}
	if _, foundOther, err := rec.TrafficScopeForTask(context.Background(), 43, id); err != nil || foundOther {
		t.Fatalf("foreign task lookup = (found=%v err=%v), want not found", foundOther, err)
	}
}
