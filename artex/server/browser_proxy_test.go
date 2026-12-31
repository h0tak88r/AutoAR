package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"database/sql/driver"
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
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

func TestBrowserMCPRowWithProxyScopedCopy(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	args := sharedBrowserArgs("/tmp/profile", "http://127.0.0.1:9999", "spki", "linux", false)
	want := map[string]bool{
		"--password-store=basic": false, "--disable-background-networking": false,
		"--disable-component-update": false, "--proxy-server=http://127.0.0.1:9999": false,
		"--proxy-bypass-list=<-loopback>": false,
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

func TestBrowserGatewaySetMatchesTranslatedForms(t *testing.T) {
	t.Parallel()
	set := browserGatewaySet{
		hosts: map[string]bool{"gateway.example.test": true},
		ips: map[netip.Addr]bool{
			netip.MustParseAddr("203.0.113.7"):  true,
			netip.MustParseAddr("fd00:abcd::1"): true,
		},
	}
	// The NAT64 literal of a configured gateway names the same host the dial
	// would reach, so both matchers have to see it.
	for _, host := range []string{"64:ff9b::cb00:7107", "[64:ff9b::cb00:7107]"} {
		if !set.matchesHost(host) {
			t.Errorf("matchesHost(%q) = false, want the translated gateway address to match", host)
		}
	}
	if !set.matchesAddr(netip.MustParseAddr("64:ff9b::cb00:7107")) {
		t.Error("matchesAddr(64:ff9b::cb00:7107) = false, want the translated gateway address to match")
	}
	// An IPv6 gateway keeps matching on its own address, and the translation
	// does not widen the set to neighbours.
	if !set.matchesHost("[fd00:abcd::1]") {
		t.Error("an explicitly configured IPv6 gateway stopped matching")
	}
	if !set.matchesAddr(netip.MustParseAddr("fd00:abcd::1")) {
		t.Error("matchesAddr(fd00:abcd::1) = false, want the configured IPv6 gateway to match")
	}
	if set.matchesHost("64:ff9b::cb00:7108") {
		t.Error("a different address behind the same prefix matched the gateway")
	}
	if set.matchesAddr(netip.MustParseAddr("64:ff9b::cb00:7108")) {
		t.Error("matchesAddr accepted a different address behind the same prefix")
	}
	if !set.matchesHost("gateway.example.test") {
		t.Error("a configured gateway host stopped matching")
	}
	// A gateway configured in a translating form is also the IPv4 host it
	// carries, so a request that names the plain address matches too.
	translated := browserGatewaySet{hosts: map[string]bool{}, ips: map[netip.Addr]bool{}}
	translated.addAddr(netip.MustParseAddr("64:ff9b::a00:5"))
	if !translated.matchesHost("10.0.0.5") {
		t.Error("matchesHost(10.0.0.5) = false, want the translated gateway to match")
	}
	if !translated.matchesAddr(netip.MustParseAddr("10.0.0.5")) {
		t.Error("matchesAddr(10.0.0.5) = false, want the translated gateway to match")
	}
	if !translated.matchesHost("64:ff9b::a00:5") || !translated.matchesAddr(netip.MustParseAddr("64:ff9b::a00:5")) {
		t.Error("the configured form itself stopped matching")
	}
	if translated.matchesHost("10.0.0.6") {
		t.Error("a neighbouring address matched the gateway")
	}
	// A 6to4 address carries its tunnel endpoint, not the destination it reaches,
	// so it must not deny a service that happens to sit at that endpoint.
	sixToFour := browserGatewaySet{hosts: map[string]bool{}, ips: map[netip.Addr]bool{}}
	sixToFour.addAddr(netip.MustParseAddr("2002:cb00:7101::"))
	if sixToFour.matchesHost("203.0.113.1") || sixToFour.matchesAddr(netip.MustParseAddr("203.0.113.1")) {
		t.Error("a 6to4 gateway was treated as an alias of its tunnel endpoint")
	}
	if !sixToFour.matchesHost("2002:cb00:7101::") {
		t.Error("the configured 6to4 address stopped matching itself")
	}
}

func TestBrowserHardDeniedHost(t *testing.T) {
	for _, host := range []string{"localhost", "app.localhost", "127.0.0.1", "127.8.8.8", "::1", "[::1]", "169.254.169.254", "fe80::1", "0.0.0.0",
		"100.100.100.200", "168.63.129.16", "fd00:ec2::254", "[fd20:ce::254]", "64:ff9b::6464:64c8", "64:ff9b::a9fe:a9fe",
		// The translating forms carry the IPv4 destination inside an IPv6
		// address, where no IPv6 predicate can see it: 6to4 of 127.0.0.1, of
		// 169.254.169.254 and of 224.0.0.1, plus the local-use NAT64 prefix,
		// whose layout is operator-chosen and so is refused whole.
		"2002:7f00:1::", "2002:a9fe:a9fe::", "2002:e000:1::", "[2002:7f00:1::]", "64:ff9b:1::7f00:1",
		// A NAT64 literal of a default-denied IPv4 range is refused even where
		// the translated address on its own is only scope-gated: 10.0.0.5 is
		// not hard-denied, and 64:ff9b::a00:5 still is.
		"64:ff9b::a00:5"} {
		if !browserHardDeniedHostName(host) {
			t.Errorf("host %q should be hard denied", host)
		}
	}
	// A translated form of an ordinary public address is not a local target:
	// the rule classifies the destination, it does not ban the transition
	// prefixes.
	for _, host := range []string{"app.example.test", "203.0.113.7", "10.0.0.5", "2002:cb00:7101::1", "64:ff9b::cb00:7101"} {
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
	t.Parallel()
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
	t.Parallel()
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

func TestBrowserProxyForTaskRequiredSandboxWithCaptureOff(t *testing.T) {
	prevExec := agent.CurrentSandboxExecutor()
	origLookup := browserLookupNetIP
	origInfo := browserTaskSandboxInfo
	t.Cleanup(func() {
		agent.SetSandboxExecutor(prevExec)
		browserLookupNetIP = origLookup
		browserTaskSandboxInfo = origInfo
	})
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("LLM_BASE_URL", "")

	m := &Manager{tasks: map[string]*Task{"42": {ID: "42"}}}
	s := &Server{m: m}
	if m.TrafficEnabled() || m.traffic != nil {
		t.Fatalf("precondition failed: traffic capture should be off")
	}

	// Outside required sandbox mode with capture off, no proxy is attached.
	agent.SetSandboxExecutor(nil)
	if bp, err := s.browserProxyForTask("42"); bp != nil || err != nil {
		if bp != nil {
			_ = bp.Close()
		}
		t.Fatalf("capture-off non-sandbox browserProxyForTask = (%v, %v), want (nil, nil)", bp, err)
	}

	// Under ARTEX_SANDBOX=required, browserProxyForTask must fail closed when
	// manager or task ID is missing, and return a policy-only BrowserProxy when
	// traffic capture is off.
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	if bp, err := (&Server{}).browserProxyForTask("42"); bp != nil || err == nil {
		if bp != nil {
			_ = bp.Close()
		}
		t.Fatalf("required sandbox without manager = (%v, %v), want error", bp, err)
	}
	for _, badID := range []string{"", "0"} {
		if bp, err := s.browserProxyForTask(badID); bp != nil || err == nil {
			if bp != nil {
				_ = bp.Close()
			}
			t.Fatalf("required sandbox taskID=%q = (%v, %v), want error", badID, bp, err)
		}
	}

	browserTaskSandboxInfo = func(_ context.Context, _ *db.DB, _, taskID string) (agent.SandboxRunInfo, error) {
		info := agent.SandboxRunInfo{
			TaskID:       taskID,
			ScopeDomains: []string{"allowed.example"},
			ScopeCIDRs:   []string{"203.0.113.0/24"},
		}
		return info, nil
	}
	browserLookupNetIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch strings.ToLower(strings.TrimSuffix(host, ".")) {
		case "rebind-loopback.allowed.example":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case "rebind-imds.allowed.example":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		case "rebind-mgmt.allowed.example":
			return []netip.Addr{netip.MustParseAddr("100.64.0.1")}, nil
		case "rebind-rfc1918.allowed.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		default:
			if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
				return []netip.Addr{ip.Unmap().WithZone("")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
		}
	}

	bp, err := s.browserProxyForTask("42")
	if err != nil || bp == nil {
		t.Fatalf("required sandbox capture-off browserProxyForTask = (%v, %v), want policy-only proxy", bp, err)
	}
	defer bp.Close()
	if bp.Recording() {
		t.Fatal("capture-off sandbox BrowserProxy must run in policy-only (non-recording) mode")
	}

	proxyURL, err := url.Parse(bp.URL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// Loopback, IMDS, management networks, RFC1918, out-of-scope hosts, and
	// DNS-rebound in-scope names must all be refused with 403 over plain HTTP.
	for _, target := range []string{
		"http://127.0.0.1:8787/api/tasks",
		"http://[::1]:8787/api/tasks",
		"http://localhost:8787/api/tasks",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.64.0.1/secret",
		"http://[fd7a:115c:a1e0::1]/secret",
		"http://10.0.0.5/internal",
		"http://rebind-loopback.allowed.example/secret",
		"http://rebind-imds.allowed.example/latest/meta-data/",
		"http://rebind-mgmt.allowed.example/secret",
		"http://rebind-rfc1918.allowed.example/internal",
		"http://evil.example/out-of-scope",
	} {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("GET %s unexpected transport err: %v", target, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET %s status = %d, want 403", target, resp.StatusCode)
		}
	}

	// CONNECT tunnels to loopback, IMDS, management, and rebound targets fail closed too.
	for _, target := range []string{
		"https://127.0.0.1:8787/",
		"https://169.254.169.254/",
		"https://100.64.0.1/",
		"https://[fd7a:115c:a1e0::1]/",
		"https://rebind-loopback.allowed.example/",
	} {
		resp, err := client.Get(target)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			t.Fatalf("CONNECT %s unexpectedly succeeded with status %d", target, resp.StatusCode)
		}
	}

	// EnsureTask must also fail closed in ARTEX_SANDBOX=required when taskID,
	// TaskProxy factory, or returned proxy is missing.
	bNoFactory := newSharedBrowser(context.Background(), sharedBrowserConfig{ProfileDir: t.TempDir()})
	if err := bNoFactory.EnsureTask(context.Background(), "task-42", "", "", "t42/worker", "42"); err == nil {
		t.Fatal("EnsureTask without TaskProxy factory succeeded in required sandbox")
	}
	bNilProxy := newSharedBrowser(context.Background(), sharedBrowserConfig{
		ProfileDir: t.TempDir(),
		TaskProxy:  func(string) (*traffic.BrowserProxy, error) { return nil, nil },
	})
	if err := bNilProxy.EnsureTask(context.Background(), "task-42", "", "", "t42/worker", "42"); err == nil {
		t.Fatal("EnsureTask with nil TaskProxy result succeeded in required sandbox")
	}
	if err := bNilProxy.EnsureTask(context.Background(), "operator", "", "", "chat/s1", ""); err == nil {
		t.Fatal("EnsureTask with empty taskID succeeded in required sandbox")
	}

	// Verify an in-scope target passes browserTaskPinDial with its pinned IP
	// under ARTEX_SANDBOX=required, while a rebound or denied target never
	// reaches open.
	browserLookupNetIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "allowed.example":
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		case "rebind.allowed.example":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		default:
			return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
		}
	}
	var dialed []string
	open := func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return stubNetConn{}, nil
	}
	dial := m.browserTaskPinDial("42")
	if _, err := dial(context.Background(), "tcp", "rebind.allowed.example:80", open); err == nil {
		t.Fatal("DNS rebinding to IMDS was allowed by browserTaskPinDial in required sandbox")
	}
	if len(dialed) != 0 {
		t.Fatalf("denied target reached open: %v", dialed)
	}
	conn, err := dial(context.Background(), "tcp", "allowed.example:443", open)
	if err != nil || conn == nil {
		t.Fatalf("in-scope allowed.example dial failed: conn=%v err=%v", conn, err)
	}
	if len(dialed) != 1 || dialed[0] != "203.0.113.7:443" {
		t.Fatalf("in-scope allowed.example dialed %v, want [203.0.113.7:443]", dialed)
	}

	// Invalid global proxy fails closed instead of silently dialing direct.
	mBadProxy := &Manager{tasks: map[string]*Task{"42": {ID: "42"}}, globalProxy: "ftp://bad.example:21"}
	if badBP, err := (&Server{m: mBadProxy}).browserProxyForTask("42"); badBP != nil || err == nil {
		if badBP != nil {
			_ = badBP.Close()
		}
		t.Fatalf("invalid global proxy = (%v, %v), want fail-closed error", badBP, err)
	}
}

func startMockConnectProxy(t *testing.T, label, originAddr string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var connects []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		connects = append(connects, r.Host)
		mu.Unlock()
		upstream, err := net.Dial("tcp", originAddr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		client, rw, err := hj.Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\nX-Mock-Proxy: " + label + "\r\n\r\n")
		_ = rw.Flush()
		done := make(chan struct{}, 2)
		go func() {
			_, _ = io.Copy(upstream, rw)
			done <- struct{}{}
		}()
		go func() {
			_, _ = io.Copy(client, upstream)
			done <- struct{}{}
		}()
		<-done
		_ = upstream.Close()
		_ = client.Close()
		<-done
	}))
	t.Cleanup(srv.Close)
	getConnects := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(connects))
		copy(out, connects)
		return out
	}
	return srv, getConnects
}

func TestBrowserProxyForTaskPolicyOnlyFollowsGlobalProxyChanges(t *testing.T) {
	prevExec := agent.CurrentSandboxExecutor()
	origLookup := browserLookupNetIP
	origInfo := browserTaskSandboxInfo
	t.Cleanup(func() {
		agent.SetSandboxExecutor(prevExec)
		browserLookupNetIP = origLookup
		browserTaskSandboxInfo = origInfo
	})
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("LLM_BASE_URL", "")
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})

	browserTaskSandboxInfo = func(_ context.Context, _ *db.DB, _, taskID string) (agent.SandboxRunInfo, error) {
		info := agent.SandboxRunInfo{
			TaskID:       taskID,
			ScopeDomains: []string{"allowed.example"},
			ScopeCIDRs:   []string{"203.0.113.0/24"},
		}
		return info, nil
	}
	browserLookupNetIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch strings.ToLower(strings.TrimSuffix(host, ".")) {
		case "allowed.example":
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		default:
			if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
				return []netip.Addr{ip.Unmap().WithZone("")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
		}
	}

	origin1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-proxy-1:"+r.Host)
	}))
	t.Cleanup(origin1.Close)
	origin2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-proxy-2:"+r.Host)
	}))
	t.Cleanup(origin2.Close)

	proxy1, connects1 := startMockConnectProxy(t, "p1", strings.TrimPrefix(origin1.URL, "http://"))
	proxy2, connects2 := startMockConnectProxy(t, "p2", strings.TrimPrefix(origin2.URL, "http://"))

	// Start policy-only BrowserProxy with direct routing (no global proxy).
	m := &Manager{tasks: map[string]*Task{"42": {ID: "42"}}}
	s := &Server{m: m}
	bp, err := s.browserProxyForTask("42")
	if err != nil || bp == nil {
		t.Fatalf("browserProxyForTask = (%v, %v), want policy-only proxy", bp, err)
	}
	t.Cleanup(func() { _ = bp.Close() })

	proxyURL, err := url.Parse(bp.URL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// Switch from direct routing to proxy1 without recreating the listener.
	m.mu.Lock()
	m.globalProxy = proxy1.URL
	m.mu.Unlock()

	resp, err := client.Get("http://allowed.example/first")
	if err != nil {
		t.Fatalf("GET via proxy1 failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "via-proxy-1:allowed.example" {
		t.Fatalf("GET via proxy1 = (%d, %q), want (200, via-proxy-1:allowed.example)", resp.StatusCode, string(body))
	}
	if got := connects1(); len(got) != 1 || got[0] != "203.0.113.7:80" {
		t.Fatalf("proxy1 CONNECT targets = %v, want [203.0.113.7:80]", got)
	}

	// Task destination checks must remain active when routing through a global proxy.
	for _, blocked := range []string{"http://127.0.0.1:8787/secret", "http://evil.example/out"} {
		bResp, err := client.Get(blocked)
		if err != nil {
			t.Fatalf("GET %s unexpected transport err: %v", blocked, err)
		}
		_, _ = io.Copy(io.Discard, bResp.Body)
		bResp.Body.Close()
		if bResp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET %s status = %d, want 403", blocked, bResp.StatusCode)
		}
	}
	if got := connects1(); len(got) != 1 {
		t.Fatalf("blocked destinations reached global proxy1: %v", got)
	}

	// Switch global proxy from proxy1 to proxy2: next connection uses proxy2.
	m.mu.Lock()
	m.globalProxy = proxy2.URL
	m.mu.Unlock()

	resp, err = client.Get("http://allowed.example/second")
	if err != nil {
		t.Fatalf("GET via proxy2 failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "via-proxy-2:allowed.example" {
		t.Fatalf("GET via proxy2 = (%d, %q), want (200, via-proxy-2:allowed.example)", resp.StatusCode, string(body))
	}
	if got := connects1(); len(got) != 1 {
		t.Fatalf("proxy1 still received traffic after switch: %v", got)
	}
	if got := connects2(); len(got) != 1 || got[0] != "203.0.113.7:80" {
		t.Fatalf("proxy2 CONNECT targets = %v, want [203.0.113.7:80]", got)
	}

	// An invalid global proxy fails closed (502) instead of dialing direct.
	m.mu.Lock()
	m.globalProxy = "ftp://bad.example:21"
	m.mu.Unlock()

	resp, err = client.Get("http://allowed.example/invalid")
	if err != nil {
		t.Fatalf("GET with invalid global proxy transport err: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("GET with invalid global proxy status = %d, want 502", resp.StatusCode)
	}
}

func TestSharedBrowserEnsureTaskInvalidatesPolicyOnlyProxyOnUpstreamChange(t *testing.T) {
	prevExec := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(prevExec) })

	bp, err := traffic.StartBrowserProxy(traffic.BrowserProxyConfig{
		TaskID: "42",
		Dial: func(context.Context, string, string, traffic.DialFunc) (net.Conn, error) {
			return nil, errors.New("denied")
		},
		AllowUnauthenticated: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bp.Close() })

	factoryCalls := 0
	factoryErr := errors.New("recreate requested")
	b := fakeRunningWithConfig(sharedBrowserConfig{
		ProfileDir: t.TempDir(),
		TaskProxy: func(taskID string) (*traffic.BrowserProxy, error) {
			factoryCalls++
			return nil, factoryErr
		},
	})
	b.mu.Lock()
	b.profileScope = "task-42"
	b.proxy = bp.URL()
	b.caSPKI = ""
	b.taskProxy = bp
	b.taskProxyTask = "42"
	b.taskProxyCA = ""
	b.taskProxyUpstream = ""
	b.mu.Unlock()
	t.Cleanup(func() {
		b.mu.Lock()
		b.conn = nil
		b.mu.Unlock()
		b.Stop()
	})

	// Same task, empty CA path, and unchanged upstream reuses the existing proxy.
	if err := b.EnsureTask(context.Background(), "task-42", "", "", "t42/worker", "42"); err != nil {
		t.Fatalf("unchanged upstream EnsureTask failed: %v", err)
	}
	if factoryCalls != 0 {
		t.Fatalf("unchanged upstream invoked factory %d times, want 0", factoryCalls)
	}

	// Changing the global proxy argument while CA path stays empty invalidates
	// the cached policy-only proxy instead of reusing a stale upstream.
	err = b.EnsureTask(context.Background(), "task-42", "http://proxy.corp:8080", "", "t42/worker", "42")
	if !errors.Is(err, factoryErr) {
		t.Fatalf("changed upstream EnsureTask err = %v, want %v", err, factoryErr)
	}
	if factoryCalls != 1 {
		t.Fatalf("changed upstream invoked factory %d times, want 1", factoryCalls)
	}
}

type fakePolicySQLConnector struct {
	onQuery func(ctx context.Context, query string) (driver.Rows, error)
	onBegin func(ctx context.Context) (driver.Tx, error)
	onExec  func(ctx context.Context, query string) (driver.Result, error)
}

func (c *fakePolicySQLConnector) Connect(context.Context) (driver.Conn, error) {
	return &fakePolicySQLConn{onQuery: c.onQuery, onBegin: c.onBegin, onExec: c.onExec}, nil
}

func (c *fakePolicySQLConnector) Driver() driver.Driver { return nil }

type fakePolicySQLConn struct {
	onQuery func(ctx context.Context, query string) (driver.Rows, error)
	onBegin func(ctx context.Context) (driver.Tx, error)
	onExec  func(ctx context.Context, query string) (driver.Result, error)
}

func (c *fakePolicySQLConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unsupported")
}
func (c *fakePolicySQLConn) Close() error              { return nil }
func (c *fakePolicySQLConn) Begin() (driver.Tx, error) { return nil, errors.New("unsupported") }
func (c *fakePolicySQLConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	if c.onBegin != nil {
		return c.onBegin(ctx)
	}
	return fakePolicySQLTx{}, nil
}
func (c *fakePolicySQLConn) ExecContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	if c.onExec != nil {
		return c.onExec(ctx, query)
	}
	return driver.RowsAffected(1), nil
}
func (c *fakePolicySQLConn) QueryContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if c.onQuery != nil {
		return c.onQuery(ctx, query)
	}
	return &fakePolicySQLRows{}, nil
}

type fakePolicySQLTx struct{}

func (fakePolicySQLTx) Commit() error   { return nil }
func (fakePolicySQLTx) Rollback() error { return nil }

type fakePolicySQLRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *fakePolicySQLRows) Columns() []string { return r.cols }
func (r *fakePolicySQLRows) Close() error      { return nil }
func (r *fakePolicySQLRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func newFakePolicyDB(t *testing.T, onQuery func(ctx context.Context, query string) (driver.Rows, error)) (*db.DB, *sql.DB) {
	t.Helper()
	sqlDB := sql.OpenDB(&fakePolicySQLConnector{onQuery: onQuery})
	t.Cleanup(func() { _ = sqlDB.Close() })
	return &db.DB{DB: sqlDB}, sqlDB
}

func TestBrowserPolicyDBReadsHonorCancellationAndUnblockProxyClose(t *testing.T) {
	prevExec := agent.CurrentSandboxExecutor()
	origLookup := browserLookupNetIP
	origInfo := browserTaskSandboxInfo
	t.Cleanup(func() {
		agent.SetSandboxExecutor(prevExec)
		browserLookupNetIP = origLookup
		browserTaskSandboxInfo = origInfo
	})
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("LLM_BASE_URL", "")
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	browserTaskSandboxInfo = taskSandboxRunInfoCheckedContext
	browserLookupNetIP = func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}

	t.Run("exhausted pool cancels pin dial and unblocks BrowserProxy.Close", func(t *testing.T) {
		pgDB, sqlDB := newFakePolicyDB(t, nil)
		sqlDB.SetMaxOpenConns(1)
		held, err := sqlDB.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()

		m := &Manager{pg: pgDB, tasks: map[string]*Task{"42": {ID: "42"}}}
		s := &Server{m: m}

		var opened bool
		open := func(context.Context, string, string) (net.Conn, error) {
			opened = true
			return stubNetConn{}, nil
		}

		// Direct dial cancellation while pool is exhausted returns immediately and fails closed.
		dialCtx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, derr := m.browserTaskPinDial("42")(dialCtx, "tcp", "allowed.example:443", open)
			errCh <- derr
		}()
		time.Sleep(30 * time.Millisecond)
		cancel()
		select {
		case derr := <-errCh:
			if !errors.Is(derr, context.Canceled) {
				t.Fatalf("canceled pin dial err = %v, want context.Canceled", derr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("browserTaskPinDial stayed blocked on exhausted DB pool after cancellation")
		}
		if opened {
			t.Fatal("canceled pin dial reached upstream open")
		}

		// End-to-end policy-only BrowserProxy.Close must not hang when a request
		// is queued on the exhausted DB pool (in ListProfilesContext or noise filter).
		for _, reqLine := range []string{
			"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
			"CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\n\r\n",
		} {
			bp, err := s.browserProxyForTask("42")
			if err != nil || bp == nil {
				t.Fatalf("browserProxyForTask = (%v, %v)", bp, err)
			}
			conn, err := net.Dial("tcp", bp.Addr())
			if err != nil {
				_ = bp.Close()
				t.Fatal(err)
			}
			_, _ = io.WriteString(conn, reqLine)
			time.Sleep(40 * time.Millisecond)

			closeDone := make(chan error, 1)
			go func() { closeDone <- bp.Close() }()
			select {
			case cerr := <-closeDone:
				if cerr != nil {
					_ = conn.Close()
					t.Fatalf("BrowserProxy.Close err = %v", cerr)
				}
			case <-time.After(2 * time.Second):
				_ = conn.Close()
				t.Fatalf("BrowserProxy.Close hung on exhausted DB pool for %q", reqLine)
			}
			_ = conn.Close()
		}
	})

	now := time.Now()
	findingCols := make([]string, 26) // AutoAR: with the name of the task and the hash of the report
	retestCols := make([]string, 12)
	convCols := make([]string, 9)

	blockCases := []struct {
		name      string
		taskID    string
		blockMark string
	}{
		{name: "gateway_profiles", taskID: "42", blockMark: "FROM llm_profiles"},
		{name: "task_scope", taskID: "42", blockMark: "FROM task_scope "},
		{name: "task_scope_egress", taskID: "42", blockMark: "FROM task_scope_egress"},
		{name: "task_intercept_rules", taskID: "42", blockMark: "FROM task_intercept_rules"},
		{name: "asset_intercept_rules", taskID: "42", blockMark: "FROM asset_intercept_rules"},
		{name: "retest_lookup", taskID: "retest-9", blockMark: "FROM finding_retests"},
		{name: "retest_finding", taskID: "retest-9", blockMark: "FROM findings f"},
		{name: "retest_conversation", taskID: "retest-9", blockMark: "FROM conversations"},
	}

	for _, tc := range blockCases {
		t.Run(tc.name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })

			pgDB, _ := newFakePolicyDB(t, func(ctx context.Context, query string) (driver.Rows, error) {
				if strings.Contains(query, tc.blockMark) {
					select {
					case <-entered:
					default:
						close(entered)
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-release:
						return nil, errors.New("test safety release")
					}
				}
				switch {
				case strings.Contains(query, "FROM llm_profiles"):
					return &fakePolicySQLRows{}, nil
				case strings.Contains(query, "SELECT snapshot FROM finding_retests"):
					return &fakePolicySQLRows{
						cols: []string{"snapshot"},
						rows: [][]driver.Value{{[]byte("{}")}},
					}, nil
				case strings.Contains(query, "FROM finding_retests"):
					return &fakePolicySQLRows{
						cols: retestCols,
						rows: [][]driver.Value{{int64(1), int64(77), int64(9), "running", "", "", "", "", "", now, nil, nil}},
					}, nil
				case strings.Contains(query, "FROM findings f"):
					return &fakePolicySQLRows{
						cols: findingCols,
						rows: [][]driver.Value{{
							int64(77), int64(42), nil, "ssrf", "f1", "high", "sum", "ev", "w1", "[]",
							"pending", "none", now, "desc", "", int64(1), int64(0), int64(0), "unverified",
							"", "", "", "", "", int64(0), "",
						}},
					}, nil
				case strings.Contains(query, "FROM conversations"):
					return &fakePolicySQLRows{
						cols: convCols,
						rows: [][]driver.Value{{int64(9), "retester", "retest", nil, nil, now, now, false, false}},
					}, nil
				case strings.Contains(query, "FROM task_scope "):
					return &fakePolicySQLRows{
						cols: []string{"kind", "domain", "net", "value", "company_id", "port"},
						rows: [][]driver.Value{{"company", "", "", "", int64(5), int64(0)}},
					}, nil
				default:
					return &fakePolicySQLRows{}, nil
				}
			})

			m := &Manager{pg: pgDB, tasks: map[string]*Task{"42": {ID: "42"}}}
			var opened bool
			open := func(context.Context, string, string) (net.Conn, error) {
				opened = true
				return stubNetConn{}, nil
			}
			dialCtx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() {
				_, derr := m.browserTaskPinDial(tc.taskID)(dialCtx, "tcp", "allowed.example:443", open)
				errCh <- derr
			}()

			select {
			case <-entered:
			case derr := <-errCh:
				t.Fatalf("dial returned before reaching %s: %v", tc.name, derr)
			case <-time.After(2 * time.Second):
				t.Fatalf("dial never reached %s", tc.name)
			}

			cancel()

			select {
			case derr := <-errCh:
				if !errors.Is(derr, context.Canceled) {
					t.Fatalf("%s canceled dial err = %v, want context.Canceled", tc.name, derr)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("%s did not honor dial context cancellation", tc.name)
			}
			if opened {
				t.Fatalf("%s reached upstream open after cancellation", tc.name)
			}
		})
	}
}

func TestBrowserProxyTargetGateDBOpsHonorCancellationAndUnblockClose(t *testing.T) {
	prevExec := agent.CurrentSandboxExecutor()
	origLookup := browserLookupNetIP
	origInfo := browserTaskSandboxInfo
	t.Cleanup(func() {
		agent.SetSandboxExecutor(prevExec)
		browserLookupNetIP = origLookup
		browserTaskSandboxInfo = origInfo
	})
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("LLM_BASE_URL", "")
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	browserTaskSandboxInfo = func(_ context.Context, _ *db.DB, _, taskID string) (agent.SandboxRunInfo, error) {
		return agent.SandboxRunInfo{
			TaskID:       taskID,
			ScopeDomains: []string{"allowed.example"},
			ScopeCIDRs:   []string{"203.0.113.0/24"},
		}, nil
	}
	browserLookupNetIP = func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}

	now := time.Now()
	findingCols := make([]string, 26) // AutoAR: with the name of the task and the hash of the report
	retestCols := make([]string, 12)
	convCols := make([]string, 9)
	detailCols := make([]string, 17)
	var detailAudit = []byte(`{"targets":[{"host":"allowed.example","port":443,"kind":"domain","resolved_ips":["203.0.113.7"]}]}`)

	// End-to-end BrowserProxy.Close (policy-only capture-off AND capture-on)
	// with required sandbox mode and TargetGate enabled: an allowed sandbox
	// destination enters PinnedDialerVia and blocks on a downstream target-gate
	// DB operation. Closing the proxy must cancel the dial context and finish
	// promptly without stalling shutdown or task switching.
	proxyCloseCases := []struct {
		name      string
		blockMark string
		captureOn bool
	}{
		{name: "capture_off/target_pins", blockMark: "FROM target_pins"},
		{name: "capture_off/target_exemptions", blockMark: "FROM settings WHERE key=$1"},
		{name: "capture_off/target_egress_grants", blockMark: "FROM task_scope "},
		{name: "capture_off/open_target_request", blockMark: "INSERT INTO intercept_pending"},
		{name: "capture_on/target_pins", blockMark: "FROM target_pins", captureOn: true},
	}

	for _, tc := range proxyCloseCases {
		t.Run("proxy_close/"+tc.name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })

			pgDB, _ := newFakePolicyDB(t, func(ctx context.Context, query string) (driver.Rows, error) {
				if strings.Contains(query, tc.blockMark) {
					select {
					case <-entered:
					default:
						close(entered)
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-release:
						return nil, errors.New("test safety release")
					}
				}
				return &fakePolicySQLRows{}, nil
			})

			ic := intercept.New(pgDB)
			task := &Task{ID: "42", interceptor: ic}
			task.targetGate.Store(true)
			m := &Manager{pg: pgDB, interceptor: ic, tasks: map[string]*Task{"42": task}}
			ic.SetDerivedExemptionsContext(m.targetGateEndpointsContext)

			if tc.captureOn {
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
				m.traffic = tr
				m.trafficOn = true
			}

			s := &Server{m: m}
			bp, err := s.browserProxyForTask("42")
			if err != nil || bp == nil {
				t.Fatalf("browserProxyForTask = (%v, %v)", bp, err)
			}
			if bp.Recording() != tc.captureOn {
				_ = bp.Close()
				t.Fatalf("bp.Recording() = %v, want %v", bp.Recording(), tc.captureOn)
			}

			conn, err := net.Dial("tcp", bp.Addr())
			if err != nil {
				_ = bp.Close()
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			_, _ = io.WriteString(conn, "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n")

			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				_ = bp.Close()
				t.Fatalf("BrowserProxy never reached downstream TargetGate query %q", tc.blockMark)
			}

			closeDone := make(chan error, 1)
			go func() { closeDone <- bp.Close() }()
			select {
			case cerr := <-closeDone:
				if cerr != nil {
					t.Fatalf("BrowserProxy.Close err = %v", cerr)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("BrowserProxy.Close hung while downstream TargetGate blocked on %q", tc.blockMark)
			}
		})
	}

	// Exhaustive per-query verification of every downstream TargetGate DB
	// operation reachable from browserTaskPinDial -> PinnedDialerVia.
	gateCases := []struct {
		name           string
		taskID         string
		turbo          bool
		grantDomain    bool
		grantCompany   bool
		blockMark      string
		blockNth       int // 1-based; 0 means 1
		blockOnBeginTx bool
	}{
		{name: "block_rules_global", taskID: "42", blockMark: "FROM asset_intercept_rules"},
		{name: "block_rules_task", taskID: "42", blockMark: "FROM task_intercept_rules"},
		{name: "exemptions", taskID: "42", blockMark: "FROM settings WHERE key=$1"},
		{name: "derived_exemptions_profiles", taskID: "42", blockMark: "FROM llm_profiles", blockNth: 2},
		{name: "egress_grants_task_scope", taskID: "42", blockMark: "FROM task_scope "},
		{name: "egress_grants_company_egress", taskID: "42", grantCompany: true, blockMark: "FROM task_scope_egress"},
		{name: "scope_pins", taskID: "42", blockMark: "FROM target_pins"},
		{name: "log_decision_first_use", taskID: "42", grantDomain: true, blockMark: "INSERT INTO intercept_pending"},
		{name: "open_target_request", taskID: "42", blockMark: "ON CONFLICT (COALESCE(task_id"},
		{name: "turbo_covers", taskID: "42", turbo: true, blockMark: "FROM intercept_pending ip"},
		{name: "turbo_target_request_key", taskID: "42", turbo: true, blockMark: "SELECT target_key FROM intercept_pending"},
		{name: "turbo_resolve_tx", taskID: "42", turbo: true, blockOnBeginTx: true},
		{name: "retest_conv_activity", taskID: "retest-9", blockMark: "INSERT INTO conversation_activities"},
	}

	for _, tc := range gateCases {
		t.Run("dial/"+tc.name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })

			var mu sync.Mutex
			hits := 0
			blockOnCtx := func(ctx context.Context) error {
				select {
				case <-entered:
				default:
					close(entered)
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-release:
					return errors.New("test safety release")
				}
			}

			connector := &fakePolicySQLConnector{
				onBegin: func(ctx context.Context) (driver.Tx, error) {
					if tc.blockOnBeginTx {
						return nil, blockOnCtx(ctx)
					}
					return fakePolicySQLTx{}, nil
				},
				onQuery: func(ctx context.Context, query string) (driver.Rows, error) {
					if tc.blockMark != "" && strings.Contains(query, tc.blockMark) {
						mu.Lock()
						hits++
						cur := hits
						mu.Unlock()
						want := tc.blockNth
						if want <= 0 {
							want = 1
						}
						if cur == want {
							return nil, blockOnCtx(ctx)
						}
					}
					switch {
					case strings.Contains(query, "FROM llm_profiles"):
						return &fakePolicySQLRows{}, nil
					case strings.Contains(query, "SELECT snapshot FROM finding_retests"):
						return &fakePolicySQLRows{
							cols: []string{"snapshot"},
							rows: [][]driver.Value{{[]byte("{}")}},
						}, nil
					case strings.Contains(query, "COALESCE(f.task_id,0) FROM finding_retests"): // AutoAR: RetestSourceTask
						return &fakePolicySQLRows{
							cols: []string{"task_id"},
							rows: [][]driver.Value{{int64(0)}},
						}, nil
					case strings.Contains(query, "FROM finding_retests"):
						return &fakePolicySQLRows{
							cols: retestCols,
							rows: [][]driver.Value{{int64(1), int64(77), int64(9), "running", "", "", "", "", "", now, nil, nil}},
						}, nil
					case strings.Contains(query, "FROM findings f"):
						return &fakePolicySQLRows{
							cols: findingCols,
							rows: [][]driver.Value{{
								int64(77), int64(42), nil, "ssrf", "f1", "high", "sum", "ev", "w1", "[]",
								"pending", "none", now, "desc", "", int64(1), int64(0), int64(0), "unverified",
								"", "", "", "", "", int64(0), "",
							}},
						}, nil
					case strings.Contains(query, "FROM conversations"):
						return &fakePolicySQLRows{
							cols: convCols,
							rows: [][]driver.Value{{int64(9), "retester", "retest", nil, nil, now, now, true, false}},
						}, nil
					case strings.Contains(query, "FROM task_scope ") && tc.grantDomain:
						return &fakePolicySQLRows{
							cols: []string{"kind", "domain", "net", "value", "company_id", "port"},
							rows: [][]driver.Value{{"domain", "allowed.example", "", "", int64(0), int64(0)}},
						}, nil
					case strings.Contains(query, "FROM task_scope ") && tc.grantCompany:
						return &fakePolicySQLRows{
							cols: []string{"kind", "domain", "net", "value", "company_id", "port"},
							rows: [][]driver.Value{{"company", "", "", "", int64(5), int64(0)}},
						}, nil
					case strings.Contains(query, "ON CONFLICT (COALESCE(task_id"):
						return &fakePolicySQLRows{
							cols: []string{"id"},
							rows: [][]driver.Value{{int64(101)}},
						}, nil
					case strings.Contains(query, "COALESCE(t.turbo, false)"):
						return &fakePolicySQLRows{
							cols: []string{"covers"},
							rows: [][]driver.Value{{true}},
						}, nil
					case strings.Contains(query, "SELECT target_key FROM intercept_pending"):
						return &fakePolicySQLRows{
							cols: []string{"target_key"},
							rows: [][]driver.Value{{"allowed.example:443"}},
						}, nil
					case strings.Contains(query, "ip.audit"):
						return &fakePolicySQLRows{
							cols: detailCols,
							rows: [][]driver.Value{{
								int64(101), nil, nil, "42", "", "Browser", []byte("{}"), "pending", "reason",
								nil, now, "target", "", "", "", "", detailAudit,
							}},
						}, nil
					default:
						return &fakePolicySQLRows{}, nil
					}
				},
			}
			sqlDB := sql.OpenDB(connector)
			t.Cleanup(func() { _ = sqlDB.Close() })
			pgDB := &db.DB{DB: sqlDB}

			ic := intercept.New(pgDB)
			task := &Task{ID: "42", interceptor: ic}
			task.targetGate.Store(true)
			task.turbo.Store(tc.turbo)
			m := &Manager{pg: pgDB, interceptor: ic, tasks: map[string]*Task{"42": task}}
			ic.SetDerivedExemptionsContext(m.targetGateEndpointsContext)

			var opened bool
			open := func(context.Context, string, string) (net.Conn, error) {
				opened = true
				return stubNetConn{}, nil
			}
			dialCtx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() {
				_, derr := m.browserTaskPinDial(tc.taskID)(dialCtx, "tcp", "allowed.example:443", open)
				errCh <- derr
			}()

			select {
			case <-entered:
			case derr := <-errCh:
				t.Fatalf("dial returned before reaching %s: %v", tc.name, derr)
			case <-time.After(2 * time.Second):
				t.Fatalf("dial never reached %s", tc.name)
			}

			cancel()

			select {
			case derr := <-errCh:
				if !errors.Is(derr, context.Canceled) {
					t.Fatalf("%s canceled dial err = %v, want context.Canceled", tc.name, derr)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("%s did not honor dial context cancellation", tc.name)
			}
			if opened {
				t.Fatalf("%s reached upstream open after cancellation", tc.name)
			}
		})
	}
}
