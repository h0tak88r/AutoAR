package sandbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// captureDocker is a Docker API fake that keeps the create specs and the
// network connects. It has an egress network and an internal capture network;
// noCaptureSubnet leaves the capture network out of the network list and
// openCaptureNet reports it as not internal.
type captureDocker struct {
	mu              sync.Mutex
	proxies         [][]string // Env of each proxy create
	proxyExtraHosts [][]string
	workers         []captureWorker
	removed         []string
	connects        []string // network of each connect call
	workerID        int
	noCaptureSubnet bool
	openCaptureNet  bool
}

type captureWorker struct {
	Binds      []string
	Labels     map[string]string
	ExtraHosts []string
}

func (f *captureDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == "/networks":
		nets := []map[string]any{
			{"Name": "egress-net", "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}}}},
		}
		if !f.noCaptureSubnet {
			nets = append(nets, map[string]any{"Name": DefaultCaptureNet, "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.31.7.0/24", "Gateway": "172.31.7.1"}}}})
		}
		_ = json.NewEncoder(w).Encode(nets)
	case r.Method == http.MethodGet && p == "/networks/"+DefaultCaptureNet:
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": !f.openCaptureNet, "Labels": map[string]string{}})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/networks/") && strings.HasSuffix(p, "/connect"):
		f.mu.Lock()
		f.connects = append(f.connects, strings.TrimSuffix(strings.TrimPrefix(p, "/networks/"), "/connect"))
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/artex-task-"):
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Internal": true,
			"Driver":   "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: strings.TrimPrefix(p, "/networks/artex-task-")},
		})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
	case r.Method == http.MethodPost && p == "/containers/create":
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
		defer f.mu.Unlock()
		if strings.HasPrefix(r.URL.Query().Get("name"), "artex-worker-") {
			f.workers = append(f.workers, captureWorker{Binds: spec.HostConfig.Binds, Labels: spec.Labels, ExtraHosts: spec.HostConfig.ExtraHosts})
			f.workerID++
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-" + string(rune('0'+f.workerID))})
			return
		}
		f.proxies = append(f.proxies, spec.Env)
		f.proxyExtraHosts = append(f.proxyExtraHosts, spec.HostConfig.ExtraHosts)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		f.mu.Lock()
		f.removed = append(f.removed, strings.TrimPrefix(p, "/containers/"))
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func (f *captureDocker) snapshot() ([][]string, []captureWorker, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.proxies), slices.Clone(f.workers), slices.Clone(f.removed)
}

func (f *captureDocker) networkConnects() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.connects)
}

// envValue is the value of name in a container Env, "" when it is not set.
func envValue(env []string, name string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, name+"="); ok {
			return v
		}
	}
	return ""
}

func newCaptureBackend(t *testing.T, f http.Handler, upstream string) (*DockerBackend, string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	ws, au := t.TempDir(), t.TempDir()
	return NewDockerBackend(DockerConfig{
		SocketPath: sock, WorkspaceRoot: ws, HostWorkspaceRoot: ws,
		AuditRoot: au, HostAuditRoot: au, CaptureUpstream: upstream,
	}), au
}

func hasEnv(env []string, prefix string) bool {
	return slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, prefix) })
}

// With a capture upstream, capture on chains the task's proxy and every new
// worker mounts the task's capture CA directory read-only; capture off
// recreates the proxy unchained and keeps the worker; a call that does not
// set the state (MCP) keeps it.
func TestDockerCaptureChainsProxyAndMountsCA(t *testing.T) {
	f := &captureDocker{}
	b, au := newCaptureBackend(t, f, "artex:8788")
	on, off := &captureRequest{on: true, token: "token-1"}, &captureRequest{}
	ctx := context.Background()

	if _, err := b.ensureTaskCapture(ctx, "t1", []string{"allowed.example"}, nil, nil, on); err != nil {
		t.Fatal(err)
	}
	proxies, workers, _ := f.snapshot()
	if len(proxies) != 1 || !slices.Contains(proxies[0], EnvCaptureUpstream+"=artex:8788") || !slices.Contains(proxies[0], "ARTEX_CAPTURE_DIRECT_PORT=3129") ||
		!slices.Contains(proxies[0], EnvCaptureToken+"=token-1") {
		t.Fatalf("proxy env = %v, want the capture upstream, token and direct port", proxies)
	}
	// The chained proxy joins the capture network, where the recording proxy
	// is, and no scope may open that network.
	if got := f.networkConnects(); !slices.Equal(got, []string{DefaultEgressNet, DefaultCaptureNet}) {
		t.Fatalf("proxy network connects = %v, want the egress then the capture network", got)
	}
	if never := envValue(proxies[0], "ARTEX_NEVER_CIDRS"); !strings.Contains(never, "172.31.7.0/24") || !strings.Contains(never, "172.30.0.0/24") {
		t.Fatalf("never-list %q, want the capture and egress subnets", never)
	}
	wantBind := filepath.Join(au, "_capture-ca", "t1") + ":" + WorkerCaptureDir + ":ro"
	if len(workers) != 1 || !slices.Contains(workers[0].Binds, wantBind) || workers[0].Labels[labelCaptureCA] != "1" {
		t.Fatalf("worker = %+v, want bind %q and the capture label", workers, wantBind)
	}
	for _, bind := range workers[0].Binds {
		if strings.Contains(bind, filepath.Join(au, "t1")+":") {
			t.Fatalf("worker mounts the audit directory: %v", workers[0].Binds)
		}
	}
	if fi, err := os.Stat(filepath.Join(au, "_capture-ca", "t1")); err != nil || !fi.IsDir() {
		t.Fatalf("capture CA directory not created: %v", err)
	}

	// MCP-style call: the state is kept, nothing is recreated.
	if _, err := b.ensureTaskCapture(ctx, "t1", []string{"allowed.example"}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if proxies, _, _ = f.snapshot(); len(proxies) != 1 {
		t.Fatalf("a call without capture state recreated the proxy: %d creates", len(proxies))
	}

	if _, err := b.ensureTaskCapture(ctx, "t1", []string{"allowed.example"}, nil, nil, off); err != nil {
		t.Fatal(err)
	}
	proxies, workers, _ = f.snapshot()
	if len(proxies) != 2 || hasEnv(proxies[1], EnvCaptureUpstream) || hasEnv(proxies[1], "ARTEX_CAPTURE_DIRECT_PORT") || hasEnv(proxies[1], EnvCaptureToken) {
		t.Fatalf("capture off: proxy env = %v, want an unchained proxy", proxies)
	}
	// The unchained proxy is not on the capture network, whose subnet stays
	// on its never-list.
	if got := f.networkConnects(); !slices.Equal(got, []string{DefaultEgressNet, DefaultCaptureNet, DefaultEgressNet}) {
		t.Fatalf("network connects = %v, want the unchained proxy on the egress network only", got)
	}
	if never := envValue(proxies[1], "ARTEX_NEVER_CIDRS"); !strings.Contains(never, "172.31.7.0/24") {
		t.Fatalf("unchained never-list %q, want the capture subnet", never)
	}
	if len(workers) != 1 {
		t.Fatalf("capture off recreated the worker: %d creates", len(workers))
	}
	if got, want := b.tasks["t1"].scopeHash, scopeFingerprint([]string{"allowed.example"}, nil, nil); got != want {
		t.Fatalf("capture-off fingerprint %q, want the pre-capture %q", got, want)
	}
}

// Without a capture upstream the runner behaves as before: capture on chains
// nothing, adds no mount, and keeps the fingerprint.
func TestDockerCaptureWithoutUpstreamUnchanged(t *testing.T) {
	f := &captureDocker{}
	b, _ := newCaptureBackend(t, f, "")
	if _, err := b.ensureTaskCapture(context.Background(), "t2", nil, nil, nil, &captureRequest{on: true, token: "token-1"}); err != nil {
		t.Fatal(err)
	}
	proxies, workers, _ := f.snapshot()
	if len(proxies) != 1 || hasEnv(proxies[0], EnvCaptureUpstream) || hasEnv(proxies[0], EnvCaptureToken) {
		t.Fatalf("proxy env = %v, want no capture", proxies)
	}
	if got := f.networkConnects(); !slices.Equal(got, []string{DefaultEgressNet}) {
		t.Fatalf("network connects = %v, want the egress network only", got)
	}
	if len(workers) != 1 || len(workers[0].Binds) != 1 || workers[0].Labels[labelCaptureCA] != "" {
		t.Fatalf("worker = %+v, want only the workspace bind", workers)
	}
	if b.tasks["t2"].scopeHash != scopeFingerprint(nil, nil, nil) {
		t.Fatal("fingerprint changed without a capture upstream")
	}
}

// A worker created without the capture mount is replaced when capture turns on.
func TestDockerCaptureReplacesWorkerWithoutMount(t *testing.T) {
	f := &captureDocker{}
	b, _ := newCaptureBackend(t, f, "artex:8788")
	tc := seedTask(b, "t3", "old-worker", "proxy-1", "artex-task-t3")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)
	if _, err := b.ensureTaskCapture(context.Background(), "t3", nil, nil, nil, &captureRequest{on: true, token: "token-1"}); err != nil {
		t.Fatal(err)
	}
	_, workers, removed := f.snapshot()
	if !slices.Contains(removed, "old-worker") || len(workers) != 1 || workers[0].Labels[labelCaptureCA] != "1" {
		t.Fatalf("removed=%v workers=%+v, want the old worker replaced by one with the mount", removed, workers)
	}
}

func TestCaptureExecEnv(t *testing.T) {
	in := map[string]string{"SSL_CERT_FILE": "/app/data/traffic/_ca/mitmproxy-ca-cert.pem", "NODE_EXTRA_CA_CERTS": "/app/x.pem", "FOO": "bar"}
	if got := captureExecEnv(in, false, false, false, "artex-egress-t1", ""); !mapsEqual(got, in) {
		t.Fatalf("capture off changed the env: %v", got)
	}
	got := captureExecEnv(in, true, true, true, "artex-egress-t1", "")
	for _, k := range captureEnvNames {
		if got[k] != WorkerCaptureDir+"/ca.pem" {
			t.Fatalf("%s = %q, want the worker capture CA", k, got[k])
		}
	}
	if got["FOO"] != "bar" || in["SSL_CERT_FILE"] != "/app/data/traffic/_ca/mitmproxy-ca-cert.pem" {
		t.Fatalf("env = %v, input = %v", got, in)
	}
	if _, ok := got["HTTP_PROXY"]; ok {
		t.Fatalf("empty call token unexpectedly injected HTTP_PROXY: %v", got)
	}
	const callTok = "0123456789abcdef0123456789abcdef"
	gotTok := captureExecEnv(in, true, true, true, "artex-egress-t1", callTok)
	wantProxy := "http://artex-call:" + callTok + "@artex-egress-t1:3128"
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if gotTok[k] != wantProxy {
			t.Fatalf("%s = %q, want %q", k, gotTok[k], wantProxy)
		}
	}
	got = captureExecEnv(in, true, false, false, "artex-egress-t1", callTok)
	for _, k := range captureEnvNames {
		if _, ok := got[k]; ok {
			t.Fatalf("unchained capture kept %s=%q", k, got[k])
		}
	}
	if _, ok := got["HTTP_PROXY"]; ok {
		t.Fatalf("unchained capture injected HTTP_PROXY: %v", got)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func testCert(t *testing.T, isCA bool) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))
}

func TestValidateCaptureAcceptsOnlyCACertificates(t *testing.T) {
	ca, key := testCert(t, true)
	leaf, _ := testCert(t, false)
	if err := validateCapture(&ExecCapture{CACertPEM: ca, Token: "token-1"}); err != nil {
		t.Fatalf("CA certificate refused: %v", err)
	}
	for name, v := range map[string]string{
		"private key":   key,
		"cert and key":  ca + key,
		"leaf":          leaf,
		"empty":         "",
		"junk":          "not a certificate",
		"trailing junk": ca + "garbage",
		"oversized":     strings.Repeat("A", MaxCaptureCAPEMBytes+1),
	} {
		if err := validateCapture(&ExecCapture{CACertPEM: v, Token: "token-1"}); err == nil || !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: err = %v, want a bad request", name, err)
		}
	}
	req := ExecRequest{Argv: []string{"true"}, Capture: &ExecCapture{CACertPEM: key, Token: "token-1"}}
	if err := ValidateExecRequest(&req); err == nil {
		t.Fatal("exec request with a private key as capture CA accepted")
	}
}

func TestWriteCaptureCA(t *testing.T) {
	f := &captureDocker{}
	b, au := newCaptureBackend(t, f, "artex:8788")
	ca, _ := testCert(t, true)
	if err := b.writeCaptureCA("t4", ca); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(au, "_capture-ca", "t4", "ca.pem")
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != ca {
		t.Fatalf("ca.pem = %q, %v", raw, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Fatalf("ca.pem mode %v, want 0644", fi.Mode().Perm())
	}
	if err := b.writeCaptureCA("t4", ca); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("capture dir holds %d entries, want only ca.pem", len(entries))
	}
}

// A new capture token (the panel restarted) recreates the chained proxy, which
// holds the old one; the same token keeps it.
func TestDockerCaptureTokenChangeRecreatesProxy(t *testing.T) {
	f := &captureDocker{}
	b, _ := newCaptureBackend(t, f, "artex:8788")
	ctx := context.Background()
	for i, token := range []string{"token-1", "token-1", "token-2"} {
		if _, err := b.ensureTaskCapture(ctx, "t5", nil, nil, nil, &captureRequest{on: true, token: token}); err != nil {
			t.Fatal(err)
		}
		proxies, _, _ := f.snapshot()
		if want := 1 + i/2; len(proxies) != want {
			t.Fatalf("after token %q (call %d): %d proxy creates, want %d", token, i+1, len(proxies), want)
		}
		if got := envValue(proxies[len(proxies)-1], EnvCaptureToken); got != token {
			t.Fatalf("proxy capture token = %q, want %q", got, token)
		}
	}
}

// A chained proxy is only created on an internal capture network whose subnet
// is on its never-list: on a network that is not internal, or whose subnet is
// not known, the worker could be given a scope that reaches the panel.
func TestDockerCaptureRefusesOpenOrUnlistedCaptureNet(t *testing.T) {
	for name, f := range map[string]*captureDocker{
		"not internal": {openCaptureNet: true},
		"no subnet":    {noCaptureSubnet: true},
	} {
		t.Run(name, func(t *testing.T) {
			b, _ := newCaptureBackend(t, f, "artex:8788")
			_, err := b.ensureTaskCapture(context.Background(), "t6", nil, nil, nil, &captureRequest{on: true, token: "token-1"})
			if err == nil || !strings.Contains(err.Error(), DefaultCaptureNet) {
				t.Fatalf("err = %v, want a refusal naming %s", err, DefaultCaptureNet)
			}
			if proxies, _, _ := f.snapshot(); len(proxies) != 0 {
				t.Fatalf("a proxy was created: %v", proxies)
			}
		})
	}
}

func TestValidateCaptureToken(t *testing.T) {
	ca, _ := testCert(t, true)
	for _, token := range []string{"token-1", "A", strings.Repeat("k", MaxCaptureTokenBytes), "abc_DEF-123"} {
		if err := validateCapture(&ExecCapture{CACertPEM: ca, Token: token}); err != nil {
			t.Errorf("token %q refused: %v", token, err)
		}
	}
	for name, token := range map[string]string{
		"empty":     "",
		"oversized": strings.Repeat("k", MaxCaptureTokenBytes+1),
		"colon":     "3129:token",
		"newline":   "token\nARTEX_SCOPE_CIDRS=0.0.0.0/0",
		"space":     "to ken",
		"equals":    "a=b",
		"non-ascii": "t\xc3\xb6ken",
	} {
		if err := validateCapture(&ExecCapture{CACertPEM: ca, Token: token}); err == nil || !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: err = %v, want a bad request", name, err)
		}
	}
}
