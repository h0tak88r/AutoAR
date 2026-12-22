package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDockerBackendRecreatesProxyWhenScopeApproved(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})

	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "6"}

	var mu sync.Mutex
	var proxyEnvs [][]string
	var proxyDeletes int
	var workerCreates int
	proxySeq := 0

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /networks/artex-task-6":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case "GET /networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case "DELETE /containers/artex-egress-6":
			mu.Lock()
			proxyDeletes++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case "DELETE /containers/artex-worker-6":
			w.WriteHeader(http.StatusNotFound)
		case "POST /networks/egress-net/connect":
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/create":
			name := r.URL.Query().Get("name")
			switch name {
			case "artex-egress-6":
				var spec struct {
					Env []string `json:"Env"`
				}
				_ = json.NewDecoder(r.Body).Decode(&spec)
				mu.Lock()
				proxySeq++
				id := fmt.Sprintf("proxy-%d", proxySeq)
				proxyEnvs = append(proxyEnvs, spec.Env)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
			case "artex-worker-6":
				mu.Lock()
				workerCreates++
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
			default:
				http.NotFound(w, r)
			}
		case "POST /containers/proxy-1/start", "POST /containers/proxy-2/start", "POST /containers/proxy-3/start", "POST /containers/worker-1/start":
			w.WriteHeader(http.StatusNoContent)
		case "GET /containers/proxy-1/json", "GET /containers/proxy-2/json", "GET /containers/proxy-3/json":
			n := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/proxy-"), "/json")
			fmt.Fprintf(w, `{"NetworkSettings":{"Networks":{"artex-task-6":{"IPAddress":"172.29.0.%s"},"egress-net":{"IPAddress":"172.18.0.9"}}}}`, n)
		case "POST /containers/worker-1/exec":
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case "GET /exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)

	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)

	envVal := func(env []string, key string) string {
		prefix := key + "="
		for _, kv := range env {
			if v, ok := strings.CutPrefix(kv, prefix); ok {
				return v
			}
		}
		return ""
	}

	// 1. Initial exec before approval: proxy starts with empty ARTEX_SCOPE_DOMAINS.
	if _, err := b.Exec(ctx, "6", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
		t.Fatalf("Exec #1: %v", err)
	}
	// 2. Scope approved (root_domain xxx.com): proxy is deleted and recreated with ARTEX_SCOPE_DOMAINS=xxx.com.
	if _, err := b.Exec(ctx, "6", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeDomains: []string{"xxx.com"}}); err != nil {
		t.Fatalf("Exec #2: %v", err)
	}
	// 3. Scope revoked: proxy is deleted and recreated with empty ARTEX_SCOPE_DOMAINS.
	resp, err := b.Exec(ctx, "6", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
	if err != nil {
		t.Fatalf("Exec #3: %v", err)
	}
	// The panel learns the recreated proxy's name and task-network address.
	if want := []string{"artex-egress-6", "172.29.0.3"}; !slices.Equal(resp.ProxyHosts, want) {
		t.Fatalf("ProxyHosts = %q, want %q", resp.ProxyHosts, want)
	}

	mu.Lock()
	defer mu.Unlock()
	if workerCreates != 1 {
		t.Fatalf("workerCreates = %d, want 1 (proxy should update without recreating worker)", workerCreates)
	}
	if proxyDeletes != 3 || len(proxyEnvs) != 3 {
		t.Fatalf("proxyDeletes=%d len(proxyEnvs)=%d, want 3/3", proxyDeletes, len(proxyEnvs))
	}
	if got := envVal(proxyEnvs[0], "ARTEX_SCOPE_DOMAINS"); got != "" {
		t.Fatalf("initial ARTEX_SCOPE_DOMAINS = %q, want empty", got)
	}
	approvedDomains := envVal(proxyEnvs[1], "ARTEX_SCOPE_DOMAINS")
	if approvedDomains != "xxx.com" {
		t.Fatalf("approved ARTEX_SCOPE_DOMAINS = %q, want xxx.com", approvedDomains)
	}
	if got := envVal(proxyEnvs[2], "ARTEX_SCOPE_DOMAINS"); got != "" {
		t.Fatalf("revoked ARTEX_SCOPE_DOMAINS = %q, want empty", got)
	}

	// Verify artex-egress-proxy's policy builder accepts xxx.com from that env var and denies other domains.
	pol, err := NewEgressPolicy("6", ParseCSV(approvedDomains), nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	if _, err := pol.ResolveAndCheck(ctx, "xxx.com"); err != nil {
		t.Fatalf("recreated proxy policy should allow xxx.com: %v", err)
	}
	if _, err := pol.ResolveAndCheck(ctx, "evil.invalid"); err == nil {
		t.Fatalf("recreated proxy policy unexpectedly allowed evil.invalid")
	}
}

func TestDockerBackendRefreshesProxyAddrAfterRestart(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})

	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "7"}

	var mu sync.Mutex
	proxyStart := http.StatusNoContent
	proxyIP := "172.29.0.2"
	proxyStartedAt := "2026-12-21T10:00:00.000000001Z"
	proxyInspects := 0
	inspectFails := false

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /networks/artex-task-7":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case "GET /networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case "DELETE /containers/artex-egress-7", "DELETE /containers/artex-worker-7":
			w.WriteHeader(http.StatusNotFound)
		case "POST /networks/egress-net/connect":
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/create":
			switch r.URL.Query().Get("name") {
			case "artex-egress-7":
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
			case "artex-worker-7":
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
			default:
				http.NotFound(w, r)
			}
		case "POST /containers/proxy-1/start":
			w.WriteHeader(proxyStart)
		case "POST /containers/worker-1/start":
			w.WriteHeader(http.StatusNotModified)
		case "GET /containers/proxy-1/json":
			proxyInspects++
			if inspectFails {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			fmt.Fprintf(w, `{"State":{"StartedAt":%q},"NetworkSettings":{"Networks":{"artex-task-7":{"IPAddress":%q}}}}`, proxyStartedAt, proxyIP)
		case "POST /containers/worker-1/exec":
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case "GET /exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)

	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)

	exec := func(step string, wantIP string, wantInspects int, wantRevision int64) {
		t.Helper()
		resp, err := b.Exec(ctx, "7", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
		if err != nil {
			t.Fatalf("%s: Exec: %v", step, err)
		}
		want := []string{"artex-egress-7"}
		if wantIP != "" {
			want = append(want, wantIP)
		}
		if !slices.Equal(resp.ProxyHosts, want) {
			t.Fatalf("%s: ProxyHosts = %q, want %q", step, resp.ProxyHosts, want)
		}
		if resp.ProxyRevision != wantRevision {
			t.Fatalf("%s: ProxyRevision = %d, want %d", step, resp.ProxyRevision, wantRevision)
		}
		mu.Lock()
		defer mu.Unlock()
		if proxyInspects != wantInspects {
			t.Fatalf("%s: proxy inspects = %d, want %d", step, proxyInspects, wantInspects)
		}
	}

	first := time.Date(2026, 12, 21, 10, 0, 0, 1, time.UTC).UnixNano()
	exec("create", "172.29.0.2", 1, first)

	mu.Lock()
	proxyStart = http.StatusNotModified
	mu.Unlock()
	exec("already running", "172.29.0.2", 1, first)

	mu.Lock()
	proxyStart = http.StatusNoContent
	proxyIP = "172.29.0.5"
	proxyStartedAt = "2026-12-21T10:05:00Z"
	mu.Unlock()
	restarted := time.Date(2026, 12, 21, 10, 5, 0, 0, time.UTC).UnixNano()
	exec("restarted", "172.29.0.5", 2, restarted)

	// The restart retires the address before the inspect, so a failed inspect
	// reports only the name, at a revision a late report of 172.29.0.5 cannot match.
	mu.Lock()
	inspectFails = true
	mu.Unlock()
	exec("restarted, inspect failed", "", 3, restarted+1)

	// A start time behind the current revision (the daemon's clock stepped
	// back) still orders the new address after every report of the old one.
	mu.Lock()
	inspectFails = false
	proxyIP = "172.29.0.6"
	proxyStartedAt = "2026-12-21T09:00:00Z"
	mu.Unlock()
	exec("restarted, clock stepped back", "172.29.0.6", 4, restarted+3)
}

// A command reports the proxy address current when it finishes: another exec
// that recreated the proxy meanwhile must not be overwritten by the retired one.
func TestDockerBackendExecReportsProxyAddrAtCompletion(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})

	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "8"}
	var mu sync.Mutex
	proxySeq := 0
	nested := false
	var nestedResp ExecResponse
	var nestedErr error

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /networks/artex-task-8":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case "GET /networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case "DELETE /containers/artex-egress-8":
			w.WriteHeader(http.StatusNoContent)
		case "DELETE /containers/artex-worker-8":
			w.WriteHeader(http.StatusNotFound)
		case "POST /networks/egress-net/connect":
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/create":
			switch r.URL.Query().Get("name") {
			case "artex-egress-8":
				mu.Lock()
				proxySeq++
				id := fmt.Sprintf("proxy-%d", proxySeq)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
			case "artex-worker-8":
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
			default:
				http.NotFound(w, r)
			}
		case "POST /containers/proxy-1/start", "POST /containers/proxy-2/start", "POST /containers/worker-1/start":
			w.WriteHeader(http.StatusNoContent)
		case "GET /containers/proxy-1/json", "GET /containers/proxy-2/json":
			n := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/proxy-"), "/json")
			fmt.Fprintf(w, `{"State":{"StartedAt":"2026-12-21T10:00:0%sZ"},"NetworkSettings":{"Networks":{"artex-task-8":{"IPAddress":"172.29.0.%s"}}}}`, n, n)
		case "POST /containers/worker-1/exec":
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
			mu.Lock()
			first := !nested
			nested = true
			mu.Unlock()
			if first {
				// While the first command runs, a second exec with a new scope
				// recreates the proxy at another address.
				resp, err := b.Exec(ctx, "8", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeDomains: []string{"xxx.com"}})
				mu.Lock()
				nestedResp, nestedErr = resp, err
				mu.Unlock()
			}
			w.WriteHeader(http.StatusOK)
		case "GET /exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)

	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)

	resp, err := b.Exec(ctx, "8", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
	mu.Lock()
	defer mu.Unlock()
	if err != nil || nestedErr != nil {
		t.Fatalf("Exec: %v, nested Exec: %v", err, nestedErr)
	}
	want := []string{"artex-egress-8", "172.29.0.2"}
	wantRevision := time.Date(2026, 12, 21, 10, 0, 2, 0, time.UTC).UnixNano()
	if !slices.Equal(nestedResp.ProxyHosts, want) || nestedResp.ProxyRevision != wantRevision {
		t.Fatalf("nested ProxyHosts = %q revision %d, want %q revision %d", nestedResp.ProxyHosts, nestedResp.ProxyRevision, want, wantRevision)
	}
	if !slices.Equal(resp.ProxyHosts, want) || resp.ProxyRevision != wantRevision {
		t.Fatalf("command that started before the restart: ProxyHosts = %q revision %d, want %q revision %d", resp.ProxyHosts, resp.ProxyRevision, want, wantRevision)
	}
}

// A finished command reports the proxy address without waiting for another
// exec's lifecycle request: Docker calls have no deadline of their own, and that
// wait would not be bounded by the command's timeout_ms. A command that finishes
// while the proxy is being replaced reports only its name, with a revision
// above the retired address's, so a late report of that address is dropped.
func TestDockerBackendExecReportsProxyAddrWhileLifecycleStalls(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})

	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "9"}
	var mu sync.Mutex
	proxySeq := 0
	started := false
	stalled := make(chan struct{})
	var stallOnce sync.Once
	release := make(chan struct{})
	var lifecycleErr error
	lifecycleDone := make(chan struct{})

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /networks/artex-task-9":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case "GET /networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case "DELETE /containers/artex-egress-9":
			mu.Lock()
			stall := started
			mu.Unlock()
			if stall {
				stallOnce.Do(func() { close(stalled) })
				<-release
			}
			w.WriteHeader(http.StatusNoContent)
		case "DELETE /containers/artex-worker-9":
			w.WriteHeader(http.StatusNotFound)
		case "POST /networks/egress-net/connect":
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/create":
			switch r.URL.Query().Get("name") {
			case "artex-egress-9":
				mu.Lock()
				proxySeq++
				id := fmt.Sprintf("proxy-%d", proxySeq)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
			case "artex-worker-9":
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
			default:
				http.NotFound(w, r)
			}
		case "POST /containers/proxy-1/start", "POST /containers/proxy-2/start", "POST /containers/worker-1/start":
			w.WriteHeader(http.StatusNoContent)
		case "GET /containers/proxy-1/json", "GET /containers/proxy-2/json":
			n := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/proxy-"), "/json")
			fmt.Fprintf(w, `{"State":{"StartedAt":"2026-12-21T10:00:0%sZ"},"NetworkSettings":{"Networks":{"artex-task-9":{"IPAddress":"172.29.0.%s"}}}}`, n, n)
		case "POST /containers/worker-1/exec":
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
			mu.Lock()
			first := !started
			started = true
			mu.Unlock()
			if first {
				// While the command runs, a second exec with a new scope starts
				// replacing the proxy and its Docker request stalls.
				go func() {
					_, lifecycleErr = b.Exec(ctx, "9", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeDomains: []string{"xxx.com"}})
					close(lifecycleDone)
				}()
				select {
				case <-stalled:
				case <-lifecycleDone:
				}
			}
			w.WriteHeader(http.StatusOK)
		case "GET /exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)

	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)

	type result struct {
		resp ExecResponse
		err  error
	}
	done := make(chan result, 1)
	returned := make(chan struct{})
	go func() {
		resp, err := b.Exec(ctx, "9", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
		done <- result{resp, err}
		close(returned)
	}()
	t.Cleanup(func() {
		close(release)
		joined := func(what string, ch <-chan struct{}) bool {
			select {
			case <-ch:
				return true
			case <-time.After(10 * time.Second):
				t.Errorf("%s did not return after the stall was released", what)
				return false
			}
		}
		joined("the first Exec", returned)
		mu.Lock()
		nested := started
		mu.Unlock()
		// The second Exec exists only once the first command reached Docker.
		if nested && joined("the stalled Exec", lifecycleDone) && lifecycleErr != nil {
			t.Errorf("stalled Exec: %v", lifecycleErr)
		}
	})

	select {
	case r := <-done:
		done <- r
		want := []string{"artex-egress-9"}
		wantRevision := time.Date(2026, 12, 21, 10, 0, 1, 0, time.UTC).UnixNano() + 1
		if r.err != nil || !slices.Equal(r.resp.ProxyHosts, want) || r.resp.ProxyRevision != wantRevision {
			t.Fatalf("Exec = %q revision %d, %v; want %q revision %d", r.resp.ProxyHosts, r.resp.ProxyRevision, r.err, want, wantRevision)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a finished command waited for another exec's stalled Docker request")
	}
}

// Retiring the address moves the revision past it, and an inspect that cannot
// read the start time never moves it back.
func TestTaskContainersRetireProxyAddr(t *testing.T) {
	tc := &taskContainers{}
	check := func(step, wantAddr string, wantRevision int64) {
		t.Helper()
		tc.proxyMu.Lock()
		defer tc.proxyMu.Unlock()
		if tc.proxyAddr != wantAddr || tc.proxyStarted != wantRevision {
			t.Fatalf("%s: address %q revision %d, want %q revision %d", step, tc.proxyAddr, tc.proxyStarted, wantAddr, wantRevision)
		}
	}
	tc.retireProxyAddr()
	check("no revision yet", "", 0)
	tc.setProxyAddr("172.29.0.2", 100)
	tc.retireProxyAddr()
	check("retired", "", 101)
	tc.setProxyAddr("", 0)
	check("failed inspect", "", 101)
	tc.setProxyAddr("172.29.0.3", 200)
	check("replacement", "172.29.0.3", 200)
	tc.retireProxyAddr()
	tc.setProxyAddr("172.29.0.4", 150)
	check("replacement with an earlier start time", "172.29.0.4", 202)
	tc.retireProxyAddr()
	tc.setProxyAddr("172.29.0.5", 0)
	check("replacement without a start time", "172.29.0.5", 203)
}

// After a runner restart or a Delete the runner knows no revision for the task.
// A first inspect that fails, or reads no start time, must still report one past
// the old proxy's, and the next command reads what the inspect missed.
func TestDockerBackendRecoversFromFailedFirstProxyInspect(t *testing.T) {
	const name = "artex-egress-11"
	base := time.Now().Add(-time.Hour)
	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "11", LabelComponent: ComponentProxy}

	for _, lost := range []string{"runner restart", "Delete"} {
		for _, failure := range []string{"failed", "failed, then no start time", "canceled", "no start time"} {
			t.Run(lost+"/"+failure, func(t *testing.T) {
				var mu sync.Mutex
				proxies, inspects := 0, 0
				running := false
				mode := ""
				cancelExec := func() {}

				fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					proxyID := fmt.Sprintf("proxy-%d", proxies)
					switch r.Method + " " + r.URL.Path {
					case "GET /containers/json":
						_ = json.NewEncoder(w).Encode([]map[string]any{{"Id": proxyID, "Labels": labels}})
					case "GET /networks/artex-task-11":
						_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
					case "GET /networks/egress-net":
						_, _ = w.Write([]byte("{}"))
					case "GET /networks":
						_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
					case "POST /containers/create":
						id := "worker-1"
						if r.URL.Query().Get("name") == name {
							proxies++
							running = false
							id = fmt.Sprintf("proxy-%d", proxies)
						}
						_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
					case "POST /containers/" + proxyID + "/start":
						if running {
							w.WriteHeader(http.StatusNotModified)
							return
						}
						running = true
						w.WriteHeader(http.StatusNoContent)
					case "GET /containers/" + proxyID + "/json":
						inspects++
						started := base.Add(time.Duration(proxies) * time.Minute).Format(time.RFC3339Nano)
						switch mode {
						case "failed":
							w.WriteHeader(http.StatusInternalServerError)
							return
						case "canceled":
							cancelExec()
							<-r.Context().Done()
							return
						case "no start time":
							started = ""
						}
						fmt.Fprintf(w, `{"State":{"StartedAt":%q},"NetworkSettings":{"Networks":{"artex-task-11":{"IPAddress":"172.29.0.%d"}}}}`, started, proxies+1)
					case "POST /networks/egress-net/connect", "POST /containers/worker-1/start":
						w.WriteHeader(http.StatusNoContent)
					case "POST /containers/worker-1/exec":
						_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
					case "POST /exec/exec-1/start":
						w.WriteHeader(http.StatusOK)
					case "GET /exec/exec-1/json":
						_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
					default:
						if r.Method == http.MethodDelete {
							w.WriteHeader(http.StatusNoContent)
							return
						}
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(fake.Close)

				newBackend := func() *DockerBackend {
					root := t.TempDir()
					b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
					transport := b.http.Transport.(*http.Transport)
					transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
						var d net.Dialer
						return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
					}
					t.Cleanup(transport.CloseIdleConnections)
					return b
				}
				b := newBackend()
				setMode := func(m string) {
					mu.Lock()
					defer mu.Unlock()
					mode = m
				}
				exec := func(step string, wantInspects int, want ...string) int64 {
					t.Helper()
					resp, err := b.Exec(t.Context(), "11", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
					if err != nil || !slices.Equal(resp.ProxyHosts, want) {
						t.Fatalf("%s: ProxyHosts = %q, %v; want %q", step, resp.ProxyHosts, err, want)
					}
					mu.Lock()
					defer mu.Unlock()
					if inspects != wantInspects {
						t.Fatalf("%s: proxy inspects = %d, want %d", step, inspects, wantInspects)
					}
					return resp.ProxyRevision
				}

				old := exec("old proxy", 1, name, "172.29.0.2")
				if lost == "Delete" {
					if err := b.Delete(t.Context(), "11"); err != nil {
						t.Fatal(err)
					}
				} else {
					b = newBackend()
					if _, err := b.Recover(t.Context()); err != nil {
						t.Fatal(err)
					}
				}

				next := ""
				if failure == "failed, then no start time" {
					failure, next = "failed", "no start time"
				}
				setMode(failure)
				var last int64
				wantInspects := 3
				switch failure {
				case "failed":
					last = exec("first inspect failed", 2, name)
					if last <= old {
						t.Fatalf("revision %d after a failed inspect, want one past the old proxy's %d", last, old)
					}
					if again := exec("retry failed", 3, name); again != last {
						t.Fatalf("revision %d after a failed retry, want it unchanged at %d", again, last)
					}
					wantInspects = 4
				case "canceled":
					ctx, cancel := context.WithCancel(t.Context())
					mu.Lock()
					cancelExec = cancel
					mu.Unlock()
					if _, err := b.Exec(ctx, "11", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err == nil {
						t.Fatal("Exec succeeded although its request was canceled")
					}
					last = old
				case "no start time":
					last = exec("no start time", 2, name, "172.29.0.3")
					if last <= old {
						t.Fatalf("revision %d without a start time, want one past the old proxy's %d", last, old)
					}
					if again := exec("known address", 2, name, "172.29.0.3"); again != last {
						t.Fatalf("revision %d for a known address, want it unchanged at %d", again, last)
					}
					return
				}

				setMode(next)
				got := exec("next command", wantInspects, name, "172.29.0.3")
				if got <= last {
					t.Fatalf("revision %d once the address is read, want one past %d", got, last)
				}
				if again := exec("known address", wantInspects, name, "172.29.0.3"); again != got {
					t.Fatalf("revision %d for a known address, want it unchanged at %d", again, got)
				}
			})
		}
	}
}

// A Delete whose proxy removal fails leaves that proxy running for the task,
// and the next command reuses it without a restart: it must still report the
// proxy's address, or the panel would stop recognizing it.
func TestDockerBackendKeepsProxyAddrWhenDeleteCannotRemoveProxy(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})

	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "10"}
	var mu sync.Mutex
	workers := 0
	proxyCreates := 0
	proxyRunning := false

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /networks/artex-task-10":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case "GET /networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case "DELETE /containers/artex-egress-10", "DELETE /containers/artex-worker-10", "DELETE /networks/artex-task-10":
			w.WriteHeader(http.StatusNotFound)
		case "DELETE /containers/proxy-1":
			http.Error(w, "device or resource busy", http.StatusInternalServerError)
		case "DELETE /containers/worker-1", "DELETE /containers/worker-2":
			w.WriteHeader(http.StatusNoContent)
		case "POST /networks/egress-net/connect":
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/create":
			switch r.URL.Query().Get("name") {
			case "artex-egress-10":
				proxyCreates++
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
			case "artex-worker-10":
				workers++
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": fmt.Sprintf("worker-%d", workers)})
			default:
				http.NotFound(w, r)
			}
		case "POST /containers/proxy-1/start":
			if proxyRunning {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			proxyRunning = true
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/worker-1/start", "POST /containers/worker-2/start":
			w.WriteHeader(http.StatusNoContent)
		case "GET /containers/proxy-1/json":
			_, _ = w.Write([]byte(`{"State":{"StartedAt":"2026-12-21T10:00:00Z"},"NetworkSettings":{"Networks":{"artex-task-10":{"IPAddress":"172.29.0.2"}}}}`))
		case "POST /containers/worker-1/exec", "POST /containers/worker-2/exec":
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case "GET /exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)

	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)

	want := []string{"artex-egress-10", "172.29.0.2"}
	revision := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC).UnixNano()
	exec := func(step string) {
		t.Helper()
		resp, err := b.Exec(ctx, "10", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
		if err != nil || !slices.Equal(resp.ProxyHosts, want) || resp.ProxyRevision != revision {
			t.Fatalf("%s: ProxyHosts = %q revision %d, %v; want %q revision %d", step, resp.ProxyHosts, resp.ProxyRevision, err, want, revision)
		}
	}
	exec("first command")
	if err := b.Delete(ctx, "10"); err == nil {
		t.Fatal("Delete succeeded although the proxy could not be removed")
	}
	exec("command after the failed Delete")
	mu.Lock()
	defer mu.Unlock()
	if proxyCreates != 1 || workers != 2 {
		t.Fatalf("proxy creates %d, worker creates %d; want the proxy reused and one new worker", proxyCreates, workers)
	}
}
