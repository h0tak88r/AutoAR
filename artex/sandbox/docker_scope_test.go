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
	proxyInspects := 0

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
			fmt.Fprintf(w, `{"NetworkSettings":{"Networks":{"artex-task-7":{"IPAddress":%q}}}}`, proxyIP)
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

	exec := func(step string, wantIP string, wantInspects int) {
		t.Helper()
		resp, err := b.Exec(ctx, "7", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
		if err != nil {
			t.Fatalf("%s: Exec: %v", step, err)
		}
		if want := []string{"artex-egress-7", wantIP}; !slices.Equal(resp.ProxyHosts, want) {
			t.Fatalf("%s: ProxyHosts = %q, want %q", step, resp.ProxyHosts, want)
		}
		mu.Lock()
		defer mu.Unlock()
		if proxyInspects != wantInspects {
			t.Fatalf("%s: proxy inspects = %d, want %d", step, proxyInspects, wantInspects)
		}
	}

	exec("create", "172.29.0.2", 1)

	mu.Lock()
	proxyStart = http.StatusNotModified
	mu.Unlock()
	exec("already running", "172.29.0.2", 1)

	mu.Lock()
	proxyStart = http.StatusNoContent
	proxyIP = "172.29.0.5"
	mu.Unlock()
	exec("restarted", "172.29.0.5", 2)
}
