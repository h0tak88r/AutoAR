package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// resolverDocker is a Docker API fake for task "r1" with ARTEX_TASK_DNS set.
// It serves /info with the configured runtime and records the binds and DNS
// settings of each egress proxy it creates.
type resolverDocker struct {
	mu             sync.Mutex
	defaultRuntime string
	runtimePath    string
	binds          [][]string
	dns            [][]string
}

func newResolverBackend(t *testing.T, defaultRuntime, runtimePath string) (*DockerBackend, *resolverDocker) {
	t.Helper()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		WorkspaceRoot:   filepath.Join(root, "tasks"),
		AuditRoot:       filepath.Join(root, "audit"),
		TaskDNS:         []string{"192.0.2.53", "192.0.2.54"},
		CaptureUpstream: "artex:8788",
	})
	f := &resolverDocker{
		defaultRuntime: defaultRuntime,
		runtimePath:    runtimePath,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /info":
			runtimes := map[string]map[string]string{}
			if f.defaultRuntime != "" {
				runtimes[f.defaultRuntime] = map[string]string{"path": f.runtimePath}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"DefaultRuntime": f.defaultRuntime,
				"Runtimes":       runtimes,
			})
		case "GET /networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]}},
 {"Name":"capture-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.19.0.0/16","Gateway":"172.19.0.1"}]}},
 {"Name":"artex-task-r1","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.25.0.0/16","Gateway":"172.25.0.1"}]}}]`))
		case "GET /networks/artex-task-r1":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true,
				"Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "r1"}})
		case "GET /networks/capture-net":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": map[string]string{}})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte(`{}`))
		case "POST /containers/create":
			name := r.URL.Query().Get("name")
			if name == "artex-egress-r1" {
				var spec struct {
					HostConfig struct {
						Binds []string
						Dns   []string
					}
				}
				_ = json.NewDecoder(r.Body).Decode(&spec)
				f.binds = append(f.binds, spec.HostConfig.Binds)
				f.dns = append(f.dns, spec.HostConfig.Dns)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": strings.TrimPrefix(name, "artex-")})
		case "POST /containers/worker-r1/exec":
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case "GET /exec/exec-1/json":
			_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
		default: // starts, network connects, removals
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	tr := b.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	t.Cleanup(tr.CloseIdleConnections)
	return b, f
}

// lastProxyBinds returns the bind list of the last created egress proxy.
func (f *resolverDocker) lastProxyBinds(t *testing.T) []string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.binds) == 0 {
		t.Fatal("no egress proxy was created")
	}
	return f.binds[len(f.binds)-1]
}

// lastProxyDNS returns HostConfig.Dns of the last created egress proxy.
func (f *resolverDocker) lastProxyDNS(t *testing.T) []string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.dns) == 0 {
		t.Fatal("no egress proxy was created")
	}
	return f.dns[len(f.dns)-1]
}

// resolverBindSource returns the host path the last proxy binds on
// /etc/resolv.conf.
func (f *resolverDocker) resolverBindSource(t *testing.T) string {
	t.Helper()
	binds := f.lastProxyBinds(t)
	for _, bind := range binds {
		if src, ok := strings.CutSuffix(bind, ":/etc/resolv.conf:ro"); ok {
			return src
		}
	}
	t.Fatalf("the proxy binds no resolver file: %q", binds)
	return ""
}

// The task's proxy runs as 10001 with the task's audit directory mounted
// read-write, and that directory is its own. The runner (root) used to write
// the resolver file there by name and bind it by path: with a link planted at
// that name, the runner wrote through it, and Docker would bind whatever the
// link named. Under gVisor, the file now lives where no task's proxy can write.
func TestEnsureTaskResolverFileIsOutOfTheProxysReach(t *testing.T) {
	b, f := newResolverBackend(t, "runsc", "/usr/bin/runsc")
	auditDir := b.localAuditDir("r1")
	if err := os.MkdirAll(auditDir, 0o775); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "host-file")
	if err := os.WriteFile(victim, []byte("host content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// What a proxy can do in its own audit directory.
	if err := os.Symlink(victim, filepath.Join(auditDir, "resolv.conf")); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}

	if _, err := b.Exec(context.Background(), "r1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "host content\n" {
		t.Fatalf("the runner wrote through the link: the linked file now holds %q (%v)", got, err)
	}
	src := f.resolverBindSource(t)
	if rel, err := filepath.Rel(auditDir, src); err != nil || !strings.HasPrefix(rel, "..") {
		t.Fatalf("the resolver file %s is bound from the task's audit directory %s, which its proxy writes", src, auditDir)
	}
	fi, err := os.Lstat(src)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the bound resolver file %s is not a regular file: %v %v", src, fi, err)
	}
	want := "nameserver 192.0.2.53\nnameserver 192.0.2.54\noptions edns0\n"
	if got, _ := os.ReadFile(src); string(got) != want {
		t.Fatalf("resolver file = %q, want %q", got, want)
	}
	if fi.Mode().Perm()&0o004 == 0 {
		t.Fatalf("the proxy (10001) cannot read the resolver file: mode %v", fi.Mode())
	}
}

// On standard Docker (runc), HostConfig.Dns already configures the upstream
// servers behind Docker's embedded resolver (127.0.0.11). Over-mounting
// /etc/resolv.conf suppresses 127.0.0.11 and breaks Docker DNS resolution of
// capture-net service names such as artex:8788.
func TestEnsureTaskStandardRuntimeKeepsEmbeddedDNS(t *testing.T) {
	b, f := newResolverBackend(t, "runc", "runc")
	if _, err := b.Exec(context.Background(), "r1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	dns := f.lastProxyDNS(t)
	if len(dns) != 2 || dns[0] != "192.0.2.53" || dns[1] != "192.0.2.54" {
		t.Fatalf("HostConfig.Dns = %v, want [192.0.2.53 192.0.2.54]", dns)
	}
	for _, bind := range f.lastProxyBinds(t) {
		if strings.Contains(bind, ":/etc/resolv.conf") {
			t.Fatalf("standard runtime must not over-mount /etc/resolv.conf (suppresses 127.0.0.11): %q", bind)
		}
	}
	if _, err := os.Lstat(filepath.Join(b.cfg.AuditRoot, resolverDirName, resolverFileName)); !os.IsNotExist(err) {
		t.Fatalf("standard runtime should not create %s: err=%v", resolverFileName, err)
	}
}

// A gVisor runtime configured under a custom name is still detected via its
// binary path in Docker /info and receives the safe resolver bind mount.
func TestEnsureTaskGVisorRuntimeAliasByPathMountsResolverFile(t *testing.T) {
	b, f := newResolverBackend(t, "sandbox", "/usr/local/bin/runsc")
	if _, err := b.Exec(context.Background(), "r1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	src := f.resolverBindSource(t)
	want := filepath.Join(b.cfg.AuditRoot, resolverDirName, resolverFileName)
	if src != want {
		t.Fatalf("resolver bind source = %q, want %q", src, want)
	}
}
