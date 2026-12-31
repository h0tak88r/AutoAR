package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// newExtraBindsBackend starts a fake Docker Engine on a unix socket serving f and
// returns a DockerBackend wired to it with the given cfg. It mirrors
// newFakeDockerBackend but lets the test control WorkspaceRoot/AuditRoot/KeysRoot.
func newExtraBindsBackend(t *testing.T, cfg DockerConfig, f http.Handler) *DockerBackend {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	cfg.SocketPath = sock
	return NewDockerBackend(cfg)
}

// selfMountsHandlerFunc answers the runner's self-inspect (GET /containers/<id>/json)
// with the given mounts and 404s everything else. That is all selfMounts (and the
// resolveHost*Root / buildExtraBindPolicy helpers) ever call.
func selfMountsHandlerFunc(mounts []mountPair) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json") {
			_ = json.NewEncoder(w).Encode(map[string]any{"Mounts": mounts})
			return
		}
		http.NotFound(w, r)
	}
}

func pathInSlice(roots []string, p string) bool {
	for _, r := range roots {
		if r == p {
			return true
		}
	}
	return false
}

func TestResolveHostKeysRootDerivesFromWorkspace(t *testing.T) {
	// No key dir mounted into the runner. The host key path is derived from the
	// discovered host workspace root by the in-container offset /app/data/tasks ->
	// /app/keys, i.e. the keys/ sibling of the install dir.
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: "/app/data/tasks",
		AuditRoot:     "/app/data/egress-audit",
		KeysRoot:      "/app/keys",
	}, selfMountsHandlerFunc([]mountPair{
		{Type: "bind", Source: "/opt/artex/data/tasks", Destination: "/app/data/tasks"},
	}))
	if got := b.resolveHostKeysRoot(context.Background()); got != "/opt/artex/keys" {
		t.Fatalf("derived host keys root = %q, want /opt/artex/keys", got)
	}
}

func TestResolveHostKeysRootExplicitOverride(t *testing.T) {
	// An absolute ARTEX_HOST_KEYS_ROOT (surfaced as cfg.HostKeysRoot) wins without
	// any Docker call.
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: "/app/data/tasks",
		AuditRoot:     "/app/data/egress-audit",
		KeysRoot:      "/app/keys",
		HostKeysRoot:  "/custom/keys",
	}, selfMountsHandlerFunc(nil))
	if got := b.resolveHostKeysRoot(context.Background()); got != "/custom/keys" {
		t.Fatalf("override host keys root = %q, want /custom/keys", got)
	}
}

func TestResolveHostKeysRootUnknown(t *testing.T) {
	// Nothing to go on (no key mount, no discoverable host workspace root): the
	// derivation must not invent an in-container path, so it returns "".
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: "/app/data/tasks",
		AuditRoot:     "/app/data/egress-audit",
		KeysRoot:      "/app/keys",
	}, selfMountsHandlerFunc(nil))
	if got := b.resolveHostKeysRoot(context.Background()); got != "" {
		t.Fatalf("host keys root = %q, want empty when nothing locates it", got)
	}
}

func TestResolveHostKeysRootLegacyMount(t *testing.T) {
	// If an operator still identity-mounts the key dir (legacy), its host Source is
	// used directly, before the workspace-offset derivation is even considered.
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: "/app/data/tasks",
		AuditRoot:     "/app/data/egress-audit",
		KeysRoot:      "/app/keys",
	}, selfMountsHandlerFunc([]mountPair{
		{Type: "bind", Source: "/host/keys", Destination: "/app/keys"},
	}))
	if got := b.resolveHostKeysRoot(context.Background()); got != "/host/keys" {
		t.Fatalf("legacy keys mount: host keys root = %q, want /host/keys", got)
	}
}

func TestBuildExtraBindPolicyIdentityAndRefused(t *testing.T) {
	t.Setenv(EnvWorkerExtraBindRoots, "/srv/kb,/data/vol,/srv/notmounted")
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: "/app/data/tasks",
		AuditRoot:     "/app/data/egress-audit",
		KeysRoot:      "/app/keys",
	}, selfMountsHandlerFunc([]mountPair{
		{Type: "bind", Source: "/opt/artex/data/tasks", Destination: "/app/data/tasks"},
		{Type: "bind", Source: "/srv/kb", Destination: "/srv/kb"},                             // identity bind => allowed
		{Type: "volume", Source: "/var/lib/docker/volumes/x/_data", Destination: "/data/vol"}, // not a bind => ignored
		// /srv/notmounted has no mount at all => refused
	}))

	p := b.buildExtraBindPolicy(context.Background())

	if _, ok := p.allowRootsInRunner["/srv/kb"]; !ok {
		t.Fatalf("allowRootsInRunner must contain the identity-mounted /srv/kb: %v", p.allowRootsInRunner)
	}
	if _, ok := p.allowRootsInRunner["/data/vol"]; ok {
		t.Fatalf("a volume (non-bind) mount must not count as identity-mounted: %v", p.allowRootsInRunner)
	}
	if _, ok := p.allowRootsInRunner["/srv/notmounted"]; ok {
		t.Fatalf("an un-mounted allowlisted root must be refused, not in allowRootsInRunner")
	}
	// ARTEX's own dirs are refused, including the keys dir derived from the workspace.
	if !pathInSlice(p.refusedHostRoots, "/opt/artex/data/tasks") {
		t.Fatalf("refusedHostRoots missing the host workspace root: %v", p.refusedHostRoots)
	}
	if !pathInSlice(p.refusedHostRoots, "/opt/artex/keys") {
		t.Fatalf("refusedHostRoots missing the derived keys dir /opt/artex/keys: %v", p.refusedHostRoots)
	}
}

func TestBuildExtraBindPolicyRefusesSymlinkResolvedArtexDir(t *testing.T) {
	// When an ARTEX dir's host path is itself a symlink, refusedHostRoots must carry
	// BOTH the lexical form and its EvalSymlinks-resolved target, so a resolved
	// extra-bind source cannot slip past by reaching the dir through the symlink.
	base := t.TempDir()
	realWS := filepath.Join(base, "real-ws")
	if err := os.MkdirAll(realWS, 0o755); err != nil {
		t.Fatal(err)
	}
	symWS := filepath.Join(base, "link-ws")
	if err := os.Symlink(realWS, symWS); err != nil {
		t.Fatal(err)
	}
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: "/app/data/tasks",
		AuditRoot:     "/app/data/egress-audit",
		KeysRoot:      "/app/keys",
	}, selfMountsHandlerFunc([]mountPair{
		{Type: "bind", Source: symWS, Destination: "/app/data/tasks"},
	}))

	p := b.buildExtraBindPolicy(context.Background())
	if !pathInSlice(p.refusedHostRoots, symWS) {
		t.Fatalf("refusedHostRoots missing the lexical workspace root %q: %v", symWS, p.refusedHostRoots)
	}
	if !pathInSlice(p.refusedHostRoots, realWS) {
		t.Fatalf("refusedHostRoots missing the symlink-resolved workspace root %q: %v", realWS, p.refusedHostRoots)
	}
}

// extraBindsTestDirs lays out a base temp dir so the runner's own dirs
// (<base>/run/tasks, <base>/run/audit) and their refused parent <base>/run never
// contain the KB root (<base>/kb), which a shared parent would otherwise refuse.
func extraBindsTestDirs(t *testing.T) (wsRoot, auditRoot, kbRoot, kb, realKB string) {
	t.Helper()
	base := t.TempDir()
	skipIfUnderRefused(t, base)
	wsRoot = filepath.Join(base, "run", "tasks")
	auditRoot = filepath.Join(base, "run", "audit")
	kbRoot = filepath.Join(base, "kb")
	kb = filepath.Join(kbRoot, "docs")
	if err := os.MkdirAll(kb, 0o755); err != nil {
		t.Fatal(err)
	}
	var err error
	if realKB, err = filepath.EvalSymlinks(kb); err != nil {
		t.Fatal(err)
	}
	return wsRoot, auditRoot, kbRoot, kb, realKB
}

func TestWorkerExtraBindsAppendsResolvedReadOnly(t *testing.T) {
	wsRoot, auditRoot, kbRoot, kb, realKB := extraBindsTestDirs(t)
	t.Setenv(EnvWorkerExtraBindRoots, kbRoot)
	t.Setenv(EnvWorkerExtraBinds, kb+":/mnt/extra/kb")

	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: wsRoot,
		AuditRoot:     auditRoot,
	}, selfMountsHandlerFunc([]mountPair{
		{Type: "bind", Source: kbRoot, Destination: kbRoot}, // identity-mounted allow root
	}))

	got := b.workerExtraBinds(context.Background())
	want := []string{realKB + ":/mnt/extra/kb:ro"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("workerExtraBinds = %#v, want %#v", got, want)
	}
}

func TestWorkerExtraBindsDropsWritable(t *testing.T) {
	// A :rw entry is shared across every task worker, so it is refused end-to-end
	// through workerExtraBinds even when its root is allowlisted and identity-mounted.
	wsRoot, auditRoot, kbRoot, kb, _ := extraBindsTestDirs(t)
	t.Setenv(EnvWorkerExtraBindRoots, kbRoot)
	t.Setenv(EnvWorkerExtraBinds, kb+":/mnt/extra/kb:rw")

	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: wsRoot,
		AuditRoot:     auditRoot,
	}, selfMountsHandlerFunc([]mountPair{
		{Type: "bind", Source: kbRoot, Destination: kbRoot},
	}))

	if got := b.workerExtraBinds(context.Background()); got != nil {
		t.Fatalf("a :rw extra bind must be dropped, got %#v", got)
	}
}

func TestWorkerExtraBindsUnsetIsNil(t *testing.T) {
	// Unset (or empty) => nil, returned BEFORE any Docker call: the fake Engine fails
	// the test if it is ever reached.
	t.Setenv(EnvWorkerExtraBinds, "")
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: "/app/data/tasks",
		AuditRoot:     "/app/data/egress-audit",
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected Docker call %s %s for empty %s", r.Method, r.URL.Path, EnvWorkerExtraBinds)
		http.NotFound(w, r)
	}))
	if got := b.workerExtraBinds(context.Background()); got != nil {
		t.Fatalf("empty %s must yield nil, got %#v", EnvWorkerExtraBinds, got)
	}
}

// ensureTaskBindsHandler fakes the Engine calls ensureTask makes for a fresh task
// and records the worker container's HostConfig.Binds. The GET /networks case
// feeds proxyNeverList (which lists networks to build the proxy's
// ARTEX_NEVER_CIDRS); the egress net must resolve with a subnet or ensureTask
// aborts before the worker is created.
func ensureTaskBindsHandler(mounts []mountPair, workerBinds *[]string) http.HandlerFunc {
	var netMu sync.Mutex
	createdNets := map[string]map[string]any{}
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Mounts": mounts})
		case r.Method == http.MethodGet && r.URL.Path == "/networks":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"Name":   DefaultEgressNet,
				"Driver": "bridge",
				"IPAM":   map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/16", "Gateway": "172.30.0.1"}}},
			}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/"):
			name := strings.TrimPrefix(r.URL.Path, "/networks/")
			netMu.Lock()
			spec, ok := createdNets[name]
			netMu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound) // force ensureNetwork to create
				return
			}
			_ = json.NewEncoder(w).Encode(spec)
		case r.Method == http.MethodPost && r.URL.Path == "/networks/create":
			var spec map[string]any
			_ = json.NewDecoder(r.Body).Decode(&spec)
			if name, _ := spec["Name"].(string); name != "" {
				netMu.Lock()
				createdNets[name] = spec
				netMu.Unlock()
			}
			_, _ = w.Write([]byte("{}"))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
			w.WriteHeader(http.StatusNotFound) // nothing to remove
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			name := r.URL.Query().Get("name")
			if strings.HasPrefix(name, "artex-worker-") {
				var spec struct {
					HostConfig struct{ Binds []string }
				}
				_ = json.NewDecoder(r.Body).Decode(&spec)
				*workerBinds = spec.HostConfig.Binds
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}
}

func TestEnsureTaskWorkerBindsDefault(t *testing.T) {
	// Feature off: the worker gets exactly the one per-task workspace bind, unchanged
	// from the pre-feature form.
	wsRoot, auditRoot, _, _, _ := extraBindsTestDirs(t)
	var workerBinds []string
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: wsRoot,
		AuditRoot:     auditRoot,
	}, ensureTaskBindsHandler(nil, &workerBinds))

	if _, err := b.ensureTask(context.Background(), "t1", nil, nil, nil); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	want := []string{filepath.Join(wsRoot, "t1") + ":/workspace:rw"}
	if !reflect.DeepEqual(workerBinds, want) {
		t.Fatalf("worker Binds = %#v, want %#v", workerBinds, want)
	}
}

func TestEnsureTaskAppendsExtraBinds(t *testing.T) {
	// Feature on: the worker gets the per-task workspace bind plus the resolved,
	// read-only extra bind, in that order.
	wsRoot, auditRoot, kbRoot, kb, realKB := extraBindsTestDirs(t)
	t.Setenv(EnvWorkerExtraBindRoots, kbRoot)
	t.Setenv(EnvWorkerExtraBinds, kb+":/mnt/extra/kb")

	var workerBinds []string
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: wsRoot,
		AuditRoot:     auditRoot,
	}, ensureTaskBindsHandler([]mountPair{
		{Type: "bind", Source: kbRoot, Destination: kbRoot},
	}, &workerBinds))

	if _, err := b.ensureTask(context.Background(), "t1", nil, nil, nil); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	want := []string{
		filepath.Join(wsRoot, "t1") + ":/workspace:rw",
		realKB + ":/mnt/extra/kb:ro",
	}
	if !reflect.DeepEqual(workerBinds, want) {
		t.Fatalf("worker Binds = %#v, want %#v", workerBinds, want)
	}
}
