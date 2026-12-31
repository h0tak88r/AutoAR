package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Extra binds must mount strictly under the dedicated read-only rootfs prefix
// (/mnt/extra), never under /workspace. Mounting under /workspace leaves every
// target in a task-writable directory that outlives the worker and is shared
// with stateful MCP containers.
func TestNormalizeExtraBindRefusesWorkspaceTargetsAndAllowsDedicatedPrefix(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	kb := filepath.Join(root, "kb")
	if err := os.Mkdir(kb, 0o755); err != nil {
		t.Fatal(err)
	}
	realKB, err := filepath.EvalSymlinks(kb)
	if err != nil {
		t.Fatal(err)
	}
	pol := testPolicy(root)

	refused := []struct {
		name   string
		target string
	}{
		{"workspace root", "/workspace"},
		{"workspace direct child", "/workspace/kb"},
		{"workspace nested child", "/workspace/refs/kb"},
		{"extra root itself", "/mnt/extra"},
		{"extra root trailing slash", "/mnt/extra/"},
		{"extra lookalike sibling", "/mnt/extra-other/kb"},
		{"extra parent traversal", "/mnt/extra/../workspace/kb"},
		{"extra internal dotdot", "/mnt/extra/a/../b"},
		{"extra dot segment", "/mnt/extra/./kb"},
		{"extra empty segment", "/mnt/extra//kb"},
		{"extra backslash", `/mnt/extra/kb\sub`},
		{"extra nul byte", "/mnt/extra/kb\x00x"},
		{"extra newline", "/mnt/extra/kb\nx"},
		{"extra tab", "/mnt/extra/kb\tx"},
		{"extra del control", "/mnt/extra/kb\x7f"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			spec, reason := normalizeExtraBind(kb+":"+tc.target, pol)
			if reason == "" || spec != "" {
				t.Fatalf("target %q: want refused, got spec %q reason %q", tc.target, spec, reason)
			}
		})
	}

	allowed := []struct {
		name   string
		target string
		want   string
	}{
		{"direct child", "/mnt/extra/kb", realKB + ":/mnt/extra/kb:ro"},
		{"trailing slash", "/mnt/extra/kb/", realKB + ":/mnt/extra/kb:ro"},
		{"nested child", "/mnt/extra/refs/kb", realKB + ":/mnt/extra/refs/kb:ro"},
		{"explicit ro", "/mnt/extra/kb:ro", realKB + ":/mnt/extra/kb:ro"},
	}
	for _, tc := range allowed {
		t.Run(tc.name, func(t *testing.T) {
			spec, reason := normalizeExtraBind(kb+":"+tc.target, pol)
			if reason != "" || spec != tc.want {
				t.Fatalf("target %q: got spec %q reason %q, want %q", tc.target, spec, reason, tc.want)
			}
		})
	}
}

// Overlapping container targets under /mnt/extra must be rejected: an earlier
// read-only bind directory may legally contain internal symlinks, so mounting a
// later bind inside it would let the daemon follow those symlinks. Siblings and
// prefix-similar names must still be allowed.
func TestFilterExtraBindsRejectsOverlappingContainerTargets(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	a := filepath.Join(root, "a")
	b := filepath.Join(root, "b")
	for _, d := range []string{a, b} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	realA, err := filepath.EvalSymlinks(a)
	if err != nil {
		t.Fatal(err)
	}
	realB, err := filepath.EvalSymlinks(b)
	if err != nil {
		t.Fatal(err)
	}
	pol := testPolicy(root)

	t.Run("child under earlier target dropped", func(t *testing.T) {
		raw := a + ":/mnt/extra/kb, " + b + ":/mnt/extra/kb/sub"
		got := filterExtraBinds(splitBindEntries(raw), pol)
		want := []string{realA + ":/mnt/extra/kb:ro"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("parent over earlier target dropped", func(t *testing.T) {
		raw := a + ":/mnt/extra/kb/sub, " + b + ":/mnt/extra/kb"
		got := filterExtraBinds(splitBindEntries(raw), pol)
		want := []string{realA + ":/mnt/extra/kb/sub:ro"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("siblings and prefix-similar names allowed", func(t *testing.T) {
		raw := a + ":/mnt/extra/kb, " + b + ":/mnt/extra/kb2"
		got := filterExtraBinds(splitBindEntries(raw), pol)
		want := []string{realA + ":/mnt/extra/kb:ro", realB + ":/mnt/extra/kb2:ro"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("nested siblings under shared immutable dir allowed", func(t *testing.T) {
		raw := a + ":/mnt/extra/refs/one, " + b + ":/mnt/extra/refs/two"
		got := filterExtraBinds(splitBindEntries(raw), pol)
		want := []string{realA + ":/mnt/extra/refs/one:ro", realB + ":/mnt/extra/refs/two:ro"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})
}

// Stopped-worker in-place restart (ensureWorkerStarted -> startContainer):
// even when a symlink is planted in /workspace pointing at /usr/local/bin and
// the stopped worker is started in place without recreating the container,
// extra binds cannot be redirected because /workspace targets are refused and
// every extra bind lives under the root-owned read-only /mnt/extra prefix.
func TestEnsureTaskStoppedWorkerRestartCannotRedirectExtraBindViaWorkspaceSymlink(t *testing.T) {
	wsRoot, auditRoot, kbRoot, kb, realKB := extraBindsTestDirs(t)
	t.Setenv(EnvWorkerExtraBindRoots, kbRoot)
	// Supply both a disallowed /workspace target and an allowed /mnt/extra target.
	t.Setenv(EnvWorkerExtraBinds, kb+":/workspace/kb,"+kb+":/mnt/extra/kb")

	var mu sync.Mutex
	var workerBinds []string
	var workerCreates atomic.Int32
	var workerStarts atomic.Int32

	createdNets := map[string]map[string]any{}
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: wsRoot,
		AuditRoot:     auditRoot,
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Mounts": []mountPair{{Type: "bind", Source: kbRoot, Destination: kbRoot}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/networks":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"Name":   DefaultEgressNet,
				"Driver": "bridge",
				"IPAM":   map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/16", "Gateway": "172.30.0.1"}}},
			}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/"):
			name := strings.TrimPrefix(r.URL.Path, "/networks/")
			mu.Lock()
			spec, ok := createdNets[name]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(spec)
		case r.Method == http.MethodPost && r.URL.Path == "/networks/create":
			var spec map[string]any
			_ = json.NewDecoder(r.Body).Decode(&spec)
			if name, _ := spec["Name"].(string); name != "" {
				mu.Lock()
				createdNets[name] = spec
				mu.Unlock()
			}
			_, _ = w.Write([]byte("{}"))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			name := r.URL.Query().Get("name")
			if strings.HasPrefix(name, "artex-worker-") {
				var spec struct {
					HostConfig struct {
						Binds          []string
						ReadonlyRootfs bool
					}
				}
				_ = json.NewDecoder(r.Body).Decode(&spec)
				if !spec.HostConfig.ReadonlyRootfs {
					t.Errorf("worker container must have ReadonlyRootfs=true")
				}
				mu.Lock()
				workerBinds = spec.HostConfig.Binds
				mu.Unlock()
				workerCreates.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
		case r.Method == http.MethodPost && r.URL.Path == "/containers/worker-1/start":
			workerStarts.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))

	ctx := context.Background()
	if _, err := b.ensureTask(ctx, "t1", nil, nil, nil); err != nil {
		t.Fatalf("first ensureTask: %v", err)
	}

	workspace := filepath.Join(wsRoot, "t1") + ":/workspace:rw"
	wantBinds := []string{workspace, realKB + ":/mnt/extra/kb:ro"}
	mu.Lock()
	gotBinds := append([]string(nil), workerBinds...)
	mu.Unlock()
	if !reflect.DeepEqual(gotBinds, wantBinds) {
		t.Fatalf("worker Binds = %#v, want %#v", gotBinds, wantBinds)
	}

	// Simulate the worker stopping and a symlink being left in /workspace
	// pointing at /usr/local/bin before ensureTask restarts the worker in place.
	if err := os.Symlink("/usr/local/bin", filepath.Join(wsRoot, "t1", "kb")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ensureTask(ctx, "t1", nil, nil, nil); err != nil {
		t.Fatalf("second ensureTask (stopped-worker restart): %v", err)
	}
	if workerCreates.Load() != 1 {
		t.Fatalf("workerCreates = %d, want 1 (in-place restart via ensureWorkerStarted)", workerCreates.Load())
	}
	if workerStarts.Load() != 2 {
		t.Fatalf("workerStarts = %d, want 2 (initial start + in-place restart)", workerStarts.Load())
	}
	// None of the container's extra binds target /workspace, so the symlink in
	// /workspace cannot redirect any bind mount on restart.
	for _, bind := range gotBinds[1:] {
		target := strings.Split(strings.TrimSuffix(bind, ":ro"), ":")[1]
		if !strings.HasPrefix(target, "/mnt/extra/") {
			t.Fatalf("extra bind %q targets %q outside /mnt/extra/", bind, target)
		}
	}
}

// Concurrent MCP container writing/symlinking in /workspace:rw cannot race
// worker creation or redirect an extra bind onto /usr/local/bin because extra
// binds never target /workspace and MCP containers only mount /workspace:rw.
func TestEnsureTaskConcurrentMCPWorkspaceSymlinkCannotRedirectExtraBind(t *testing.T) {
	wsRoot, auditRoot, kbRoot, kb, realKB := extraBindsTestDirs(t)
	t.Setenv(EnvWorkerExtraBindRoots, kbRoot)
	t.Setenv(EnvWorkerExtraBinds, kb+":/workspace/kb,"+kb+":/mnt/extra/kb")

	var mu sync.Mutex
	var createdWorkerBinds [][]string
	var mcpBinds []string
	var mcpLabels map[string]string
	var mcpReadonlyRootfs bool

	createdNets := map[string]map[string]any{}
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: wsRoot,
		AuditRoot:     auditRoot,
		MCPProfiles: map[string]MCPProfile{
			"tools": {Image: "mcp-tools:local", Command: "/usr/bin/mcp", MemoryMiB: 256},
		},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/containers/"+budgetID+"/json":
			mu.Lock()
			defer mu.Unlock()
			writeMCPInspect(w, budgetID, mcpLabels, 268435456)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Mounts": []mountPair{{Type: "bind", Source: kbRoot, Destination: kbRoot}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/networks":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"Name":   DefaultEgressNet,
				"Driver": "bridge",
				"IPAM":   map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/16", "Gateway": "172.30.0.1"}}},
			}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/"):
			name := strings.TrimPrefix(r.URL.Path, "/networks/")
			mu.Lock()
			spec, ok := createdNets[name]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(spec)
		case r.Method == http.MethodPost && r.URL.Path == "/networks/create":
			var spec map[string]any
			_ = json.NewDecoder(r.Body).Decode(&spec)
			if name, _ := spec["Name"].(string); name != "" {
				mu.Lock()
				createdNets[name] = spec
				mu.Unlock()
			}
			_, _ = w.Write([]byte("{}"))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			name := r.URL.Query().Get("name")
			var spec struct {
				Labels     map[string]string
				HostConfig struct {
					Binds          []string
					ReadonlyRootfs bool
				}
			}
			_ = json.NewDecoder(r.Body).Decode(&spec)
			mu.Lock()
			switch {
			case strings.HasPrefix(name, "artex-worker-"):
				createdWorkerBinds = append(createdWorkerBinds, spec.HostConfig.Binds)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
			case strings.HasPrefix(name, "artex-mcp-"):
				mcpLabels = spec.Labels
				mcpBinds = spec.HostConfig.Binds
				mcpReadonlyRootfs = spec.HostConfig.ReadonlyRootfs
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": budgetID})
			default:
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))

	ctx := context.Background()
	taskDir := filepath.Join(wsRoot, "t1")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate an active MCP container continuously mutating symlinks in
	// /workspace while the worker is created and recreated.
	stopRacer := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		linkPath := filepath.Join(taskDir, "kb")
		for {
			select {
			case <-stopRacer:
				return
			default:
				_ = os.Remove(linkPath)
				_ = os.Symlink("/usr/local/bin", linkPath)
			}
		}
	}()

	tc, err := b.ensureTask(ctx, "t1", nil, nil, nil)
	if err != nil {
		close(stopRacer)
		wg.Wait()
		t.Fatalf("first ensureTask: %v", err)
	}

	// Start the MCP container for the same task and verify its binds stay
	// confined to /workspace:rw with a read-only rootfs.
	tc.cleanupMu.Lock()
	tc.mcps = map[string]*mcpContainer{"tools": {}}
	admitted := tc.admissionSnapshot()
	tc.cleanupMu.Unlock()
	if _, err := b.ensureMCP(ctx, tc, "tools", tc.mcps["tools"], b.cfg.MCPProfiles["tools"], admitted); err != nil {
		close(stopRacer)
		wg.Wait()
		t.Fatalf("ensureMCP: %v", err)
	}

	// Force worker recreation while the concurrent /workspace symlink writer runs.
	tc.cleanupMu.Lock()
	tc.workerID = ""
	tc.cleanupMu.Unlock()
	if _, err := b.ensureTask(ctx, "t1", nil, nil, nil); err != nil {
		close(stopRacer)
		wg.Wait()
		t.Fatalf("second ensureTask: %v", err)
	}

	close(stopRacer)
	wg.Wait()

	workspace := taskDir + ":/workspace:rw"
	wantWorker := []string{workspace, realKB + ":/mnt/extra/kb:ro"}
	mu.Lock()
	defer mu.Unlock()
	if len(createdWorkerBinds) != 2 {
		t.Fatalf("createdWorkerBinds count = %d, want 2", len(createdWorkerBinds))
	}
	for i, binds := range createdWorkerBinds {
		if !reflect.DeepEqual(binds, wantWorker) {
			t.Fatalf("worker create #%d Binds = %#v, want %#v", i+1, binds, wantWorker)
		}
	}
	if !mcpReadonlyRootfs {
		t.Fatalf("MCP container must run with ReadonlyRootfs=true")
	}
	if wantMCP := []string{workspace}; !reflect.DeepEqual(mcpBinds, wantMCP) {
		t.Fatalf("MCP container Binds = %#v, want %#v", mcpBinds, wantMCP)
	}
}
