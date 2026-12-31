package sandbox

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKubeWorkerMemoryProfiles(t *testing.T) {
	t.Setenv("ARTEX_KUBE_WORKER_MEMORY_LIMIT", "3Gi")
	t.Setenv("ARTEX_KUBE_WORKER_HEAVY_MEMORY_REQUEST_MIB", "")
	t.Setenv("ARTEX_WORKER_HEAVY_MEMORY_MIB", "6144")
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	f, api := newFakeKubeAPI(t)
	newBackend := func() *KubernetesBackend {
		return newTestKubeBackend(t, f, api, func(c *KubeConfig) {
			c.WorkerMemoryLimit, c.WorkerHeavyMemoryMiB = cfg.WorkerMemoryLimit, cfg.WorkerHeavyMemoryMiB
			c.WorkerHeavyMemoryRequestMiB = cfg.WorkerHeavyMemoryRequestMiB
		})
	}
	b := newBackend()
	rs, err := NewRunnerServer("fixture", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	client := NewClient(srv.URL, "fixture")
	ctx := t.Context()
	h, err := client.Health(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p := h.WorkerMemoryProfiles; p == nil || !p.HeavyEnabled || p.StandardMiB != 3072 || p.HeavyMiB != 6144 {
		t.Errorf("runner profiles = %+v", p)
	}
	req := execReq("true")
	req.WorkerMemoryProfile = " HEAVY "
	if _, err := client.Exec(ctx, "large", req); err != nil {
		t.Fatal(err)
	}
	check := func(b *KubernetesBackend, id, request, limit string, label any) string {
		t.Helper()
		name := b.getTask(id).workerPod
		p := f.pod(name)
		r := dig(p, "spec", "containers", 0, "resources")
		if dig(r, "requests", "memory") != request || dig(r, "limits", "memory") != limit ||
			dig(p, "metadata", "labels", "artex.worker_memory_profile") != label {
			t.Fatalf("%s resources %v, labels %v", id, r, dig(p, "metadata", "labels"))
		}
		return name
	}
	first := check(b, "large", "128Mi", "6144Mi", "heavy")
	if _, err := client.Exec(ctx, "small", execReq("true")); err != nil {
		t.Fatal(err)
	}
	legacy := check(b, "small", "128Mi", "3Gi", nil)

	b = newBackend()
	if _, err := b.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ id, profile string }{{"small", "heavy"}, {"large", "standard"}} {
		conflict := execReq("true")
		conflict.WorkerMemoryProfile = WorkerMemoryProfile(tc.profile)
		before := len(f.opsSnapshot())
		if _, err := b.Exec(ctx, tc.id, conflict); !errors.Is(err, ErrBadRequest) || len(f.opsSnapshot()) != before {
			t.Fatalf("profile conflict on %s changed the sandbox or returned %v", tc.id, err)
		}
	}
	if _, err := b.Exec(ctx, "small", execReq("true")); err != nil || b.getTask("small").workerPod != legacy {
		t.Fatalf("legacy worker not reused: %v", err)
	}
	if _, err := b.Exec(ctx, "large", req); err != nil || b.getTask("large").workerPod != first {
		t.Fatalf("heavy worker not reused: %v", err)
	}
	// The API server can return a canonical unit instead of the one we sent.
	f.mu.Lock()
	limits := dig(f.objs["pods"][first], "spec", "containers", 0, "resources", "limits").(map[string]any)
	limits["memory"] = "6Gi"
	f.mu.Unlock()
	cfg.WorkerHeavyMemoryMiB, cfg.WorkerHeavyMemoryRequestMiB = 8192, 768
	b = newBackend()
	if _, err := b.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Exec(ctx, "large", req); err != nil || b.getTask("large").workerPod != first {
		t.Fatalf("changed config replaced an existing worker: %v", err)
	}
	req.ScopeDomains = []string{"example.org"}
	if _, err := b.Exec(ctx, "large", req); err != nil {
		t.Fatal(err)
	}
	next := check(b, "large", "768Mi", "8192Mi", "heavy")
	if next == first {
		t.Fatal("scope change did not replace worker")
	}
	f.mu.Lock()
	dig(f.objs["pods"][next], "spec", "containers", 0, "resources", "limits").(map[string]any)["memory"] = "3Gi"
	f.mu.Unlock()
	if _, err := b.Exec(ctx, "large", req); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("changed limit on live heavy worker: %v", err)
	}
	f.mu.Lock()
	dig(f.objs["pods"][next], "spec", "containers", 0, "resources", "limits").(map[string]any)["memory"] = "512Mi"
	f.mu.Unlock()
	b = newBackend()
	if _, err := b.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Exec(ctx, "large", req); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("recovered heavy request exceeds limit: %v", err)
	}
}

func TestKubeWorkerMemoryMismatchBeforeCapture(t *testing.T) {
	f, api := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, api, func(c *KubeConfig) {
		c.CaptureUpstream = "proxy:8788"
		c.CapturePodLabels = map[string]string{"app": "capture"}
	})
	if _, err := b.Exec(t.Context(), "task", execReq("true")); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	p := f.objs["pods"][b.getTask("task").workerPod]
	dig(p, "metadata", "labels").(map[string]any)["artex.worker_memory_profile"] = "unknown"
	f.mu.Unlock()
	req := execReq("true")
	ca, _ := testCert(t, true)
	req.Capture = &ExecCapture{CACertPEM: ca, Token: "chart-token-1"}
	if _, err := b.Exec(t.Context(), "task", req); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("unknown profile: %v", err)
	}
	if _, err := os.Stat(filepath.Join(b.localCaptureDir("task"), "ca.pem")); !os.IsNotExist(err) {
		t.Fatalf("unexpected CA after conflict: %v", err)
	}
}

func TestKubeWorkerMemoryStopAfterRecovery(t *testing.T) {
	f, api := newFakeKubeAPI(t)
	backend := func() *KubernetesBackend {
		return newTestKubeBackend(t, f, api, func(c *KubeConfig) { c.WorkerHeavyMemoryMiB = 6144 })
	}
	b := backend()
	req := execReq("true")
	req.WorkerMemoryProfile = "heavy"
	ctx := t.Context()
	if _, err := b.Exec(ctx, "large", req); err != nil {
		t.Fatal(err)
	}
	worker := b.getTask("large").workerPod
	f.mu.Lock()
	f.objs["pods"][worker]["metadata"].(map[string]any)["deletionTimestamp"] = "2026-01-01T00:00:00Z"
	f.mu.Unlock()
	recovered := backend()
	if _, err := recovered.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if err := recovered.Kill(ctx, "large"); err == nil {
		t.Fatal("terminating worker released its slot before disappearing")
	}
	f.partialPods.Store(true)
	if err := recovered.Kill(ctx, "large"); err == nil {
		t.Error("an empty page with a continuation is not proof of absence")
	}
	f.partialPods.Store(false)
	f.mu.Lock()
	delete(f.objs["pods"], worker)
	f.mu.Unlock()
	f.failPing.Store(true)
	if err := recovered.Kill(ctx, "large"); err == nil {
		t.Fatal("failed pod listing must not confirm a stop")
	}
	f.failPing.Store(false)
	if err := recovered.Kill(ctx, "large"); err != nil {
		t.Fatalf("proxy alone must not hold the worker slot: %v", err)
	}
	if f.count("pods") != 1 {
		t.Fatal("stop should preserve the proxy")
	}
}

func TestKubeHeavyCancelDuringPodCreate(t *testing.T) {
	f, api := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, api, func(c *KubeConfig) { c.WorkerHeavyMemoryMiB = 6144 })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	transport := b.http.Transport
	var late *http.Request
	b.http.Transport = cancelTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pods") && f.count("pods") == 1 {
			// The API has accepted the worker POST. If the caller abandons
			// the response, simulate the write committing after cleanup.
			cancel()
			if err := r.Context().Err(); err != nil {
				late = r
				return nil, err
			}
		}
		return transport.RoundTrip(r)
	})
	req := execReq("true")
	req.WorkerMemoryProfile = "heavy"
	_, err := b.Exec(ctx, "large", req)
	if late != nil {
		defer late.Body.Close()
		f.serve(httptest.NewRecorder(), late)
	}
	if !errors.Is(err, context.Canceled) || f.count("pods") != 0 || len(f.lastExec()) != 0 {
		t.Fatalf("canceled setup: err=%v pods=%d exec=%v", err, f.count("pods"), f.lastExec())
	}
}

func TestKubeLostPodCreate(t *testing.T) {
	for _, component := range []string{"worker", "proxy"} {
		t.Run(component, func(t *testing.T) {
			f, api := newFakeKubeAPI(t)
			b := newTestKubeBackend(t, f, api, func(c *KubeConfig) { c.WorkerHeavyMemoryMiB = 6144 })
			transport := b.http.Transport
			var late *http.Request
			b.http.Transport = cancelTestTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pods") &&
					(component == "proxy" || f.count("pods") == 1) {
					late = r
					return nil, io.ErrUnexpectedEOF
				}
				return transport.RoundTrip(r)
			})
			ctx := t.Context()
			req := execReq("true")
			req.WorkerMemoryProfile = "heavy"
			if _, err := b.Exec(ctx, "large", req); err == nil || late == nil {
				t.Fatalf("lost create = %v", err)
			}
			defer late.Body.Close()
			_, generations, _ := b.taskInventory()
			generation := generations["large"]
			if generation == "" || f.count("networkpolicies") != 2 {
				t.Fatal("lost task tracking or removed isolation before the POST settled")
			}
			b.http.Transport = transport
			for _, stop := range []func(context.Context, string) error{b.Kill, b.Delete} {
				if err := stop(ctx, "large"); err == nil || errors.Is(err, ErrNotFound) {
					t.Fatalf("reported safe cleanup before the pod appeared: %v", err)
				}
			}
			if _, err := b.Exec(ctx, "large", req); err == nil || len(f.lastExec()) != 0 {
				t.Fatal("replacement admitted while creation was unresolved")
			}
			f.serve(httptest.NewRecorder(), late)
			ops := f.opsSnapshot()
			name := strings.TrimPrefix(ops[len(ops)-1], "create pods/")
			meta := f.obj("pods", name)["metadata"].(map[string]any)
			uid := meta["uid"]
			f.failDelete[name] = true
			if err := b.Kill(ctx, "large"); err == nil {
				t.Fatal("lost failed removal")
			}
			delete(f.failDelete, name)
			meta["uid"] = "replacement"
			if err := b.deleteTask(ctx, "large", generation); err == nil || errors.Is(err, ErrNotFound) || f.obj("pods", name) == nil {
				t.Fatal("removed a different pod generation")
			}
			meta["uid"] = uid
			if err := b.Kill(ctx, "large"); err != nil || f.count("pods") != 0 || b.getTask("large") != nil {
				t.Fatalf("late pod not reconciled: %v", err)
			}
		})
	}
}

func TestKubeHeavyWorkerResizedBeforeReady(t *testing.T) {
	f, _ := newFakeKubeAPI(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// POST admitted 6Gi, but the first readiness check sees only 3Gi.
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods/artex-w-") {
			f.mu.Lock()
			if p := f.objs["pods"][filepath.Base(r.URL.Path)]; p != nil {
				dig(p, "spec", "containers", 0, "resources", "limits").(map[string]any)["memory"] = "3Gi"
			}
			f.mu.Unlock()
		}
		f.serve(w, r)
	}))
	defer api.Close()
	b := newTestKubeBackend(t, f, api, func(c *KubeConfig) { c.WorkerHeavyMemoryMiB = 6144 })
	req := execReq("true")
	req.WorkerMemoryProfile = "heavy"
	if _, err := b.Exec(t.Context(), "large", req); err == nil || f.count("pods") != 0 || len(f.lastExec()) != 0 {
		t.Fatalf("worker resized before readiness ran a command or survived cleanup: %v", err)
	}
}

func TestKubeHeavyWorkerDeleteConflict(t *testing.T) {
	f, _ := newFakeKubeAPI(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/pods/artex-w-") {
			http.Error(w, `{"reason":"Conflict"}`, http.StatusConflict)
			return
		}
		f.serve(w, r)
	}))
	defer api.Close()
	b := newTestKubeBackend(t, f, api, func(c *KubeConfig) { c.WorkerHeavyMemoryMiB = 6144 })
	req := execReq("true")
	req.WorkerMemoryProfile = "heavy"
	if _, err := b.Exec(t.Context(), "large", req); err != nil {
		t.Fatal(err)
	}
	name := b.getTask("large").workerPod
	f.mu.Lock()
	f.execFn = func(string, []string) (string, string, int) { return "", "survivors", 1 }
	f.mu.Unlock()
	if err := b.Kill(t.Context(), "large"); err == nil || b.getTask("large").workerPod != name {
		t.Fatalf("unconfirmed stop after conflict: %v", err)
	}
	f.mu.Lock()
	delete(f.objs["pods"], name)
	f.mu.Unlock()
	if err := b.Kill(t.Context(), "large"); err != nil || b.getTask("large").workerPod != "" {
		t.Fatalf("stop after worker disappeared: %v", err)
	}
}

func TestKubeHeavyWorkerKillDuringExecStart(t *testing.T) {
	f, _ := newFakeKubeAPI(t)
	parked, release := make(chan struct{}), make(chan struct{})
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/exec") && strings.Contains(r.URL.RawQuery, "MARK") {
			close(parked)
			<-release
		}
		f.serve(w, r)
	}))
	defer api.Close()
	b := newTestKubeBackend(t, f, api, func(c *KubeConfig) { c.WorkerHeavyMemoryMiB = 6144 })
	ctx := t.Context()
	req := execReq("true")
	req.WorkerMemoryProfile = "heavy"
	if _, err := b.Exec(ctx, "large", req); err != nil {
		t.Fatal(err)
	}
	worker := b.getTask("large").workerPod
	if err := b.Kill(ctx, "large"); err != nil || f.pod(worker) == nil {
		t.Fatalf("idle worker should stay warm: %v", err)
	}
	req.Argv = []string{"MARK"}
	done := make(chan error, 1)
	go func() { _, err := b.Exec(ctx, "large", req); done <- err }()
	select {
	case <-parked:
	case err := <-done:
		t.Fatalf("exec returned before reaching the pod: %v", err)
	}
	err := b.Kill(ctx, "large")
	close(release)
	if execErr := <-done; err != nil || !errors.Is(execErr, ErrNotFound) || f.pod(worker) != nil || f.count("pods") != 1 {
		t.Fatalf("delayed command after stop: Kill=%v, Exec=%v, pods=%d", err, execErr, f.count("pods"))
	}
	req.Argv = []string{"true"}
	if _, err := b.Exec(ctx, "large", req); err != nil {
		t.Fatalf("resume: %v", err)
	}
	// A new runner cannot know which launches were pending on the old one.
	recovered := newTestKubeBackend(t, f, api, func(c *KubeConfig) { c.WorkerHeavyMemoryMiB = 6144 })
	if _, err := recovered.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := recovered.Exec(ctx, "large", req); err != nil || recovered.getTask("large").workerPod != b.getTask("large").workerPod {
		t.Fatalf("reuse after recovery: %v", err)
	}
	if err := recovered.Kill(ctx, "large"); err != nil || f.pod("artex-w-") != nil {
		t.Fatalf("stop after recovery left an unconfirmed worker: %v", err)
	}
}

func TestKubeWorkerMemoryConfig(t *testing.T) {
	for _, raw := range []string{"0", "-1", "1Gi", "2.5"} {
		t.Setenv("ARTEX_WORKER_HEAVY_MEMORY_MIB", raw)
		if _, err := KubeConfigFromEnv(); err == nil {
			t.Errorf("accepted heavy limit %q", raw)
		}
	}
	for _, tc := range []struct {
		standard string
		heavy    int64
		valid    bool
	}{
		{"1.5Gi", 0, true}, {"1.5Gi", 4096, false},
		{"", 2048, false}, {"127Mi", 512, false}, {"128Mi", 511, false},
		{"128Mi", 512, true}, {"4096Mi", 4096, false}, {"4Gi", 32768, true},
		{"2Gi", 32769, false}, {"18446744073709551617Gi", 8192, false},
	} {
		_, err := NewKubernetesBackend(KubeConfig{APIServer: "http://example.invalid", allowPlainHTTP: true,
			Namespace: "example", DataClaim: "data", WorkerMemoryLimit: tc.standard, WorkerHeavyMemoryMiB: tc.heavy})
		if (err == nil) != tc.valid {
			t.Errorf("standard=%q heavy=%d: %v", tc.standard, tc.heavy, err)
		}
	}
}
