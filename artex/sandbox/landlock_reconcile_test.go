package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// TestDockerReplacesWorkerCreatedWithAnotherPolicyMode covers the mode change an
// operator makes by restarting the runner: the adopted worker (and any
// interactive session it holds) was created under a weaker policy, so the next
// command replaces it instead of reusing it. A worker from a runner that predates
// the label is replaced too; a matching label is reused.
func TestDockerReplacesWorkerCreatedWithAnotherPolicyMode(t *testing.T) {
	for _, tc := range []struct {
		name, label, mode       string
		wantReplace, failCreate bool
	}{
		{"worker created with off", LandlockOff, LandlockRequired, true, false},
		{"worker created before the label existed", "", LandlockRequired, true, false},
		{"worker created with the configured mode", LandlockRequired, LandlockRequired, false, false},
		{"empty mode enforces policy", LandlockEnforce, "", false, false},
		{"replacement creation fails", LandlockOff, LandlockRequired, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runDockerModeReconcile(t, tc.label, tc.mode, tc.wantReplace, tc.failCreate)
		})
	}
}

func runDockerModeReconcile(t *testing.T, label, mode string, wantReplace, failCreate bool) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
	b.cfg.Landlock = mode
	labels := func(component string, extra map[string]string) map[string]string {
		m := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1", LabelComponent: component}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	workerExtra := map[string]string{}
	if label != "" {
		workerExtra[LabelLandlock] = label
	}
	var mu sync.Mutex
	var createdLabels map[string]string
	var oldWorkerDeleted, oldWorkerStarted, workerCreated atomic.Bool
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /containers/json":
			_ = json.NewEncoder(w).Encode([]any{
				map[string]any{"Id": "old-worker", "State": "running", "Labels": labels(ComponentWorker, workerExtra)},
			})
		case "GET /networks/artex-task-t1":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels(ComponentWorker, nil)})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case "GET /networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case "DELETE /containers/old-worker":
			oldWorkerDeleted.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case "DELETE /containers/artex-egress-t1", "POST /networks/egress-net/connect":
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/create":
			var spec struct {
				Labels map[string]string `json:"Labels"`
			}
			_ = json.NewDecoder(r.Body).Decode(&spec)
			switch name := r.URL.Query().Get("name"); name {
			case "artex-worker-t1":
				if failCreate {
					http.Error(w, "worker creation failed", http.StatusBadRequest)
					return
				}
				mu.Lock()
				createdLabels = spec.Labels
				mu.Unlock()
				workerCreated.Store(true)
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "new-worker"})
			case "artex-egress-t1":
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "new-proxy"})
			default:
				http.Error(w, "unexpected container "+name, http.StatusBadRequest)
			}
		case "POST /containers/new-proxy/start", "POST /containers/new-worker/start":
			w.WriteHeader(http.StatusNoContent)
		case "GET /containers/old-worker/json":
			_, _ = w.Write([]byte(`{"HostConfig":{"ExtraHosts":[]}}`))
		case "POST /containers/old-worker/start":
			oldWorkerStarted.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case "GET /containers/new-proxy/json":
			_, _ = w.Write([]byte(`{"NetworkSettings":{"Networks":{"artex-task-t1":{"IPAddress":"172.29.0.5"}}}}`))
		case "POST /containers/new-worker/exec", "POST /containers/old-worker/exec":
			if mode == "" {
				var spec struct{ Cmd []string }
				if err := json.NewDecoder(r.Body).Decode(&spec); err != nil || len(spec.Cmd) < 2 || spec.Cmd[1] != "--landlock=enforce" {
					t.Errorf("missing default worker policy in %q (decode error %v)", spec.Cmd, err)
				}
			}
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

	if n, err := b.Recover(ctx); err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v, want 1 task", n, err)
	}
	worker := b.tasks["t1"]
	if failCreate {
		worker.workerExtraHosts = "previous"
	}
	res, err := b.Exec(ctx, "t1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
	if failCreate {
		if err == nil || !oldWorkerDeleted.Load() {
			t.Fatalf("expected failure after worker removal, got %v", err)
		}
		if worker.workerID != "" || worker.workerLandlock != "" || worker.workerExtraHosts != "" || worker.workerRecovered {
			t.Fatal("deleted worker metadata survived failed replacement")
		}
		return
	}
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Exec after recovery = %+v, %v", res, err)
	}
	if !wantReplace {
		if oldWorkerDeleted.Load() || workerCreated.Load() {
			t.Fatalf("a worker created with the configured mode was replaced (deleted=%v created=%v)", oldWorkerDeleted.Load(), workerCreated.Load())
		}
		if !oldWorkerStarted.Load() {
			t.Fatal("the matching worker was not reused")
		}
		return
	}
	if !oldWorkerDeleted.Load() {
		t.Fatal("the worker created under another mode was reused")
	}
	if !workerCreated.Load() {
		t.Fatal("no worker was created for the new mode")
	}
	mu.Lock()
	got := createdLabels[LabelLandlock]
	mu.Unlock()
	if got != LandlockRequired {
		t.Fatalf("new worker label %s = %q, want %q", LabelLandlock, got, LandlockRequired)
	}
}

// TestKubeReplacesWorkerPodCreatedWithAnotherPolicyMode is the Kubernetes half:
// after a runner restart with a stricter mode, the adopted worker pod is replaced
// so a session started unconfined cannot serve the new mode. A pod from a runner
// that predates the annotation is replaced too; a matching pod is reused.
func TestKubeReplacesWorkerPodCreatedWithAnotherPolicyMode(t *testing.T) {
	for _, tc := range []struct {
		name        string
		creator     string
		strip       bool
		wantReplace bool
	}{
		{"pod created with off", LandlockOff, false, true},
		{"pod created before the annotation existed", LandlockOff, true, true},
		{"pod created with the configured mode", LandlockRequired, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runKubeModeReconcile(t, tc.creator, tc.strip, tc.wantReplace)
		})
	}
}

func runKubeModeReconcile(t *testing.T, creator string, strip bool, wantReplace bool) {
	ctx := context.Background()
	f, srv := newFakeKubeAPI(t)
	first := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.Landlock = creator })
	if _, err := first.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatalf("exec with landlock=%s: %v", creator, err)
	}
	var oldWorker string
	for name, o := range f.objs["pods"] {
		meta, _ := o["metadata"].(map[string]any)
		if !strings.HasPrefix(name, "artex-w-") || meta == nil {
			continue
		}
		oldWorker = name
		ann, _ := meta["annotations"].(map[string]any)
		if strip {
			delete(ann, AnnotationLandlock)
		} else if ann[AnnotationLandlock] != creator {
			t.Fatalf("worker pod annotation %s = %v, want %q", AnnotationLandlock, ann[AnnotationLandlock], creator)
		}
	}
	if oldWorker == "" {
		t.Fatalf("no worker pod created: %v", f.opsSnapshot())
	}

	req := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.Landlock = LandlockRequired })
	if _, err := req.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if _, err := req.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatalf("exec after the mode change: %v", err)
	}
	_, still := f.objs["pods"][oldWorker]
	if !wantReplace {
		if !still {
			t.Fatalf("worker pod %s was replaced although its mode matched", oldWorker)
		}
		if ann, _ := f.objs["pods"][oldWorker]["metadata"].(map[string]any)["annotations"].(map[string]any); ann[AnnotationLandlock] != LandlockRequired {
			t.Fatalf("reused pod annotation = %v, want %q", ann[AnnotationLandlock], LandlockRequired)
		}
		return
	}
	if still {
		t.Fatalf("worker pod %s without the configured mode survived", oldWorker)
	}
	var workers []string
	for name, o := range f.objs["pods"] {
		if !strings.HasPrefix(name, "artex-w-") {
			continue
		}
		workers = append(workers, name)
		ann, _ := o["metadata"].(map[string]any)["annotations"].(map[string]any)
		if ann[AnnotationLandlock] != LandlockRequired {
			t.Fatalf("replacement worker pod %s annotation = %v, want %q", name, ann[AnnotationLandlock], LandlockRequired)
		}
	}
	if len(workers) != 1 {
		t.Fatalf("worker pods after reconciliation = %v, want exactly one", workers)
	}
}
