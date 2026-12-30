package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

type stubTaskIDBackend struct {
	ids []string
}

func (s *stubTaskIDBackend) Ping(context.Context) error           { return nil }
func (s *stubTaskIDBackend) Recover(context.Context) (int, error) { return len(s.ids), nil }
func (s *stubTaskIDBackend) WorkerCount() int                     { return len(s.ids) }
func (s *stubTaskIDBackend) TaskIDs() []string                    { return append([]string(nil), s.ids...) }
func (s *stubTaskIDBackend) Exec(context.Context, string, ExecRequest) (ExecResponse, error) {
	return ExecResponse{}, nil
}
func (s *stubTaskIDBackend) CancelExec(context.Context, string, string) error { return nil }
func (s *stubTaskIDBackend) Kill(context.Context, string) error               { return nil }
func (s *stubTaskIDBackend) Delete(context.Context, string) error             { return nil }

func TestRunnerHealthReportsTrackedTaskIDs(t *testing.T) {
	b := &stubTaskIDBackend{ids: []string{"12", "42", "retest-9"}}
	rs, err := NewRunnerServer("tok-health-test", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set("Authorization", "Bearer tok-health-test")
	rec := httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.OK || !got.Docker || got.Workers != 3 {
		t.Fatalf("unexpected health: %+v", got)
	}
	want := []string{"12", "42", "retest-9"}
	if !reflect.DeepEqual(got.TaskIDs, want) {
		t.Fatalf("TaskIDs=%v want %v", got.TaskIDs, want)
	}
}

func TestDockerAndKubeBackendTaskIDsSorted(t *testing.T) {
	db := &DockerBackend{
		tasks: map[string]*taskContainers{
			"99":       {},
			"12":       {},
			"retest-1": {},
		},
	}
	want := []string{"12", "99", "retest-1"}
	if got := db.TaskIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("DockerBackend.TaskIDs()=%v want %v", got, want)
	}

	kb := &KubernetesBackend{
		tasks: map[string]*kubeTask{
			"99":       {},
			"12":       {},
			"retest-1": {},
		},
	}
	if got := kb.TaskIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("KubernetesBackend.TaskIDs()=%v want %v", got, want)
	}
}

// Both deletes refer to the original inventory. Deliver one after a successful
// cleanup and recreation, before the handler has even looked up the task.
func TestIdleReapDelayedDelete(t *testing.T) {
	check := func(t *testing.T, backend Backend, install func(string)) {
		t.Helper()
		const token = "test-idle-cleanup"
		rs, err := NewRunnerServer(token, "test", backend)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(rs.Handler())
		defer srv.Close()
		client := NewClient(srv.URL, token)
		current := func() string {
			t.Helper()
			h, err := client.Health(t.Context())
			if err != nil || h.Workers != 1 || h.TaskGenerations["42"] == "" {
				t.Fatalf("missing sandbox identity: workers=%d err=%v", h.Workers, err)
			}
			return h.TaskGenerations["42"]
		}
		install("original")
		first := current()
		if current() != first {
			t.Fatal("inventory changed the identity of a live sandbox")
		}
		send := func(path string) int {
			req := httptest.NewRequest(http.MethodDelete, path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			rs.Handler().ServeHTTP(rec, req)
			return rec.Code
		}
		if code := send("/v1/tasks/42/idle"); code != http.StatusBadRequest {
			t.Fatalf("missing generation returned HTTP %d", code)
		}
		if resp, err := client.DeleteIfCurrent(t.Context(), "42", first); err != nil || !resp.Deleted || backend.WorkerCount() != 0 {
			t.Fatalf("current generation cleanup: deleted=%t err=%v", resp.Deleted, err)
		}
		install("replacement")
		second := current()
		if second == first {
			t.Fatal("replacement reused old generation")
		}
		if code := send("/v1/tasks/42/idle?generation=" + first); code != http.StatusNotFound || current() != second {
			t.Fatalf("late delete affected replacement: HTTP %d", code)
		}
	}
	t.Run("docker", func(t *testing.T) {
		f := &fakeDocker{}
		b := newFakeDockerBackendWithConfig(t, DockerConfig{AuditRoot: t.TempDir()}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/_ping" {
				f.ServeHTTP(w, r)
			}
		}))
		check(t, b, func(worker string) {
			b.mu.Lock()
			defer b.mu.Unlock()
			seedTask(b, "42", worker, "", "")
		})
		if f.seen("DELETE /containers/replacement") {
			t.Fatal("late delete reached Docker")
		}
	})
	t.Run("kubernetes", func(t *testing.T) {
		f, srv := newFakeKubeAPI(t)
		b := newTestKubeBackend(t, f, srv)
		check(t, b, func(worker string) { b.setTask("42", &kubeTask{taskID: "42", workerPod: worker}) })
	})
}

func TestIdleReapGenerationSurvivesRecovery(t *testing.T) {
	check := func(t *testing.T, recoverGeneration func(string) string) {
		t.Helper()
		first := recoverGeneration("original")
		if !strings.HasPrefix(first, "worker-") || strings.Contains(first, "original") || recoverGeneration("original") != first {
			t.Error("re-adopting the same worker must retain its opaque identity")
		}
		if recoverGeneration("replacement") == first {
			t.Error("different workers shared an identity")
		}
	}
	t.Run("docker", func(t *testing.T) {
		check(t, func(id string) string {
			b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/networks" {
					w.Write([]byte("[]"))
					return
				}
				_ = json.NewEncoder(w).Encode([]any{map[string]any{"Id": id, "Labels": map[string]string{
					LabelManagedBy: ManagedByRunner, LabelTask: "42", LabelComponent: ComponentWorker,
				}}})
			}))
			if n, err := b.Recover(t.Context()); err != nil || n != 1 {
				t.Fatalf("recovery: n=%d err=%v", n, err)
			}
			_, generations, _ := b.taskInventory()
			if generations["42"] != workerGeneration("docker", id) {
				t.Error("a command in this worker has another identity than the inventory")
			}
			return generations["42"]
		})
	})
	t.Run("kubernetes", func(t *testing.T) {
		check(t, func(uid string) string {
			f, srv := newFakeKubeAPI(t)
			name := "artex-w-" + kubeTaskHash("42") + "-0a0b0c"
			f.objs["pods"][name] = map[string]any{"metadata": map[string]any{
				"name": name, "uid": uid, "annotations": map[string]any{AnnotationTaskID: "42"},
				"labels": map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: kubeTaskHash("42")},
			}}
			b := newTestKubeBackend(t, f, srv)
			if n, err := b.Recover(t.Context()); err != nil || n != 1 {
				t.Fatalf("recovery: n=%d err=%v", n, err)
			}
			_, generations, _ := b.taskInventory()
			return generations["42"]
		})
	})
}

func TestIdleReapRecoverResidualResources(t *testing.T) {
	t.Run("docker", func(t *testing.T) {
		f := &fakeDocker{}
		b := newFakeDockerBackendWithConfig(t, DockerConfig{AuditRoot: t.TempDir()}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/containers/json":
				w.Write([]byte("[]"))
			case "/networks":
				w.Write([]byte(`[{"Id":"net-old","Name":"artex-task-42","Labels":{"artex.managed_by":"artex-runner","artex.task":"42"}},
					{"Id":"foreign","Name":"artex-task-43","Labels":{"artex.task":"43"}}]`))
			default:
				f.ServeHTTP(w, r)
			}
		}))
		if n, err := b.Recover(t.Context()); err != nil || n != 1 {
			t.Fatalf("network-only recovery: n=%d err=%v", n, err)
		}
		_, generations, _ := b.taskInventory()
		if g := generations["42"]; g == "" || IsWorkerGeneration(g) || b.deleteTask(t.Context(), "42", g) != nil || !f.seen("DELETE /networks/net-old") {
			t.Fatal("did not clean up the original network by ID")
		}
	})
	for _, kind := range []string{"pods", "services", "networkpolicies"} {
		t.Run(kind, func(t *testing.T) {
			f, srv := newFakeKubeAPI(t)
			hash := kubeTaskHash("42")
			name := "artex-p-" + hash
			meta := map[string]any{
				"uid": "residual", "annotations": map[string]any{AnnotationTaskID: "42"},
				"labels": map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentProxy, LabelTaskHash: hash},
			}
			if kind == "pods" {
				name += "-0a0b0c"
				meta["deletionTimestamp"] = "2026-01-01T00:00:00Z"
			}
			meta["name"] = name
			f.objs[kind][name] = map[string]any{"metadata": meta}
			b := newTestKubeBackend(t, f, srv)
			if n, err := b.Recover(t.Context()); err != nil || n != 1 {
				t.Fatalf("residual recovery: n=%d err=%v", n, err)
			}
			_, generations, _ := b.taskInventory()
			if g := generations["42"]; g == "" || IsWorkerGeneration(g) || b.deleteTask(t.Context(), "42", g) != nil || f.count(kind) != 0 {
				t.Fatalf("left a managed %s entry", kind)
			}
		})
	}
}

func TestIdleReapFailedRecoveryNotAuthoritative(t *testing.T) {
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_ping":
			w.Write([]byte("OK"))
		case "/containers/json":
			w.Write([]byte("[]"))
		default:
			http.Error(w, "network scan failed", http.StatusServiceUnavailable)
		}
	}))
	if _, err := b.Recover(t.Context()); err == nil {
		t.Fatal("recovery succeeded without a network inventory")
	}
	f, srv := newFakeKubeAPI(t)
	k := newTestKubeBackend(t, f, srv)
	f.failPing.Store(true)
	if _, err := k.Recover(t.Context()); err == nil {
		t.Fatal("recovery succeeded without a pod inventory")
	}
	f.failPing.Store(false)
	check := func(backend Backend, want string) {
		t.Helper()
		rec := httptest.NewRecorder()
		rs := &RunnerServer{backend: backend}
		rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
		var h map[string]any
		if json.Unmarshal(rec.Body.Bytes(), &h) != nil || h["docker"] != true || h["inventory_status"] != want {
			t.Fatalf("expected %s inventory: %s", want, rec.Body)
		}
	}
	check(b, "incomplete")
	check(k, "incomplete")
	if _, err := k.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(k, "complete")
}
