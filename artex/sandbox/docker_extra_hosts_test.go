package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"
)

func TestApplyTaskExtraHosts(t *testing.T) {
	want := []string{"host.docker.internal:host-gateway", "db.test:192.0.2.10"}
	backend := NewDockerBackend(DockerConfig{TaskExtraHosts: want})
	hostCfg := map[string]any{}
	backend.applyTaskExtraHosts(hostCfg)
	got, ok := hostCfg["ExtraHosts"].([]string)
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("ExtraHosts = %#v, want %#v", got, want)
	}
}

func TestApplyTaskExtraHostsEmpty(t *testing.T) {
	backend := NewDockerBackend(DockerConfig{})
	hostCfg := map[string]any{}
	backend.applyTaskExtraHosts(hostCfg)
	if _, ok := hostCfg["ExtraHosts"]; ok {
		t.Fatal("ExtraHosts must be omitted when unset")
	}
}

func TestEnsureTaskStateCaptureEmitsExtraHosts(t *testing.T) {
	fake := &captureDocker{}
	backend, _ := newCaptureBackend(t, fake, "artex:8788")
	want := []string{"host.docker.internal:host-gateway", "db.test:192.0.2.10"}
	backend.cfg.TaskExtraHosts = want
	tc := &taskContainers{taskID: "extra-hosts"}
	backend.tasks[tc.taskID] = tc

	if _, err := backend.ensureTaskStateCapture(context.Background(), tc, nil, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.proxyExtraHosts) != 1 || !reflect.DeepEqual(fake.proxyExtraHosts[0], want) {
		t.Fatalf("proxy ExtraHosts = %v, want %v", fake.proxyExtraHosts, want)
	}
	if len(fake.workers) != 1 || !reflect.DeepEqual(fake.workers[0].ExtraHosts, want) {
		t.Fatalf("worker ExtraHosts = %+v, want %v", fake.workers, want)
	}
}

func TestExtraHostsFingerprintPreservesAddressFamily(t *testing.T) {
	mapped := extraHostsFingerprint([]string{"addr.test:::ffff:192.0.2.1"})
	ipv4 := extraHostsFingerprint([]string{"addr.test:192.0.2.1"})
	if mapped == ipv4 {
		t.Fatal("IPv4 and IPv4-mapped IPv6 mappings must not have the same fingerprint")
	}
}

func TestDockerRecoveryReconcilesWorkerExtraHosts(t *testing.T) {
	current := []string{"host.docker.internal:host-gateway", "db.test:192.0.2.10"}
	reordered := slices.Clone(current)
	slices.Reverse(reordered)
	stale := []string{"old.test:192.0.2.20"}
	tests := []struct {
		name       string
		configured []string
		actual     []string
		recreate   bool
	}{
		{name: "matching mappings", configured: current, actual: current},
		{name: "reordered mappings", configured: current, actual: reordered},
		{name: "equivalent IPv6 spelling", configured: []string{"v6.test:2001:db8::1"}, actual: []string{"V6.TEST:2001:0db8:0:0:0:0:0:1"}},
		{name: "stale mappings", configured: current, actual: stale, recreate: true},
		{name: "mappings removed", actual: stale, recreate: true},
		{name: "legacy worker without mappings"},
		{name: "legacy worker gains mappings", configured: current, recreate: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &captureDocker{}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /containers/json":
					_ = json.NewEncoder(w).Encode([]map[string]any{{
						"Id":    "old-worker",
						"State": "exited",
						"Labels": map[string]string{
							LabelManagedBy: ManagedByRunner,
							LabelTask:      "recovery-test",
							LabelComponent: ComponentWorker,
							LabelLandlock:  LandlockEnforce,
						},
					}})
				case "GET /containers/old-worker/json":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"HostConfig": map[string]any{"ExtraHosts": tt.actual},
					})
				default:
					fake.ServeHTTP(w, r)
				}
			})
			backend, _ := newCaptureBackend(t, handler, "")
			backend.cfg.TaskExtraHosts = tt.configured
			if n, err := backend.Recover(context.Background()); err != nil || n != 1 {
				t.Fatalf("Recover = %d, %v, want one task", n, err)
			}
			task := backend.tasks["recovery-test"]
			if _, err := backend.ensureTaskStateCapture(context.Background(), task, nil, nil, nil, nil, nil); err != nil {
				t.Fatal(err)
			}

			_, workers, removed := fake.snapshot()
			if got := slices.Contains(removed, "old-worker"); got != tt.recreate {
				t.Fatalf("old worker removed = %v, want %v; removals %v", got, tt.recreate, removed)
			}
			if tt.recreate {
				if len(workers) != 1 || !reflect.DeepEqual(workers[0].ExtraHosts, tt.configured) {
					t.Fatalf("replacement workers = %+v, want one with %v", workers, tt.configured)
				}
				if got := workers[0].Labels[LabelLandlock]; got != LandlockEnforce {
					t.Fatalf("replacement worker Landlock mode = %q, want enforce", got)
				}
			} else if len(workers) != 0 || task.workerID != "old-worker" {
				t.Fatalf("matching worker was replaced: workers=%+v workerID=%q", workers, task.workerID)
			}
			if got := task.workerExtraHosts; got != extraHostsFingerprint(tt.configured) {
				t.Fatalf("tracked fingerprint = %q, want %q", got, extraHostsFingerprint(tt.configured))
			}
		})
	}
}

func TestDockerRecoveryExtraHostsInspectFailureKeepsWorker(t *testing.T) {
	fake := &captureDocker{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /containers/json":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"Id": "old-worker",
				"Labels": map[string]string{
					LabelManagedBy: ManagedByRunner,
					LabelTask:      "recovery-test",
					LabelComponent: ComponentWorker,
					LabelLandlock:  LandlockEnforce,
				},
			}})
		case "GET /containers/old-worker/json":
			http.Error(w, "inspection unavailable", http.StatusInternalServerError)
		default:
			fake.ServeHTTP(w, r)
		}
	})
	backend, _ := newCaptureBackend(t, handler, "")
	if _, err := backend.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	task := backend.tasks["recovery-test"]
	if _, err := backend.ensureTaskStateCapture(context.Background(), task, nil, nil, nil, nil, nil); err == nil {
		t.Fatal("ensureTaskStateCapture reused a worker whose ExtraHosts could not be inspected")
	}
	if task.workerID != "old-worker" || !task.workerRecovered {
		t.Fatalf("worker state changed after failed inspection: %+v", task)
	}
	_, workers, removed := fake.snapshot()
	if len(workers) != 0 || slices.Contains(removed, "old-worker") {
		t.Fatalf("worker changed after failed inspection: workers=%+v removals=%v", workers, removed)
	}
}

func TestEnsureTaskStateCaptureReconcilesExtraHostChanges(t *testing.T) {
	fake := &captureDocker{}
	backend, _ := newCaptureBackend(t, fake, "")
	current := []string{"host.docker.internal:host-gateway", "db.test:192.0.2.10"}
	backend.cfg.TaskExtraHosts = current
	task := &taskContainers{taskID: "dynamic-hosts"}
	backend.tasks[task.taskID] = task
	ensure := func() {
		t.Helper()
		if _, err := backend.ensureTaskStateCapture(context.Background(), task, nil, nil, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	ensure()

	reordered := slices.Clone(current)
	slices.Reverse(reordered)
	backend.cfg.TaskExtraHosts = reordered
	ensure()
	fake.mu.Lock()
	proxyCreates, workerCreates := len(fake.proxyExtraHosts), len(fake.workers)
	fake.mu.Unlock()
	if proxyCreates != 1 || workerCreates != 1 {
		t.Fatalf("reordering recreated containers: proxies=%d workers=%d", proxyCreates, workerCreates)
	}

	changed := []string{"new.test:2001:db8::1"}
	backend.cfg.TaskExtraHosts = changed
	ensure()
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.proxyExtraHosts) != 2 || !reflect.DeepEqual(fake.proxyExtraHosts[1], changed) {
		t.Fatalf("proxy ExtraHosts after change = %v, want %v", fake.proxyExtraHosts, changed)
	}
	if len(fake.workers) != 2 || !reflect.DeepEqual(fake.workers[1].ExtraHosts, changed) {
		t.Fatalf("worker ExtraHosts after change = %+v, want %v", fake.workers, changed)
	}
	if task.proxyExtraHosts != extraHostsFingerprint(changed) || task.workerExtraHosts != extraHostsFingerprint(changed) {
		t.Fatalf("tracked fingerprints do not match the changed mappings: proxy=%q worker=%q", task.proxyExtraHosts, task.workerExtraHosts)
	}
}
