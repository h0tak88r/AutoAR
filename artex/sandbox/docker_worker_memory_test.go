package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

// Use the same Docker network and container API for both profiles.
func workerMemoryBackend(t *testing.T, cfg DockerConfig) (*DockerBackend, func() (int64, string)) {
	t.Helper()
	cfg.WorkspaceRoot = t.TempDir()
	cfg.AuditRoot = t.TempDir()

	var mu sync.Mutex
	var got int64
	var label string
	createdNets := map[string]map[string]any{}
	b := newFakeDockerBackendWithConfig(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Mounts": []map[string]string{}})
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
					Labels     map[string]string
					HostConfig struct {
						Memory int64
					}
				}
				_ = json.NewDecoder(r.Body).Decode(&spec)
				mu.Lock()
				got, label = spec.HostConfig.Memory, spec.Labels["artex.worker_memory_profile"]
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))

	return b, func() (int64, string) {
		mu.Lock()
		defer mu.Unlock()
		return got, label
	}
}

func workerMemoryLimit(t *testing.T, cfg DockerConfig) int64 {
	t.Helper()
	b, recorded := workerMemoryBackend(t, cfg)
	if _, err := b.ensureTask(context.Background(), "t1", nil, nil, nil); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	got, _ := recorded()
	return got
}

func TestWorkerMemoryLimitKeepsTheTwoGiBDefault(t *testing.T) {
	const wantBytes = 2_147_483_648 // 2 GiB, independent of the production default.
	if got := workerMemoryLimit(t, DockerConfig{}); got != wantBytes {
		t.Fatalf("worker Memory = %d, want %d", got, wantBytes)
	}
}

func TestWorkerMemoryLimitFollowsTheConfiguredValue(t *testing.T) {
	const wantBytes = 6_442_450_944 // 6144 MiB
	if got := workerMemoryLimit(t, DockerConfig{WorkerMemoryMiB: 6144}); got != wantBytes {
		t.Fatalf("worker Memory = %d, want %d", got, wantBytes)
	}
}

// Check each file separately. A merged Compose project can hide a missing
// variable in the overlay by inheriting it from the base file.
func TestComposeWorkerMemory(t *testing.T) {
	for _, file := range []string{"docker-compose.yml", "docker-compose.ghcr.yml", "docker-compose.sandbox.yml"} {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile("../" + file)
			if err != nil {
				t.Fatal(err)
			}
			var project struct {
				Services map[string]struct{ Environment map[string]string }
			}
			if err := yaml.Unmarshal(raw, &project); err != nil {
				t.Fatal(err)
			}
			const want = "${ARTEX_WORKER_MEMORY_MIB:-}"
			if got := project.Services["artex-runner"].Environment[EnvWorkerMemoryMiB]; got != want {
				t.Errorf("artex-runner %s = %q, want %q", EnvWorkerMemoryMiB, got, want)
			}
			for name, svc := range project.Services {
				if _, ok := svc.Environment[EnvWorkerMemoryMiB]; ok && name != "artex-runner" {
					t.Errorf("unexpected %s on %s", EnvWorkerMemoryMiB, name)
				}
			}
		})
	}
}

func TestWorkerMemoryProfileHeavyLimitLabelAndConflict(t *testing.T) {
	b, recorded := workerMemoryBackend(t, DockerConfig{WorkerMemoryMiB: 4096, WorkerHeavyMemoryMiB: 6144})
	tc := &taskContainers{taskID: "t1"}
	b.tasks["t1"] = tc
	if _, err := b.ensureTaskStateCaptureProfile(context.Background(), tc, nil, nil, nil, nil, nil, WorkerMemoryProfileHeavy); err != nil {
		t.Fatalf("create heavy worker: %v", err)
	}
	mem, profile := recorded()
	if mem != 6144<<20 || profile != "heavy" {
		t.Fatalf("heavy worker memory=%d profile=%q", mem, profile)
	}
	if _, err := b.ensureTaskStateCaptureProfile(context.Background(), tc, nil, nil, nil, nil, nil, WorkerMemoryProfileStandard); err == nil || !strings.Contains(err.Error(), "memory profile") {
		t.Fatalf("profile conflict error = %v", err)
	}
	if standard, heavy := b.WorkerMemoryProfiles(); standard != 4096 || heavy != 6144 {
		t.Fatalf("WorkerMemoryProfiles = %d,%d", standard, heavy)
	}
	// Heavy disabled still refuses creating a new heavy worker.
	bNoHeavy, _ := workerMemoryBackend(t, DockerConfig{WorkerMemoryMiB: 4096})
	tc2 := &taskContainers{taskID: "t2"}
	bNoHeavy.tasks["t2"] = tc2
	if _, err := bNoHeavy.ensureTaskStateCaptureProfile(context.Background(), tc2, nil, nil, nil, nil, nil, WorkerMemoryProfileHeavy); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("disabled heavy error = %v", err)
	}
}

func TestNormalizeWorkerMemoryProfile(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		bad      bool
	}{
		{"", "standard", false}, {"standard", "standard", false}, {"HEAVY", "heavy", false}, {"bogus", "", true},
	} {
		got, err := NormalizeWorkerMemoryProfile(tc.in)
		if tc.bad && err == nil || !tc.bad && (err != nil || string(got) != tc.want) {
			t.Errorf("Normalize(%q) = %q, %v", tc.in, got, err)
		}
	}
}
