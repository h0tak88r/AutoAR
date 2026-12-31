package sandbox

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkerMemoryProfileWireFormat(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		heavy := strings.Contains(string(b), `"worker_memory_profile":"heavy"`)
		switch r.URL.Path {
		case "/v1/tasks/lab/exec-heavy", "/v1/tasks/large/mcp":
			if !heavy {
				t.Errorf("heavy body: %s", b)
			}
		case "/v1/tasks/lab/exec", "/v1/tasks/lab/mcp":
			if strings.Contains(string(b), "worker_memory_profile") {
				t.Errorf("unexpected profile at %s: %s", r.URL.Path, b)
			}
		default:
			t.Errorf("unexpected URL %s", r.URL.Path)
		}
		io.WriteString(w, "{}")
	}))
	defer server.Close()
	c := NewClient(server.URL, "test")
	for _, p := range []WorkerMemoryProfile{"standard", " HEAVY ", "invalid"} {
		_, err := c.Exec(t.Context(), "lab", ExecRequest{WorkerMemoryProfile: p})
		if (p == "invalid" && !errors.Is(err, ErrBadRequest)) || (p != "invalid" && err != nil) {
			t.Errorf("exec %q: %v", p, err)
		}
	}
	if _, err := c.MCP(t.Context(), "lab", MCPRequest{WorkerMemoryProfile: "standard"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.MCP(t.Context(), "large", MCPRequest{WorkerMemoryProfile: " HEAVY "}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.MCP(t.Context(), "lab", MCPRequest{WorkerMemoryProfile: "invalid"}); !errors.Is(err, ErrBadRequest) {
		t.Errorf("bad MCP profile: %v", err)
	}
}

func TestWorkerMemoryProfileKubernetesRejectsHeavy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	_, err := b.Exec(t.Context(), "lab", ExecRequest{Argv: []string{"true"}, WorkerMemoryProfile: " HEAVY "})
	if !errors.Is(err, ErrBadRequest) || !strings.Contains(err.Error(), "heavy") {
		t.Fatalf("heavy Kubernetes request: %v", err)
	}
}

func TestWorkerMemoryProfileConflictPreservesCaptureCA(t *testing.T) {
	b := NewDockerBackend(DockerConfig{AuditRoot: t.TempDir(), CaptureUpstream: "proxy:8788", WorkerHeavyMemoryMiB: 6144, MCPProfiles: map[string]MCPProfile{"example": {}}})
	b.tasks["lab"] = &taskContainers{taskID: "lab", workerID: "existing"}
	if err := b.writeCaptureCA("lab", "original"); err != nil {
		t.Fatal(err)
	}
	capture := &ExecCapture{CACertPEM: "replacement"}
	check := func(err error) {
		t.Helper()
		pem, readErr := os.ReadFile(filepath.Join(b.localCaptureDir("lab"), captureCAFile))
		if !errors.Is(err, ErrBadRequest) || readErr != nil || string(pem) != "original" {
			t.Errorf("profile conflict: %v, CA %q, %v", err, pem, readErr)
		}
	}
	_, err := b.Exec(t.Context(), "lab", ExecRequest{WorkerMemoryProfile: "heavy", Capture: capture})
	check(err)
	_, err = b.MCP(t.Context(), "lab", MCPRequest{WorkerMemoryProfile: "heavy", Capture: capture, Server: "example", TimeoutMS: 1000})
	check(err)
}

func TestWorkerMemoryProfileStopsAtRunner(t *testing.T) {
	for _, profile := range []WorkerMemoryProfile{"standard", "heavy"} {
		f := &fakeDocker{execStream: mcpFrame(t, MCPResponse{})}
		b := newFakeDockerBackend(t, f)
		b.cfg.WorkerHeavyMemoryMiB = 6144
		tc := seedMCP(t, b)
		tc.workerMemoryProfile = profile
		_, err := b.MCP(t.Context(), "t1", MCPRequest{Server: "fixture", Method: "call", TimeoutMS: 1000, WorkerMemoryProfile: profile})
		if err != nil {
			t.Fatal(err)
		}
		cmd := f.execCreates[len(f.execCreates)-1]["Cmd"].([]any)
		raw, err := base64.RawURLEncoding.DecodeString(cmd[len(cmd)-1].(string))
		if err != nil || !strings.Contains(string(raw), `"server":"fixture"`) || strings.Contains(string(raw), "worker_memory_profile") {
			t.Errorf("%s bridge payload = %s, err=%v", profile, raw, err)
		}
	}
}

func TestWorkerMemoryProfileRecovery(t *testing.T) {
	b := newFakeDockerBackendWithConfig(t, DockerConfig{WorkerHeavyMemoryMiB: 8192}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			io.WriteString(w, `[
				{"Id":"one","Labels":{"artex.managed_by":"artex-runner","artex.component":"worker","artex.task":"legacy"}},
				{"Id":"two","Labels":{"artex.managed_by":"artex-runner","artex.component":"worker","artex.task":"large","artex.worker_memory_profile":"heavy"}},
				{"Id":"three","Labels":{"artex.managed_by":"artex-runner","artex.component":"worker","artex.task":"unknown","artex.worker_memory_profile":"invalid"}}
			]`)
		case "/networks":
			io.WriteString(w, "[]")
		default:
			t.Errorf("unexpected Docker request %s", r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	if n, err := b.Recover(t.Context()); err != nil || n != 3 {
		t.Fatalf("recovered %d workers: %v", n, err)
	}
	for id, profile := range map[string]WorkerMemoryProfile{"legacy": "heavy", "large": "standard", "unknown": "standard"} {
		if _, err := b.Exec(t.Context(), id, ExecRequest{Argv: []string{"true"}, WorkerMemoryProfile: profile}); !errors.Is(err, ErrBadRequest) {
			t.Errorf("reused %s as %s: %v", id, profile, err)
		}
	}
}
