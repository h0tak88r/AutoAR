package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// Requires a disposable PostgreSQL database, a local Docker daemon and prebuilt
// worker/proxy images. Does not call Recover (which would adopt unrelated tasks).
func TestTaskArchiveSandboxDocker(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 for live archive/restore execution")
	}
	for _, storage := range []string{"local", "s3"} {
		t.Run(storage, func(t *testing.T) {
			s, task, id, file := newArchiveSandboxFixture(t)
			if storage == "s3" {
				s.archiveStore, _ = newRecoveryObjectStore(t)
			}
			// A separate test database can allocate an ID already used by another
			// runner on this daemon. Refuse to reuse or clean up its containers.
			assertNoContainers := func() {
				t.Helper()
				for _, name := range []string{"artex-worker-" + task.ID, "artex-egress-" + task.ID} {
					out, err := exec.Command("docker", "container", "ls", "-aq", "--filter", "name=^/"+name+"$").CombinedOutput()
					if err != nil || len(out) != 0 {
						t.Fatalf("sandbox container still present: %s: %s %v", name, out, err)
					}
				}
			}
			assertNoContainers()
			prefix := fmt.Sprintf("artex-archive-test-%d-", time.Now().UnixNano())
			backend := sandbox.NewDockerBackend(sandbox.DockerConfig{
				WorkerImage: os.Getenv("ARTEX_TEST_WORKER_IMAGE"), ProxyImage: os.Getenv("ARTEX_TEST_PROXY_IMAGE"),
				WorkspaceRoot: filepath.Join(s.m.dir, "tasks"), AuditRoot: filepath.Join(s.m.dir, "audit"),
				TaskNetPrefix: prefix, EgressNet: prefix + "egress",
			})
			t.Cleanup(func() {
				_ = backend.Delete(context.Background(), task.ID)
				if out, err := exec.Command("docker", "network", "rm", prefix+"egress").CombinedOutput(); err != nil {
					t.Logf("cleanup test egress network: %s %v", out, err)
				}
			})
			runner, err := sandbox.NewRunnerServer("archive-test-token", "test", backend)
			if err != nil {
				t.Fatal(err)
			}
			httpRunner := httptest.NewServer(runner.Handler())
			t.Cleanup(httpRunner.Close)
			client := sandbox.NewClient(httpRunner.URL, "archive-test-token")
			s.sandboxClient = client
			s.engine.SetSandbox(client, sandbox.ModeRequired, s.m.dir)
			t.Cleanup(func() { s.engine.SetSandbox(nil, sandbox.ModeOff, "") })
			// Match a root panel's restoration permissions for the worker identity.
			s.execPriv = ExecPrivilege{Enabled: true, UID: sandbox.WorkerUID, GID: sandbox.WorkerGID}
			run := func(command string) {
				t.Helper()
				response, err := client.Exec(s.ctx, task.ID, sandbox.ExecRequest{
					Argv: []string{"sh", "-c", command}, Workdir: "/workspace/i1", TimeoutMS: 10000,
				})
				if err != nil || response.ExitCode != 0 {
					t.Fatalf("worker command: %+v, %v", response, err)
				}
				t.Logf("worker stdout: %s", response.Stdout)
			}
			run("cat result.txt")
			job, err := s.m.pg.QueueTaskArchive(id)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.runOneTaskArchiveJob(); err != nil {
				t.Fatal(err)
			}
			if backend.WorkerCount() != 0 {
				t.Errorf("archived task retained runner resources: %d", backend.WorkerCount())
			}
			assertNoContainers()
			if out, err := exec.Command("docker", "network", "ls", "-q", "--filter", "name=^"+prefix+task.ID+"$").CombinedOutput(); err != nil || len(out) != 0 {
				t.Fatalf("archived task retained network: %s %v", out, err)
			}
			if _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
				t.Fatal(err)
			}
			if err := s.runOneTaskArchiveJob(); err != nil {
				t.Fatal(err)
			}
			run("test \"$(cat result.txt)\" = 'archive fixture' && printf resumed > after.txt")
			if got, err := os.ReadFile(filepath.Join(filepath.Dir(file), "after.txt")); err != nil || string(got) != "resumed" {
				t.Fatalf("panel cannot read post-restore worker output: %q, %v", got, err)
			}
		})
	}
}
