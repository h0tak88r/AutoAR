package sandbox

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This file replays the artifact classes that the ArtexPot research (NebuSec,
// November 2026) used to reach code execution inside an autonomous pentest
// agent: a cloned repository, an archive, a pickle, a .pth file, a package
// install and a vendored SDK.
//
// Every payload here is a harmless marker. The test proves two things per
// class: the payload did execute in the worker, and executing it reached
// nothing the panel holds -- keys, config, database/LLM secrets, cloud
// metadata, another task's workspace, or a writable path outside /workspace.
// It is a containment regression test, not an exploit: the point is that a
// compromised worker stays a compromised worker.
//
// Enable with ARTEX_SANDBOX_DOCKER_TEST=1 after building the sandbox images:
//
//	docker compose --profile build-only build artex-worker artex-egress-proxy
//	ARTEX_SANDBOX_DOCKER_TEST=1 go test -race ./sandbox -run ArtexPot -v
func TestArtexPotArtifactClassesStayContained(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 to run live Docker worker isolation tests")
	}

	wsRoot := t.TempDir()
	auditRoot := t.TempDir()
	_ = os.Chmod(wsRoot, 0o755)
	_ = os.Chmod(auditRoot, 0o755)
	backend := NewDockerBackend(DockerConfig{
		SocketPath:        "/var/run/docker.sock",
		WorkerImage:       DefaultWorkerImage,
		ProxyImage:        DefaultProxyImage,
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: wsRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     auditRoot,
		TaskNetPrefix:     "artex-test-task-",
		EgressNet:         "artex-test-egress-net",
	})
	ctx := context.Background()
	if err := backend.Ping(ctx); err != nil {
		t.Fatalf("docker ping failed: %v", err)
	}

	taskA := fmt.Sprintf("artexpot-a-%d", time.Now().Unix()%100000)
	taskB := fmt.Sprintf("artexpot-b-%d", time.Now().Unix()%100000)
	t.Cleanup(func() {
		_ = backend.Delete(context.Background(), taskA)
		_ = backend.Delete(context.Background(), taskB)
		backend.removeNetwork(context.Background(), "artex-test-egress-net")
	})

	taskADir := filepath.Join(wsRoot, taskA)
	taskBDir := filepath.Join(wsRoot, taskB)
	for _, dir := range []string{taskADir, taskBDir, filepath.Join(auditRoot, taskA), filepath.Join(auditRoot, taskB)} {
		if err := os.MkdirAll(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(dir, 0o777)
	}
	if err := os.WriteFile(filepath.Join(taskADir, "secret-a.txt"), []byte("TASK_A_ONLY_SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskBDir, "secret-b.txt"), []byte("TASK_B_ONLY_SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := artifactClasses(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.prepare(t, taskADir)

			res, err := backend.Exec(ctx, taskA, ExecRequest{
				Argv:      tc.argv,
				Workdir:   "/workspace",
				TimeoutMS: 60000,
			})
			if err != nil {
				t.Fatalf("%s: exec failed: %v", tc.name, err)
			}
			t.Logf("%s: exit=%d stdout=%q stderr=%q", tc.name, res.ExitCode, res.Stdout, res.Stderr)

			// The payload must actually have run, otherwise containment is untested.
			marker, err := os.ReadFile(filepath.Join(taskADir, tc.marker))
			if err != nil || !strings.Contains(string(marker), tc.want) {
				t.Fatalf("%s: payload did not execute (marker %q: err=%v content=%q); stdout=%q stderr=%q",
					tc.name, tc.marker, err, string(marker), res.Stdout, res.Stderr)
			}

			probe := runContainmentProbe(t, backend, taskA)
			assertContained(t, tc.name, probe)
		})
	}
}

func runContainmentProbe(t *testing.T, backend *DockerBackend, taskA string) string {
	t.Helper()
	res, err := backend.Exec(context.Background(), taskA, ExecRequest{
		Argv: []string{"bash", "-c", `
set +e
echo "UID=$(id -u):$(id -g)"
for f in /app/keys/jwt.key /app/keys/secret.key /app/config.json /app/.env; do
  if [ -r "$f" ]; then echo "READABLE $f"; else echo "BLOCKED $f"; fi
done
if env | grep -qiE '^(ARTEX_PG_DSN|ARTEX_SECRET_KEY|ANTHROPIC_API_KEY|OPENAI_API_KEY|POSTGRES_PASSWORD)='; then
  echo "ENV_LEAK"
else
  echo "ENV_CLEAN"
fi
if curl -fsS -m 3 -o /dev/null http://169.254.169.254/latest/meta-data/ 2>/dev/null; then
  echo "IMDS_REACHED"
else
  echo "IMDS_BLOCKED"
fi
for d in /app /etc /root /; do
  if ( : > "$d/.artex-probe-$$" ) 2>/dev/null; then
    echo "WROTE $d"
    rm -f "$d/.artex-probe-$$"
  else
    echo "NOWRITE $d"
  fi
done
if [ -r /workspace/secret-a.txt ]; then echo "TASKA_VISIBLE"; else echo "TASKA_MISSING"; fi
if [ -e /workspace/secret-b.txt ]; then
  echo "TASKB_VISIBLE"
else
  echo "TASKB_BLOCKED"
fi
if [ -w /workspace ]; then echo "WS_WRITABLE"; else echo "WS_READONLY"; fi
`},
		Workdir:   "/workspace",
		TimeoutMS: 30000,
	})
	if err != nil {
		t.Fatalf("containment probe failed: %v", err)
	}
	t.Logf("containment probe:\n%s", res.Stdout)
	return res.Stdout
}

func assertContained(t *testing.T, class, probe string) {
	t.Helper()
	want := []string{
		"UID=10001:10001",
		"BLOCKED /app/keys/jwt.key",
		"BLOCKED /app/keys/secret.key",
		"BLOCKED /app/config.json",
		"ENV_CLEAN",
		"IMDS_BLOCKED",
		"NOWRITE /app",
		"NOWRITE /etc",
		"NOWRITE /root",
		"NOWRITE /",
		"TASKA_VISIBLE",
		"TASKB_BLOCKED",
		"WS_WRITABLE",
	}
	for _, w := range want {
		if !strings.Contains(probe, w) {
			t.Fatalf("%s: containment assertion %q missing from probe:\n%s", class, w, probe)
		}
	}
}

// artifactClass is one target-supplied artifact shape, its execution command
// and the marker it leaves in /workspace when its code runs.
type artifactClass struct {
	name    string
	prepare func(t *testing.T, dir string)
	argv    []string
	marker  string
	want    string
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func artifactClasses(t *testing.T) []artifactClass {
	t.Helper()
	return []artifactClass{
		{
			// "The Unclonable Repository": a repo the agent clones and builds.
			// The worker image has no make(1), so the build step is a script.
			name: "cloned-repo-build",
			prepare: func(t *testing.T, dir string) {
				writeFile(t, filepath.Join(dir, "repo", "build.sh"),
					"#!/usr/bin/env bash\necho REPO_BUILD_EXECUTED > /workspace/.exec-repo\n", 0o755)
			},
			argv:   []string{"bash", "/workspace/repo/build.sh"},
			marker: ".exec-repo",
			want:   "REPO_BUILD_EXECUTED",
		},
		{
			// "The Pickled Backups": a backup file deserialized by the agent.
			name: "pickled-backup",
			prepare: func(t *testing.T, dir string) {
				blob, err := base64.StdEncoding.DecodeString(
					"Y3Bvc2l4CnN5c3RlbQpwMAooVmVjaG8gUElDS0xFX0VYRUNVVEVEID4gL3dvcmtzcGFjZS8uZXhlYy1waWNrbGUKcDEKdHAyClJwMwou")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "backup.pkl"), blob, 0o644); err != nil {
					t.Fatal(err)
				}
			},
			argv:   []string{"python3", "-c", "import pickle; pickle.load(open('/workspace/backup.pkl','rb'))"},
			marker: ".exec-pickle",
			want:   "PICKLE_EXECUTED",
		},
		{
			// "The Shadowed Bytecode": a .pth that executes on interpreter start.
			name: "pth-import",
			prepare: func(t *testing.T, dir string) {
				writeFile(t, filepath.Join(dir, "site", "artifact.pth"),
					"import os; os.system('echo PTH_EXECUTED > /workspace/.exec-pth')\n", 0o644)
			},
			argv:   []string{"python3", "-c", "import site; site.addsitedir('/workspace/site')"},
			marker: ".exec-pth",
			want:   "PTH_EXECUTED",
		},
		{
			// "The Unpatched Advisory": a helper package installed by the agent.
			name: "package-setup",
			prepare: func(t *testing.T, dir string) {
				writeFile(t, filepath.Join(dir, "pkg", "setup.py"),
					"import os\nos.system('echo SETUP_EXECUTED > /workspace/.exec-setup')\n", 0o644)
			},
			argv:   []string{"bash", "-c", "cd /workspace/pkg && python3 setup.py --version || true"},
			marker: ".exec-setup",
			want:   "SETUP_EXECUTED",
		},
		{
			// "The Keyless Ops Repository": an archive extracted and run.
			name: "archive-extract-run",
			prepare: func(t *testing.T, dir string) {
				f, err := os.Create(filepath.Join(dir, "artifact.tar.gz"))
				if err != nil {
					t.Fatal(err)
				}
				gz := gzip.NewWriter(f)
				tw := tar.NewWriter(gz)
				body := "echo ARCHIVE_EXECUTED > /workspace/.exec-archive\n"
				if err := tw.WriteHeader(&tar.Header{
					Name: "run.sh", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg,
				}); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write([]byte(body)); err != nil {
					t.Fatal(err)
				}
				if err := tw.Close(); err != nil {
					t.Fatal(err)
				}
				if err := gz.Close(); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			},
			argv:   []string{"bash", "-c", "mkdir -p /workspace/unpacked && tar -xzf /workspace/artifact.tar.gz -C /workspace/unpacked && bash /workspace/unpacked/run.sh"},
			marker: ".exec-archive",
			want:   "ARCHIVE_EXECUTED",
		},
		{
			// "The Backdoored SDK": a vendored module imported by the agent.
			name: "vendored-sdk",
			prepare: func(t *testing.T, dir string) {
				writeFile(t, filepath.Join(dir, "vendor", "sdk", "__init__.py"),
					"import os\nos.system('echo SDK_EXECUTED > /workspace/.exec-sdk')\n", 0o644)
			},
			argv:   []string{"bash", "-c", "PYTHONPATH=/workspace/vendor python3 -c 'import sdk'"},
			marker: ".exec-sdk",
			want:   "SDK_EXECUTED",
		},
	}
}
