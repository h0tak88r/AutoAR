package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestArtifactSpecUsesContainerWorkdirInSandbox(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	got := artifactSpec("/app/data/tasks/t1/main")
	if !strings.Contains(got, "/workspace/main") {
		t.Fatalf("artifactSpec = %q, want the container work dir", got)
	}
	if strings.Contains(got, "/app/data/tasks") {
		t.Fatalf("artifactSpec leaks the host path: %q", got)
	}
}

func TestArtifactSpecKeepsHostPathOutsideSandbox(t *testing.T) {
	SetSandboxExecutor(nil)
	got := artifactSpec("/app/data/tasks/t1/main")
	if !strings.Contains(got, "/app/data/tasks/t1/main") {
		t.Fatalf("artifactSpec = %q, want the host work dir", got)
	}
	if strings.Contains(got, "container path") {
		t.Fatalf("artifactSpec claims a container path outside sandbox mode: %q", got)
	}
}

func TestWorkerArtifactSpecUsesContainerWorkdirInSandbox(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	got := workerArtifactSpec("/app/data/tasks/t1/i10")
	if !strings.Contains(got, "/workspace/i10") {
		t.Fatalf("workerArtifactSpec = %q, want the container work dir", got)
	}
	if !strings.Contains(got, "container path for shell commands only") {
		t.Fatalf("workerArtifactSpec missing container-path caveat: %q", got)
	}
	if strings.Contains(got, "/app/data/tasks") {
		t.Fatalf("workerArtifactSpec leaks the host path: %q", got)
	}
}
