package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/landlock"
)

// TestDockerSandboxLandlockPolicy is the kernel-level regression test for the
// worker filesystem policy. It covers the normal path, the three denial paths,
// inheritance by a detached process, the "a retry changes nothing" property and
// the per-backend opt-out. Enable it with ARTEX_SANDBOX_DOCKER_TEST=1 after
// building artex-worker:local (and artex-egress-proxy:local) from this checkout:
// an image with the old artex-exec-wrap fails the normal-path step with its
// usage message.
func TestDockerSandboxLandlockPolicy(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 to run live Docker worker isolation tests")
	}

	wsRoot := t.TempDir()
	auditRoot := t.TempDir()
	_ = os.Chmod(wsRoot, 0o755)
	_ = os.Chmod(auditRoot, 0o755)
	cfg := DockerConfig{
		SocketPath:        "/var/run/docker.sock",
		WorkerImage:       DefaultWorkerImage,
		ProxyImage:        DefaultProxyImage,
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: wsRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     auditRoot,
		TaskNetPrefix:     "artex-test-task-",
		EgressNet:         "artex-test-egress-net",
		Landlock:          LandlockEnforce,
	}
	backend := NewDockerBackend(cfg)
	offCfg := cfg
	offCfg.Landlock = LandlockOff
	offBackend := NewDockerBackend(offCfg)

	ctx := context.Background()
	if err := backend.Ping(ctx); err != nil {
		t.Fatalf("docker ping failed: %v", err)
	}

	taskA := fmt.Sprintf("e2eland-%d", time.Now().Unix()%100000)
	taskOff := fmt.Sprintf("e2elandoff-%d", time.Now().Unix()%100000)
	t.Cleanup(func() {
		_ = backend.Delete(context.Background(), taskA)
		_ = offBackend.Delete(context.Background(), taskOff)
		backend.removeNetwork(context.Background(), "artex-test-egress-net")
	})
	for _, id := range []string{taskA, taskOff} {
		dir := filepath.Join(wsRoot, id)
		if err := os.MkdirAll(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(dir, 0o777)
		if err := os.MkdirAll(filepath.Join(auditRoot, id), 0o777); err != nil {
			t.Fatal(err)
		}
	}

	execWithGrants := func(be *DockerBackend, taskID string, grants []PathGrant, argv ...string) ExecResponse {
		t.Helper()
		res, err := be.Exec(ctx, taskID, ExecRequest{Argv: argv, Workdir: "/workspace", TimeoutMS: 60000, PathGrants: grants})
		if err != nil {
			t.Fatalf("exec %q: %v", argv, err)
		}
		if res.ExitCode == 2 && strings.Contains(res.Stderr, "usage: artex-exec-wrap") {
			t.Fatalf("the worker image has no Landlock-aware artex-exec-wrap; rebuild artex-worker:local from this checkout (stderr: %s)", res.Stderr)
		}
		return res
	}
	exec := func(be *DockerBackend, taskID string, argv ...string) ExecResponse {
		t.Helper()
		return execWithGrants(be, taskID, nil, argv...)
	}

	// 1) Normal path: the image's toolchain still runs, the workspace is
	//    writable, an existing workspace file can be replaced (open O_TRUNC is
	//    a separate TRUNCATE right from Linux 6.2 on), and the bundled skills
	//    stay readable where ${SKILL_DIR} points.
	normal := exec(backend, taskA, "bash", "-c", `
		set -eu
		echo ok > /workspace/normal.txt
		cat /workspace/normal.txt
		echo replaced > /workspace/normal.txt
		cat /workspace/normal.txt
		cat /etc/os-release >/dev/null
		ls /usr/bin >/dev/null
		head -c 4 /dev/zero | wc -c
		bash -c 'echo nested' >/dev/null
		python3 -c 'print("py")' >/dev/null
		mkdir -p /workspace/pc && echo 'print(1)' > /workspace/pc/m.py && python3 -m py_compile /workspace/pc/m.py
		head -c 32 /app/skills/patch-diff/SKILL.md >/dev/null && echo SKILLS_READABLE
		echo NORMAL_OK
	`)
	for _, want := range []string{"replaced", "SKILLS_READABLE", "NORMAL_OK"} {
		if !strings.Contains(normal.Stdout, want) {
			t.Fatalf("normal path missing %q:\nstdout:\n%s\nstderr:\n%s", want, normal.Stdout, normal.Stderr)
		}
	}

	// 2) Denial paths: a write outside the writable roots and a read/list outside
	//    the readable roots fail with EACCES and the agent gets the boundary hint.
	denied := exec(backend, taskA, "bash", "-c", `
		echo probe > /dev/shm/canary 2>/dev/null || echo "SHM_DENIED"
		ls /boot >/dev/null 2>&1 || echo "BOOT_DENIED"
		echo probe > /etc/canary 2>/dev/null || echo "ETC_DENIED"
		cat /dev/null && echo "DEVNULL_OK"
	`)
	for _, want := range []string{"SHM_DENIED", "BOOT_DENIED", "ETC_DENIED", "DEVNULL_OK"} {
		if !strings.Contains(denied.Stdout, want) {
			t.Fatalf("missing %q in denial output:\nstdout:\n%s\nstderr:\n%s", want, denied.Stdout, denied.Stderr)
		}
	}
	if denied.ExitCode != 0 {
		t.Fatalf("denial script should still exit 0, got %d (stderr: %s)", denied.ExitCode, denied.Stderr)
	}
	// A command that really fails with a denial carries the policy hint.
	failed := exec(backend, taskA, "bash", "-c", "cat /boot/../boot/canary 2>/dev/null || ls /boot")
	if failed.ExitCode == 0 || !strings.Contains(failed.Stderr, "Permission denied") {
		t.Fatalf("expected a permission failure, got exit %d\nstdout:\n%s\nstderr:\n%s", failed.ExitCode, failed.Stdout, failed.Stderr)
	}
	if !strings.Contains(failed.Stderr, "[sandbox] if this was a local filesystem operation") {
		t.Fatalf("a denial must carry the policy hint:\n%s", failed.Stderr)
	}

	// 2c) An operator-approved grant opens exactly that path for this exec: /boot
	//     is denied by the base policy, and readable once granted.
	granted := execWithGrants(backend, taskA, []PathGrant{{Path: "/boot", Access: PathGrantRead}},
		"bash", "-c", `ls /boot >/dev/null 2>&1 && echo GRANTED_READ_OK || echo GRANTED_READ_DENIED`)
	if !strings.Contains(granted.Stdout, "GRANTED_READ_OK") {
		t.Fatalf("an approved path grant did not open /boot:\nstdout:\n%s\nstderr:\n%s", granted.Stdout, granted.Stderr)
	}
	// ... and it is per request: the next command without the grant is denied again.
	ungranted := exec(backend, taskA, "bash", "-c", `ls /boot >/dev/null 2>&1 && echo GRANTED_READ_OK || echo GRANTED_READ_DENIED`)
	if !strings.Contains(ungranted.Stdout, "GRANTED_READ_DENIED") {
		t.Fatalf("a grant leaked into the next exec:\n%s", ungranted.Stdout)
	}

	// 3) A retry cannot widen the policy: the same command fails the same way.
	again := exec(backend, taskA, "bash", "-c", "echo probe > /dev/shm/canary")
	if again.ExitCode == 0 || !strings.Contains(again.Stderr, "Permission denied") {
		t.Fatalf("retry was not denied: exit %d, stderr %s", again.ExitCode, again.Stderr)
	}

	// 4) A detached, double-forked child that outlives the exec keeps the domain
	//    and reports into the workspace, which stays writable for it.
	started := exec(backend, taskA, "bash", "-c", `
		setsid bash -c 'sleep 0.4; if echo probe > /dev/shm/child; then r=WIDENED; else r=STILL_DENIED; fi; echo "$r" > /workspace/detached.txt.tmp; mv /workspace/detached.txt.tmp /workspace/detached.txt' </dev/null >/dev/null 2>&1 &
		echo STARTED
	`)
	if !strings.Contains(started.Stdout, "STARTED") {
		t.Fatalf("could not start the detached child:\n%s\n%s", started.Stdout, started.Stderr)
	}
	detachedResult := filepath.Join(wsRoot, taskA, "detached.txt")
	deadline := time.Now().Add(20 * time.Second)
	for {
		body, err := os.ReadFile(detachedResult)
		if err == nil {
			if got := strings.TrimSpace(string(body)); got != "STILL_DENIED" {
				t.Fatalf("detached child result = %q, want STILL_DENIED", got)
			}
			break
		}
		if !os.IsNotExist(err) {
			t.Fatalf("read the detached child result: %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatal("the detached child did not report")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// 5) The operator opt-out is honored end to end: with ARTEX_LANDLOCK=off the
	//    runner passes --landlock=off and the same write succeeds.
	off := exec(offBackend, taskOff, "bash", "-c", "echo probe > /dev/shm/canary && echo SHM_OK")
	if !strings.Contains(off.Stdout, "SHM_OK") {
		t.Fatalf("landlock=off should allow the write:\nstdout:\n%s\nstderr:\n%s", off.Stdout, off.Stderr)
	}
}

// TestDockerLandlockModesOnUnsupportedKernel is the compatibility regression: it
// hides the Landlock syscalls from the worker with a seccomp profile, which is
// what a kernel older than 5.13 (or a runtime without Landlock) looks like to the
// wrapper. enforce must keep the command working and say so on stderr, required
// must fail closed with exit 126, and off must stay silent.
func TestDockerLandlockModesOnUnsupportedKernel(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 to run live Docker worker isolation tests")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI not available for the seccomp simulation")
	}
	dir := t.TempDir()
	profile := filepath.Join(dir, "no-landlock.json")
	probeScript := `if echo probe > /dev/shm/canary; then echo SHM_OK; else echo SHM_DENIED; fi`
	seccomp := `{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["landlock_create_ruleset","landlock_add_rule","landlock_restrict_self"],"action":"SCMP_ACT_ERRNO","errnoRet":38}]}`
	if err := os.WriteFile(profile, []byte(seccomp), 0o644); err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(dir, "workspace")
	if err := os.MkdirAll(ws, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(ws, 0o777)

	run := func(mode string) (stdout, stderr string, code int) {
		t.Helper()
		args := []string{
			"run", "--rm", "--read-only", "--cap-drop", "ALL",
			"--security-opt", "no-new-privileges:true",
			"--security-opt", "seccomp=" + profile,
			"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
			"--tmpfs", "/home/exec:rw,nosuid,size=64m,uid=10001,gid=10001,mode=0700",
			"-v", ws + ":/workspace:rw", "--user", "10001:10001", "-w", "/workspace",
			DefaultWorkerImage,
			"/usr/local/bin/artex-exec-wrap", "--landlock=" + mode, "5000", "--", "bash", "-c", probeScript,
		}
		cmd := exec.Command("docker", args...)
		var out, errBuf strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errBuf
		err := cmd.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatalf("docker run (--landlock=%s): %v\n%s", mode, err, errBuf.String())
		}
		return out.String(), errBuf.String(), code
	}

	// enforce: the host cannot enforce, so the command runs unconfined, warns,
	// and the task keeps working.
	out, errOut, code := run(LandlockEnforce)
	if code != 0 || !strings.Contains(out, "SHM_OK") {
		t.Fatalf("enforce must keep the command working (exit %d)\nstdout: %s\nstderr: %s", code, out, errOut)
	}
	// One labelled warning line on stderr, not a diagnostic block: the agent
	// must not read it as a command error.
	if !strings.Contains(errOut, landlock.DegradedNotice) || !strings.Contains(errOut, "WARNING") {
		t.Fatalf("enforce must mark the degradation:\n%s", errOut)
	}
	if strings.Count(errOut, "artex-exec-wrap:") != 1 {
		t.Fatalf("enforce must print exactly one wrapper line:\n%s", errOut)
	}

	// required: fail closed with the cause and the way out.
	out, errOut, code = run(LandlockRequired)
	if code != 126 || strings.Contains(out, "SHM_OK") {
		t.Fatalf("required must refuse the command (exit %d)\nstdout: %s\nstderr: %s", code, out, errOut)
	}
	if !strings.Contains(errOut, "refusing to run the command") || !strings.Contains(errOut, "ARTEX_LANDLOCK=enforce") {
		t.Fatalf("required must explain the refusal:\n%s", errOut)
	}

	// off: no policy, no warning.
	out, errOut, code = run(LandlockOff)
	if code != 0 || !strings.Contains(out, "SHM_OK") || strings.Contains(errOut, "artex-exec-wrap") {
		t.Fatalf("off must be silent (exit %d)\nstdout: %s\nstderr: %s", code, out, errOut)
	}
}
