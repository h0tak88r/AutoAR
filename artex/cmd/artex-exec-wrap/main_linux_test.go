//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/landlock"
)

// testMainEnv makes the test binary act as artex-exec-wrap instead of running
// the test suite, so the real command can be exercised without a build step.
const testMainEnv = "ARTEX_EXECWRAP_TEST_MAIN"

// stopAtStartEnv makes that process receive a SIGTERM as soon as it has forked
// its command (stopAtStart).
const stopAtStartEnv = "ARTEX_EXECWRAP_TEST_STOP_AT_START"

func TestMain(m *testing.M) {
	if os.Getenv(testMainEnv) == "1" {
		if os.Getenv(stopAtStartEnv) == "1" {
			stopAtStart()
		}
		os.Exit(run())
	}
	code := m.Run()
	cleanupCachedWrapper()
	os.Exit(code)
}

// stopAtStart sends this process a SIGTERM as soon as it has a child. cmd.Start
// is still waiting then: it returns once the child has become the command.
func stopAtStart() {
	go func() {
		for {
			if _, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil); err != syscall.ECHILD {
				break
			}
		}
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	}()
}

// TestExecModeAppliesWorkerPolicy is the normal-path and denial-path check for
// the supervised exec mode: a command that stays inside the policy runs, and a
// write outside it fails with EACCES. It uses /dev/shm because it is writable
// for the test user but neither writable nor executable in the worker policy.
func TestExecModeAppliesWorkerPolicy(t *testing.T) {
	t.Parallel()
	requireLandlock(t)
	shm := writableDevShmCanary(t)
	out := runWrapped(t, landlockEnforce, `
		if echo probe > "$SHM"; then echo SHM_WRITE_OK; else echo SHM_WRITE_DENIED; fi
		if echo probe > "$TMPFILE"; then echo TMP_WRITE_OK; echo kept > "$TMPFILE"; else echo TMP_WRITE_DENIED; fi
	`, map[string]string{"SHM": shm, "TMPFILE": writableTmpCanary(t)})
	if !strings.Contains(out, "SHM_WRITE_DENIED") {
		t.Fatalf("write outside the policy was allowed:\n%s", out)
	}
	if !strings.Contains(out, "TMP_WRITE_OK") {
		t.Fatalf("write inside the policy was denied:\n%s", out)
	}
}

// TestExecModeRequiredEnforces pins the strict mode: required denies the same
// write, so an operator who asks for the policy gets the same domain.
func TestExecModeRequiredEnforces(t *testing.T) {
	t.Parallel()
	requireLandlock(t)
	shm := writableDevShmCanary(t)
	out := runWrapped(t, landlockRequired, `if echo probe > "$SHM"; then echo SHM_WRITE_OK; else echo SHM_WRITE_DENIED; fi`, map[string]string{"SHM": shm})
	if !strings.Contains(out, "SHM_WRITE_DENIED") {
		t.Fatalf("required mode did not enforce the policy:\n%s", out)
	}
}

// TestExecModeWithoutFlagKeepsLegacyBehaviour is the compatibility guarantee:
// an invocation without the flag (an administrator's older MCP image, a
// hand-run wrapper) behaves exactly like the pre-Landlock wrapper.
func TestExecModeWithoutFlagKeepsLegacyBehaviour(t *testing.T) {
	t.Parallel()
	requireLandlock(t)
	shm := writableDevShmCanary(t)
	out := runWrapped(t, "", `echo probe > "$SHM" && echo SHM_WRITE_OK`, map[string]string{"SHM": shm})
	if !strings.Contains(out, "SHM_WRITE_OK") {
		t.Fatalf("a flag-less invocation must not confine the command:\n%s", out)
	}
}

// TestExecModeOffSkipsThePolicy pins the operator escape hatch: with off, the
// same write succeeds, so the flag is wired and not silently ignored.
func TestExecModeOffSkipsThePolicy(t *testing.T) {
	t.Parallel()
	requireLandlock(t)
	shm := writableDevShmCanary(t)
	out := runWrapped(t, landlockOff, `echo probe > "$SHM" && echo SHM_WRITE_OK`, map[string]string{"SHM": shm})
	if !strings.Contains(out, "SHM_WRITE_OK") {
		t.Fatalf("write with the policy off was denied:\n%s", out)
	}
}

// TestExecModePolicyIsInheritedByDetachedChild checks the property the policy
// exists for: a child that leaves the process group and outlives its parent
// keeps the domain. A retry cannot widen it because the restriction is part of
// the process, not of the wrapper.
func TestExecModePolicyIsInheritedByDetachedChild(t *testing.T) {
	t.Parallel()
	requireLandlock(t)
	shm := writableDevShmCanary(t)
	result := writableTmpCanary(t)
	// Write to a temporary name and rename it into place, so the reader below
	// never sees a half-written marker.
	runWrapped(t, landlockEnforce, `
		setsid bash -c 'sleep 0.3; if echo probe > "$SHM"; then echo WIDENED > "$RESULT.tmp"; else echo STILL_DENIED > "$RESULT.tmp"; fi; mv "$RESULT.tmp" "$RESULT"' </dev/null >/dev/null 2>&1 &
		echo started
	`, map[string]string{"SHM": shm, "RESULT": result})

	deadline := time.Now().Add(10 * time.Second)
	for {
		body, err := os.ReadFile(result)
		if err == nil {
			if strings.TrimSpace(string(body)) != "STILL_DENIED" {
				t.Fatalf("detached child result = %q, want STILL_DENIED", body)
			}
			return
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read the detached child result: %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatal("the detached child did not write its result")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// requireLandlock skips where the kernel cannot enforce a policy and fails when
// the check is explicitly requested with ARTEX_LANDLOCK_TEST=1.
func requireLandlock(t *testing.T) {
	t.Helper()
	if abi := landlock.ABI(); abi < 1 {
		skipOrFail(t, "Landlock is unavailable on this kernel: %v", landlock.ErrUnsupported)
	}
}

// skipOrFail skips an unavailable fixture, but fails when the check was
// requested explicitly: ARTEX_LANDLOCK_TEST=1 means "this host must be able to
// run every Landlock check", not "run the ones that happen to work".
func skipOrFail(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("ARTEX_LANDLOCK_TEST") == "1" {
		t.Fatalf(format+"; ARTEX_LANDLOCK_TEST=1 requires it", args...)
	}
	t.Skipf(format, args...)
}

// writableDevShmCanary returns a /dev/shm path the test user can write to
// before the policy is applied, so the denial below is the policy and not the
// filesystem.
func writableDevShmCanary(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/dev/shm", "artex-exec-wrap-test")
	if err != nil {
		skipOrFail(t, "/dev/shm is not writable here: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "canary")
}

// writableTmpCanary returns a not-yet-existing path under /tmp, which the
// worker policy keeps writable. t.TempDir follows $TMPDIR and may live outside
// the policy in CI, so the path is built explicitly.
func writableTmpCanary(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "artex-exec-wrap-test")
	if err != nil {
		skipOrFail(t, "no writable /tmp: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "canary")
}

var (
	cachedWrapperOnce sync.Once
	cachedWrapperPath string
	cachedWrapperSkip string
	cachedWrapperErr  error
)

func cleanupCachedWrapper() {
	if cachedWrapperPath != "" {
		_ = os.Remove(cachedWrapperPath)
	}
}

// copyWrapper copies the test binary under /tmp (which the worker policy lets
// execute) once per test process and returns the path.
func copyWrapper(t *testing.T) string {
	t.Helper()
	cachedWrapperOnce.Do(func() {
		src, err := os.Executable()
		if err != nil {
			cachedWrapperErr = err
			return
		}
		self, err := os.CreateTemp("/tmp", "artex-exec-wrap-test")
		if err != nil {
			cachedWrapperSkip = fmt.Sprintf("cannot place the wrapper under /tmp: %v", err)
			return
		}
		path := self.Name()
		if err := self.Close(); err != nil {
			_ = os.Remove(path)
			cachedWrapperErr = err
			return
		}
		binary, err := os.ReadFile(src)
		if err != nil {
			_ = os.Remove(path)
			cachedWrapperErr = err
			return
		}
		if err := os.WriteFile(path, binary, 0o755); err != nil {
			_ = os.Remove(path)
			cachedWrapperErr = err
			return
		}
		// WriteFile keeps the 0600 mode of the file CreateTemp made.
		if err := os.Chmod(path, 0o755); err != nil {
			_ = os.Remove(path)
			cachedWrapperErr = err
			return
		}
		// A noexec /tmp would fail the supervisor itself before any policy is
		// involved; detect that once so the failure is not blamed on the policy.
		probe := exec.Command(path, "--landlock=off", "5000", "--", "true")
		probe.Dir = "/tmp"
		probe.Env = append(os.Environ(), testMainEnv+"=1")
		if out, err := probe.CombinedOutput(); err != nil {
			_ = os.Remove(path)
			if errors.Is(err, os.ErrPermission) {
				cachedWrapperSkip = fmt.Sprintf("/tmp is not executable for the wrapper fixture: %v", err)
				return
			}
			cachedWrapperErr = fmt.Errorf("wrapper fixture probe failed: %v\n%s", err, out)
			return
		}
		cachedWrapperPath = path
	})
	if cachedWrapperSkip != "" {
		skipOrFail(t, "%s", cachedWrapperSkip)
	}
	if cachedWrapperErr != nil {
		t.Fatal(cachedWrapperErr)
	}
	return cachedWrapperPath
}

// runWrappedPrepared runs the wrapper copy with args and env.
func runWrappedPrepared(t *testing.T, args []string, env map[string]string) string {
	t.Helper()
	self := copyWrapper(t)
	cmd := exec.Command(self, args...)
	cmd.Dir = "/tmp"
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/tmp",
		testMainEnv + "=1",
	}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("artex-exec-wrap %v failed: %v\nstdout:\n%s\nstderr:\n%s", args, err, out, stderr.String())
	}
	return string(out) + stderr.String()
}

// runWrapped runs the wrapper with one policy mode and a bash script.
func runWrapped(t *testing.T, mode, script string, env map[string]string) string {
	t.Helper()
	args := []string{}
	if mode != "" {
		args = append(args, "--landlock="+mode)
	}
	args = append(args, "30000", "--", "bash", "-c", script)
	return runWrappedPrepared(t, args, env)
}

// runWrappedArgs runs the wrapper with extra leading flags before the timeout.
func runWrappedArgs(t *testing.T, flags []string, timeoutMS int, script string, env map[string]string) string {
	t.Helper()
	args := append(append([]string{}, flags...), strconv.Itoa(timeoutMS), "--", "bash", "-c", script)
	return runWrappedPrepared(t, args, env)
}

// runWrappedRaw returns the combined output and exit code of an invocation that
// is expected to fail.
func runWrappedRaw(t *testing.T, args []string) (string, int) {
	t.Helper()
	self := copyWrapper(t)
	cmd := exec.Command(self, args...)
	cmd.Dir = "/tmp"
	cmd.Env = append(os.Environ(), testMainEnv+"=1")
	out, err := cmd.CombinedOutput()
	code := 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatalf("wrapper %v: %v\n%s", args, err, out)
	}
	return string(out), code
}

func TestNoArgsPrintsUsage(t *testing.T) {
	t.Parallel()
	out, code := runWrappedRaw(t, nil)
	if code != 2 || !strings.Contains(out, "usage: artex-exec-wrap") || strings.Contains(out, "panic:") {
		t.Fatalf("no arguments: exit %d\n%s", code, out)
	}
}

func TestInvalidDirectoryGrantFailsClosed(t *testing.T) {
	t.Parallel()
	requireLandlock(t)
	// TMPDIR can be under a reserved root, which fails argument parsing first.
	dir, err := os.MkdirTemp("/tmp", "artex-grant-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	file := filepath.Join(dir, "fixture")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink("/proc", link); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		path string
	}{
		{"file", file},
		{"file_child", filepath.Join(file, "child")},
		{"symlink", link},
		{"symlink_child", filepath.Join(link, "sys")},
	}
	for _, mode := range []string{"enforce", "required"} {
		for _, tc := range cases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				out, code := runWrappedRaw(t, []string{"--landlock=" + mode, "--allow-read=" + tc.path, "5000", "--", "true"})
				if code != 126 || !strings.Contains(out, "refusing to run the command: invalid filesystem grant") {
					t.Errorf("%s with %s: exit %d\n%s", mode, tc.path, code, out)
				}
			})
		}
	}
}

func TestAbsentGrantPreservesConfinement(t *testing.T) {
	t.Parallel()
	requireLandlock(t)
	for _, mode := range []string{"enforce", "required"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			dir, err := os.MkdirTemp("/var/tmp", "grant-fixture-")
			if err != nil {
				skipOrFail(t, "cannot create private fixture: %v", err)
			}
			t.Cleanup(func() { os.RemoveAll(dir) })
			allowed := filepath.Join(dir, "allowed")
			if err := os.Mkdir(allowed, 0o700); err != nil {
				t.Fatal(err)
			}
			missing := filepath.Join(dir, "absent")
			// An absent child must never result in a grant on its parent.
			flags := []string{"--landlock=" + mode, "--allow-write=" + missing, "--allow-write=" + allowed}
			out := runWrappedArgs(t, flags, 5000, `printf ok > "$DIR/allowed/check" && ! printf no > "$DIR/denied"`, map[string]string{"DIR": dir})
			if !strings.Contains(out, `skipping absent directory grant "`+missing+`"`) {
				t.Fatalf("missing grant diagnostic: %s", out)
			}
			if _, err := os.Stat(filepath.Join(dir, "denied")); !os.IsNotExist(err) {
				t.Fatalf("parent should remain read-only: %v", err)
			}
		})
	}
}

// /var/tmp is writable by ordinary users but read-only under the base policy.
// A default t.TempDir under /tmp would already be writable under both policies.
func TestExecModeGrantOpensAPath(t *testing.T) {
	t.Parallel()
	requireLandlock(t)
	const script = `printf granted > "$FILE" || echo WRITE_DENIED`
	newGrantDir := func(t *testing.T) (string, string, map[string]string) {
		t.Helper()
		dir, err := os.MkdirTemp("/var/tmp", "artex-grant-test-")
		if err != nil {
			skipOrFail(t, "cannot create private grant fixture: %v", err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		file := filepath.Join(dir, "data.txt")
		return dir, file, map[string]string{"FILE": file}
	}
	t.Run("without_grant", func(t *testing.T) {
		t.Parallel()
		_, file, env := newGrantDir(t)
		without := runWrapped(t, landlockRequired, script, env)
		if _, err := os.Stat(file); !os.IsNotExist(err) || !strings.Contains(without, "WRITE_DENIED") {
			t.Fatalf("expected denied write without a grant: %v\n%s", err, without)
		}
	})
	t.Run("read_only_grant", func(t *testing.T) {
		t.Parallel()
		dir, file, env := newGrantDir(t)
		readOnly := runWrappedArgs(t, []string{"--landlock=required", "--allow-read=" + dir}, 30000, script, env)
		if _, err := os.Stat(file); !os.IsNotExist(err) || !strings.Contains(readOnly, "WRITE_DENIED") {
			t.Fatalf("expected denied write with a read-only grant: %v\n%s", err, readOnly)
		}
	})
	t.Run("write_grant", func(t *testing.T) {
		t.Parallel()
		dir, file, env := newGrantDir(t)
		with := runWrappedArgs(t, []string{"--landlock=required", "--allow-write=" + dir}, 30000, script, env)
		if data, err := os.ReadFile(file); err != nil || string(data) != "granted" {
			t.Fatalf("expected write with a directory grant: %v\n%s", err, with)
		}
	})
	t.Run("refused_grant", func(t *testing.T) {
		t.Parallel()
		// A refused path is a runner bug, refused before the policy is built.
		out, code := runWrappedRaw(t, []string{"--landlock=" + landlockEnforce, "--allow-read=/data/panel", "30000", "--", "true"})
		if code != 2 || !strings.Contains(out, "may not be granted") {
			t.Fatalf("refused grant: exit %d\n%s", code, out)
		}
	})
}

func TestKillExecStopsOnlyTargetCommandAndLeavesSiblingAlive(t *testing.T) {
	t.Parallel()
	self := copyWrapper(t)
	const idA = "11111111111111112222222222222222"
	const idB = "33333333333333334444444444444444"
	markerA := writableTmpCanary(t)
	markerB := writableTmpCanary(t)

	cmdA := exec.Command(self, "--landlock=off", "--exec-id="+idA, "30000", "--", "bash", "-c", `echo partialA; trap '' TERM; touch "$M"; sleep 30`)
	cmdA.Dir = "/tmp"
	cmdA.Env = append(os.Environ(), testMainEnv+"=1", "M="+markerA)
	var outA strings.Builder
	cmdA.Stdout = &outA
	cmdA.Stderr = &outA
	if err := cmdA.Start(); err != nil {
		t.Fatal(err)
	}

	cmdB := exec.Command(self, "--landlock=off", "--exec-id="+idB, "30000", "--", "bash", "-c", `touch "$M"; sleep 2.5; echo sibling_ok`)
	cmdB.Dir = "/tmp"
	cmdB.Env = append(os.Environ(), testMainEnv+"=1", "M="+markerB)
	var outB strings.Builder
	cmdB.Stdout = &outB
	cmdB.Stderr = &outB
	if err := cmdB.Start(); err != nil {
		_ = cmdA.Process.Kill()
		t.Fatal(err)
	}

	// Wait until both commands have started.
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, errA := os.Stat(markerA)
		_, errB := os.Stat(markerB)
		if errA == nil && errB == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmdA.Process.Kill()
			_ = cmdB.Process.Kill()
			t.Fatal("timed out waiting for wrapped commands to start")
		}
		time.Sleep(20 * time.Millisecond)
	}

	killCmd := exec.Command(self, "--kill-exec", idA)
	killCmd.Dir = "/tmp"
	killCmd.Env = append(os.Environ(), testMainEnv+"=1")
	if kout, err := killCmd.CombinedOutput(); err != nil {
		_ = cmdA.Process.Kill()
		_ = cmdB.Process.Kill()
		t.Fatalf("--kill-exec failed: %v\n%s", err, kout)
	}

	errA := cmdA.Wait()
	var exitA *exec.ExitError
	if !errors.As(errA, &exitA) || exitA.ExitCode() != 143 {
		t.Fatalf("command A wait = %v, want exit 143; out=%q", errA, outA.String())
	}
	if !strings.Contains(outA.String(), "partialA") {
		t.Fatalf("command A lost partial output: %q", outA.String())
	}

	if errB := cmdB.Wait(); errB != nil {
		t.Fatalf("sibling command B failed: %v; out=%q", errB, outB.String())
	}
	if !strings.Contains(outB.String(), "sibling_ok") {
		t.Fatalf("sibling command B output = %q, want sibling_ok", outB.String())
	}
}

// TestKillExecTerminatesReparentedTermIgnoringDescendant verifies that when a
// supervised shell exits on SIGTERM while a background child ignores SIGTERM
// (getting reparented to PID 1 / a subreaper), --kill-exec continues tracking
// the surviving descendant, escalates it to SIGKILL, and does not return
// success while it is still alive.
func TestKillExecTerminatesReparentedTermIgnoringDescendant(t *testing.T) {
	t.Parallel()
	self := copyWrapper(t)
	const idA = "aaaaaaaaaaaaaaaa1111111111111111"
	const idB = "bbbbbbbbbbbbbbbb2222222222222222"
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "bg.pid")
	readyFile := filepath.Join(dir, "ready")
	afterFile := filepath.Join(dir, "after_cancel")
	markerB := filepath.Join(dir, "sibling_ready")

	// Direct child exits promptly on SIGTERM while its background child (in its
	// own session when setsid is available) ignores SIGTERM and stays blocked
	// well past the readiness and cancellation budgets so afterFile is written
	// only if cancellation fails.
	scriptA := `
		bg='trap "" TERM; echo $$ > "$PID_FILE"; : > "$READY_FILE"; sleep 15; : > "$AFTER_FILE"'
		if command -v setsid >/dev/null 2>&1; then
			setsid sh -c "$bg" </dev/null >/dev/null 2>&1 &
		else
			sh -c "$bg" </dev/null >/dev/null 2>&1 &
		fi
		trap 'exit 0' TERM
		while true; do sleep 0.1; done
	`
	cmdA := exec.Command(self, "--landlock=off", "--exec-id="+idA, "30000", "--", "bash", "-c", scriptA)
	cmdA.Dir = "/tmp"
	cmdA.Env = append(os.Environ(), testMainEnv+"=1",
		"PID_FILE="+pidFile,
		"READY_FILE="+readyFile,
		"AFTER_FILE="+afterFile,
	)
	if err := cmdA.Start(); err != nil {
		t.Fatal(err)
	}

	cmdB := exec.Command(self, "--landlock=off", "--exec-id="+idB, "30000", "--", "bash", "-c", `: > "$M"; sleep 2.5; echo sibling_ok`)
	cmdB.Dir = "/tmp"
	cmdB.Env = append(os.Environ(), testMainEnv+"=1", "M="+markerB)
	var outB strings.Builder
	cmdB.Stdout = &outB
	cmdB.Stderr = &outB
	if err := cmdB.Start(); err != nil {
		_ = cmdA.Process.Kill()
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		_, errA := os.Stat(readyFile)
		_, errB := os.Stat(markerB)
		if errA == nil && errB == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmdA.Process.Kill()
			_ = cmdB.Process.Kill()
			t.Fatal("timed out waiting for wrapped commands to start")
		}
		time.Sleep(20 * time.Millisecond)
	}

	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		_ = cmdA.Process.Kill()
		_ = cmdB.Process.Kill()
		t.Fatalf("read bg pid: %v", err)
	}
	bgPID, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || bgPID <= 1 {
		_ = cmdA.Process.Kill()
		_ = cmdB.Process.Kill()
		t.Fatalf("invalid bg pid %q: %v", string(rawPID), err)
	}

	killCmd := exec.Command(self, "--kill-exec", idA)
	killCmd.Dir = "/tmp"
	killCmd.Env = append(os.Environ(), testMainEnv+"=1")
	if kout, err := killCmd.CombinedOutput(); err != nil {
		_ = syscall.Kill(bgPID, syscall.SIGKILL)
		_ = cmdA.Process.Kill()
		_ = cmdB.Process.Kill()
		t.Fatalf("--kill-exec failed: %v\n%s", err, kout)
	}

	_ = cmdA.Wait()
	// Verify the background process is gone (or at most a zombie awaiting init
	// reap) immediately after --kill-exec returns 0.
	alive := true
	reapDeadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(reapDeadline) {
		if err := syscall.Kill(bgPID, 0); errors.Is(err, syscall.ESRCH) {
			alive = false
			break
		}
		if st, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(bgPID), "status")); err == nil &&
			(strings.Contains(string(st), "State:\tZ") || strings.Contains(string(st), "State:\tX")) {
			alive = false
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if alive {
		_ = syscall.Kill(bgPID, syscall.SIGKILL)
		t.Fatalf("background descendant pid %d still alive after --kill-exec returned 0", bgPID)
	}

	if errB := cmdB.Wait(); errB != nil {
		t.Fatalf("sibling command B failed: %v; out=%q", errB, outB.String())
	}
	if !strings.Contains(outB.String(), "sibling_ok") {
		t.Fatalf("sibling command B output = %q, want sibling_ok", outB.String())
	}
	if _, err := os.Stat(afterFile); !os.IsNotExist(err) {
		t.Fatalf("reparented descendant wrote %s after --kill-exec", afterFile)
	}
}

// TestKillExecTerminatesDescendantWithForeignExecIDArg verifies that a target
// descendant carrying another execution's --exec-id argument in its cmdline is
// still terminated while the true sibling execution remains unaffected.
func TestKillExecTerminatesDescendantWithForeignExecIDArg(t *testing.T) {
	t.Parallel()
	self := copyWrapper(t)
	const idA = "cccccccccccccccc1111111111111111"
	const idB = "dddddddddddddddd2222222222222222"
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "bg.pid")
	readyFile := filepath.Join(dir, "ready")
	afterFile := filepath.Join(dir, "after_cancel")
	markerB := filepath.Join(dir, "sibling_ready")

	scriptA := `
		bg='trap "" TERM; echo $$ > "$PID_FILE"; : > "$READY_FILE"; sleep 15; : > "$AFTER_FILE"'
		if command -v setsid >/dev/null 2>&1; then
			setsid sh -c "$bg" sh "--exec-id=$ID_B" </dev/null >/dev/null 2>&1 &
		else
			sh -c "$bg" sh "--exec-id=$ID_B" </dev/null >/dev/null 2>&1 &
		fi
		trap 'exit 0' TERM
		while true; do sleep 0.1; done
	`
	cmdA := exec.Command(self, "--landlock=off", "--exec-id="+idA, "30000", "--", "bash", "-c", scriptA)
	cmdA.Dir = "/tmp"
	cmdA.Env = append(os.Environ(), testMainEnv+"=1",
		"ID_B="+idB,
		"PID_FILE="+pidFile,
		"READY_FILE="+readyFile,
		"AFTER_FILE="+afterFile,
	)
	if err := cmdA.Start(); err != nil {
		t.Fatal(err)
	}

	cmdB := exec.Command(self, "--landlock=off", "--exec-id="+idB, "30000", "--", "bash", "-c", `: > "$M"; sleep 2.5; echo sibling_ok`)
	cmdB.Dir = "/tmp"
	cmdB.Env = append(os.Environ(), testMainEnv+"=1", "M="+markerB)
	var outB strings.Builder
	cmdB.Stdout = &outB
	cmdB.Stderr = &outB
	if err := cmdB.Start(); err != nil {
		_ = cmdA.Process.Kill()
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		_, errA := os.Stat(readyFile)
		_, errB := os.Stat(markerB)
		if errA == nil && errB == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmdA.Process.Kill()
			_ = cmdB.Process.Kill()
			t.Fatal("timed out waiting for wrapped commands to start")
		}
		time.Sleep(20 * time.Millisecond)
	}

	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		_ = cmdA.Process.Kill()
		_ = cmdB.Process.Kill()
		t.Fatalf("read bg pid: %v", err)
	}
	bgPID, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || bgPID <= 1 {
		_ = cmdA.Process.Kill()
		_ = cmdB.Process.Kill()
		t.Fatalf("invalid bg pid %q: %v", string(rawPID), err)
	}

	killCmd := exec.Command(self, "--kill-exec", idA)
	killCmd.Dir = "/tmp"
	killCmd.Env = append(os.Environ(), testMainEnv+"=1")
	if kout, err := killCmd.CombinedOutput(); err != nil {
		_ = syscall.Kill(bgPID, syscall.SIGKILL)
		_ = cmdA.Process.Kill()
		_ = cmdB.Process.Kill()
		t.Fatalf("--kill-exec failed: %v\n%s", err, kout)
	}

	_ = cmdA.Wait()
	alive := true
	reapDeadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(reapDeadline) {
		if err := syscall.Kill(bgPID, 0); errors.Is(err, syscall.ESRCH) {
			alive = false
			break
		}
		if st, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(bgPID), "status")); err == nil &&
			(strings.Contains(string(st), "State:\tZ") || strings.Contains(string(st), "State:\tX")) {
			alive = false
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if alive {
		_ = syscall.Kill(bgPID, syscall.SIGKILL)
		t.Fatalf("descendant pid %d with foreign --exec-id still alive after --kill-exec returned 0", bgPID)
	}

	if errB := cmdB.Wait(); errB != nil {
		t.Fatalf("sibling command B failed: %v; out=%q", errB, outB.String())
	}
	if !strings.Contains(outB.String(), "sibling_ok") {
		t.Fatalf("sibling command B output = %q, want sibling_ok", outB.String())
	}
	if _, err := os.Stat(afterFile); !os.IsNotExist(err) {
		t.Fatalf("descendant with foreign --exec-id wrote %s after --kill-exec", afterFile)
	}
}

// A stop that arrives while the command is starting must end the command too,
// not only the launcher: nothing else would stop it afterwards.
func TestStopDuringTheStartEndsTheCommand(t *testing.T) {
	t.Parallel()
	self := copyWrapper(t)
	for i := range 3 {
		t.Run(fmt.Sprintf("run_%d", i), func(t *testing.T) {
			t.Parallel()
			marker := filepath.Join(t.TempDir(), "survived")
			cmd := exec.Command(self, "--landlock=off", "30000", "--", "sh", "-c", `sleep 0.5; : > "$M"; sleep 30`)
			cmd.Dir = "/tmp"
			cmd.Env = append(os.Environ(), testMainEnv+"=1", stopAtStartEnv+"=1", "M="+marker)
			err := cmd.Run()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 143 {
				t.Errorf("run %d: launcher ended with %v, want exit status 143", i, err)
			}
			time.Sleep(time.Second)
			if _, err := os.Stat(marker); err == nil {
				t.Fatalf("run %d: the command went on after its launcher was stopped", i)
			}
		})
	}
}
