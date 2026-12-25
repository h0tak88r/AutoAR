package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func execCmd(create map[string]any) []string {
	raw, _ := create["Cmd"].([]any)
	cmd := make([]string, 0, len(raw))
	for _, v := range raw {
		s, _ := v.(string)
		cmd = append(cmd, s)
	}
	return cmd
}

// Per-intent /workspace/iN directories do not exist until something creates
// them, and Docker fails the exec create with an OCI chdir error when the
// requested working directory is missing. The runner must create the
// directory inside the worker before the real command runs.
func TestExecCreatesPerIntentWorkdirBeforeCommand(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	res, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code = %d", res.ExitCode)
	}
	if len(f.execCreates) != 2 {
		t.Fatalf("expected a mkdir exec plus the real exec, got %d exec creates", len(f.execCreates))
	}
	mkdir := f.execCreates[0]
	if got := strings.Join(execCmd(mkdir), " "); got != "/usr/local/bin/artex-exec-wrap --landlock=enforce 8000 -- mkdir -p -- /workspace/i8" {
		t.Fatalf("first exec Cmd = %q, want the mkdir wrapped under the default enforce policy", got)
	}
	if mkdir["WorkingDir"] != "/workspace" {
		t.Fatalf("mkdir WorkingDir = %v, want /workspace", mkdir["WorkingDir"])
	}
	if mkdir["User"] != fmt.Sprintf("%d:%d", WorkerUID, WorkerGID) {
		t.Fatalf("mkdir User = %v, want %d:%d", mkdir["User"], WorkerUID, WorkerGID)
	}
	real := f.execCreates[1]
	if real["WorkingDir"] != "/workspace/i8" {
		t.Fatalf("real exec WorkingDir = %v, want /workspace/i8", real["WorkingDir"])
	}
	if cmd := execCmd(real); len(cmd) == 0 || cmd[len(cmd)-1] != "true" {
		t.Fatalf("real exec Cmd = %v, want it to end with the requested argv", cmd)
	}
}

// The shared /workspace root always exists, so no mkdir exec should run for
// it (and the MCP bridge path keeps its single exec).
func TestExecSkipsMkdirForWorkspaceRoot(t *testing.T) {
	for _, workdir := range []string{"", "/workspace"} {
		f := &fakeDocker{}
		b := newFakeDockerBackend(t, f)
		tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
		tc.scopeHash = scopeFingerprint(nil, nil, nil)

		if _, err := b.Exec(context.Background(), "t1", ExecRequest{
			Argv:      []string{"true"},
			Workdir:   workdir,
			TimeoutMS: 1000,
		}); err != nil {
			t.Fatalf("workdir %q: Exec: %v", workdir, err)
		}
		if len(f.execCreates) != 1 {
			t.Fatalf("workdir %q: expected exactly 1 exec create, got %d", workdir, len(f.execCreates))
		}
	}
}

// A mkdir that Docker refuses must fail the exec closed: the real command
// never runs, and the worker is left alone (no cleanup delete).
func TestExecFailsClosedWhenMkdirFails(t *testing.T) {
	f := &fakeDocker{failExecCreateAt: 1}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err == nil {
		t.Fatal("Exec reported success although the workdir mkdir failed")
	}
	if !strings.Contains(err.Error(), "/workspace/i8") {
		t.Fatalf("error does not name the missing workdir: %v", err)
	}
	if len(f.execCreates) != 1 {
		t.Fatalf("real command ran after a failed mkdir: %d exec creates", len(f.execCreates))
	}
	if tc.workerID != "worker-1" || f.seen("DELETE /containers/worker-1") {
		t.Fatal("failed mkdir removed or lost the worker")
	}
}

// A workdir that only looks like it is under /workspace must never get a
// directory created outside it, and the real command must not run either:
// the exec fails closed before any exec create reaches Docker.
func TestExecRejectsWorkdirOutsideWorkspace(t *testing.T) {
	for _, workdir := range []string{"/workspace/../tmp/foo", "/workspace/i8/../../tmp/foo", "/tmp/foo"} {
		f := &fakeDocker{}
		b := newFakeDockerBackend(t, f)
		tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
		tc.scopeHash = scopeFingerprint(nil, nil, nil)

		_, err := b.Exec(context.Background(), "t1", ExecRequest{
			Argv:      []string{"true"},
			Workdir:   workdir,
			TimeoutMS: 1000,
		})
		if err == nil {
			t.Fatalf("workdir %q: Exec reported success for a path outside /workspace", workdir)
		}
		if !strings.Contains(err.Error(), "outside /workspace") {
			t.Fatalf("workdir %q: error does not say the path is outside /workspace: %v", workdir, err)
		}
		if len(f.execCreates) != 0 {
			t.Fatalf("workdir %q: %d exec creates reached Docker, want none", workdir, len(f.execCreates))
		}
	}
}

// The mkdir argv carries the cleaned path, so redundant separators and dot
// segments in the requested workdir do not reach the worker as-is.
func TestExecMkdirUsesCleanedWorkdir(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	if _, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace//i8/./sub/../sub2",
		TimeoutMS: 1000,
	}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if len(f.execCreates) != 2 {
		t.Fatalf("expected a mkdir exec plus the real exec, got %d exec creates", len(f.execCreates))
	}
	if got := strings.Join(execCmd(f.execCreates[0]), " "); got != "/usr/local/bin/artex-exec-wrap --landlock=enforce 8000 -- mkdir -p -- /workspace/i8/sub2" {
		t.Fatalf("first exec Cmd = %q, want the wrapped mkdir of the cleaned path", got)
	}
}

// An error response from the mkdir exec inspect must surface as the HTTP
// status, not as a made-up exit code, and the real command must not run.
func TestExecMkdirInspectErrorReportsHTTPStatus(t *testing.T) {
	f := &fakeDocker{inspectCode: 500, inspectBody: `{"message":"inspect boom"}`}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err == nil {
		t.Fatal("Exec reported success although the mkdir inspect failed")
	}
	if !strings.Contains(err.Error(), "HTTP 500") || !strings.Contains(err.Error(), "inspect boom") {
		t.Fatalf("error does not report the inspect HTTP status and body: %v", err)
	}
	if strings.Contains(err.Error(), "exited -1") {
		t.Fatalf("error masks the HTTP failure as an exit code: %v", err)
	}
	if len(f.execCreates) != 1 {
		t.Fatalf("real command ran after a failed mkdir inspect: %d exec creates", len(f.execCreates))
	}
	// The inspect was lost, so the setup process cannot be proven stopped:
	// the captured worker must be cleaned up, as on the command path.
	if tc.workerID != "" || !f.seen("DELETE /containers/worker-1") {
		t.Fatal("lost mkdir inspect did not clean up the captured worker")
	}
}

// The mkdir that prepares the workdir is a write performed on the task's
// behalf, so it must run under the same filesystem policy as the command
// itself: a bare mkdir would follow a task-writable symlink out of
// /workspace and create the directory in worker-local storage the policy
// protects (for example /dev/shm). The setup exec therefore goes through
// artex-exec-wrap with the same mode and path grants as the real exec.
func TestExecWorkdirMkdirRunsUnderLandlockPolicy(t *testing.T) {
	for _, mode := range []string{LandlockEnforce, LandlockRequired, LandlockOff} {
		f := &fakeDocker{}
		b := newFakeDockerBackendWithConfig(t, DockerConfig{Landlock: mode}, f)
		tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
		tc.scopeHash = scopeFingerprint(nil, nil, nil)

		if _, err := b.Exec(context.Background(), "t1", ExecRequest{
			Argv:       []string{"true"},
			Workdir:    "/workspace/i8",
			TimeoutMS:  1000,
			PathGrants: []PathGrant{{Path: "/srv/data", Access: PathGrantWrite}},
		}); err != nil {
			t.Fatalf("mode %s: Exec: %v", mode, err)
		}
		if len(f.execCreates) != 2 {
			t.Fatalf("mode %s: expected a mkdir exec plus the real exec, got %d exec creates", mode, len(f.execCreates))
		}
		want := "/usr/local/bin/artex-exec-wrap --landlock=" + mode + " --allow-write=/srv/data 8000 -- mkdir -p -- /workspace/i8"
		if got := strings.Join(execCmd(f.execCreates[0]), " "); got != want {
			t.Fatalf("mode %s: mkdir exec Cmd = %q, want %q", mode, got, want)
		}
		if got := strings.Join(execCmd(f.execCreates[1]), " "); !strings.Contains(got, "--landlock="+mode+" --allow-write=/srv/data") {
			t.Fatalf("mode %s: real exec Cmd = %q, want the same policy flags as the mkdir", mode, got)
		}
	}
}

// With ARTEX_LANDLOCK=required and no enforceable policy, artex-exec-wrap
// refuses before running its argv. Because the mkdir itself goes through
// the wrapper, that refusal happens before any directory is created: the
// setup write is never committed and the real command never runs. It must
// surface exactly as the same refusal would from the command itself, an
// exit 126 exec result, not as a backend error: the runner maps a backend
// error to HTTP 500, the client labels that runner unavailability, and the
// panel pauses the whole task, including independent work that never
// needed the nested workdir.
func TestExecWorkdirMkdirRequiredRefusalFailsBeforeCommand(t *testing.T) {
	refusal := "artex-exec-wrap: refusing to run the command: cannot enforce the filesystem policy (landlock: not supported by this kernel)\n"
	var stream bytes.Buffer
	stream.Write([]byte{2, 0, 0, 0})
	_ = binary.Write(&stream, binary.BigEndian, uint32(len(refusal)))
	stream.WriteString(refusal)
	f := &fakeDocker{execExitCode: 126, execStream: stream.Bytes()}
	b := newFakeDockerBackendWithConfig(t, DockerConfig{Landlock: LandlockRequired}, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	res, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err != nil {
		t.Fatalf("a confirmed policy refusal must be a command result, not a backend error: %v", err)
	}
	if res.ExitCode != 126 || res.Stderr != refusal {
		t.Fatalf("result = %+v, want exit 126 with the wrapper refusal as stderr", res)
	}
	if len(f.execCreates) != 1 {
		t.Fatalf("real command ran after the policy refused the mkdir: %d exec creates", len(f.execCreates))
	}
	if got := strings.Join(execCmd(f.execCreates[0]), " "); !strings.Contains(got, "--landlock=required") {
		t.Fatalf("mkdir exec Cmd = %q, want it wrapped with --landlock=required", got)
	}
	// The setup process was proven stopped before any mutation, so the
	// worker is left alone for independent work.
	if tc.workerID != "worker-1" || f.seen("DELETE /containers/worker-1") {
		t.Fatal("refused mkdir removed or lost the worker")
	}
}

// The same contract at the HTTP boundary the panel uses: 200 with exit 126,
// not a 500 that IsUnavailable would turn into a paused task.
func TestRunnerClientReportsWorkdirPolicyRefusalAsCommandFailure(t *testing.T) {
	refusal := "artex-exec-wrap: refusing to run the command: cannot enforce the filesystem policy (landlock: not supported by this kernel)\n"
	f := &fakeDocker{execExitCode: 126, execStream: dockerStderrFrame(refusal)}
	b := newFakeDockerBackendWithConfig(t, DockerConfig{Landlock: LandlockRequired}, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)
	rs, err := NewRunnerServer("tok", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(rs.Handler())
	defer hs.Close()

	res, err := NewClient(hs.URL, "tok").Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err != nil {
		t.Fatalf("client.Exec: %v (IsUnavailable=%v)", err, IsUnavailable(err))
	}
	if res.ExitCode != 126 || !strings.Contains(res.Stderr, "cannot enforce the filesystem policy") {
		t.Fatalf("result = %+v, want exit 126 with the cause", res)
	}
	if len(f.execCreates) != 1 {
		t.Fatalf("real command ran after the policy refused the mkdir: %d exec creates", len(f.execCreates))
	}
}

// A setup process proven stopped with a nonzero exit is a command result,
// not a backend error, policy refusal or not: the runner maps a backend
// error to HTTP 500, the client labels that runner unavailability, and the
// panel pauses the whole task, including independent root-workdir work.
// That holds when the worker image cannot resolve mkdir at all (exit 127,
// even if the directory already exists) and for an ordinary mkdir denial.
// The result is exit 126 with the setup failure named in stderr, so it is
// never dressed up as the command's own exit code, and the real command
// never runs. Failures that cannot prove the setup stopped (a lost start
// acknowledgement, a broken stream, a lost inspect) stay backend errors
// with worker cleanup, as the tests below pin.
func TestExecWorkdirSetupFailureWithoutPolicyRefusalIsExecResult(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   int
		stderr string
	}{
		{"mkdir not resolvable in worker image", 127, "artex-exec-wrap: exec mkdir: executable file not found in $PATH\n"},
		{"exit 126 without refusal marker", 126, "bash: /usr/local/bin/helper: cannot execute\n"},
		{"mkdir failure echoing refusal text", 1, "mkdir: cannot create directory '/workspace/artex-exec-wrap: refusing to run the command': Permission denied\n"},
		{"ordinary mkdir denial", 1, "mkdir: cannot create directory '/workspace/i8': Permission denied\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDocker{execExitCode: tc.code, execStream: dockerStderrFrame(tc.stderr)}
			b := newFakeDockerBackendWithConfig(t, DockerConfig{Landlock: LandlockRequired}, f)
			seeded := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
			seeded.scopeHash = scopeFingerprint(nil, nil, nil)

			res, err := b.Exec(context.Background(), "t1", ExecRequest{
				Argv:      []string{"true"},
				Workdir:   "/workspace/i8",
				TimeoutMS: 1000,
			})
			if err != nil {
				t.Fatalf("proven-stopped setup failure must be a command result, not a backend error: %v", err)
			}
			if res.ExitCode != 126 {
				t.Fatalf("exit code = %d, want 126 for a command that never started", res.ExitCode)
			}
			if !strings.Contains(res.Stderr, "workdir setup") || !strings.Contains(res.Stderr, strings.TrimSpace(tc.stderr)) {
				t.Fatalf("stderr does not name the setup failure and its cause: %q", res.Stderr)
			}
			if len(f.execCreates) != 1 {
				t.Fatalf("real command ran after a failed mkdir: %d exec creates", len(f.execCreates))
			}
			if seeded.workerID != "worker-1" || f.seen("DELETE /containers/worker-1") {
				t.Fatal("proven-stopped setup removed or lost the worker")
			}
		})
	}
}

// The setup mkdir runs with the command's request environment, the same
// environment the command itself would get: setup must not depend on the
// worker image's default environment alone when the request carries one
// that makes the difference. The environment is already validated (PATH,
// loader and shell hooks are reserved), and it reaches the same worker as
// the same user, so forwarding it grants setup nothing new.
func TestExecWorkdirSetupGetsCommandEnv(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	if _, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
		Env:       map[string]string{"FOO": "bar", "BAZ": "qux"},
	}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if len(f.execCreates) != 2 {
		t.Fatalf("expected a mkdir exec plus the real exec, got %d exec creates", len(f.execCreates))
	}
	envOf := func(create map[string]any) string {
		raw, _ := create["Env"].([]any)
		parts := make([]string, 0, len(raw))
		for _, v := range raw {
			s, _ := v.(string)
			parts = append(parts, s)
		}
		return strings.Join(parts, " ")
	}
	if got, want := envOf(f.execCreates[0]), envOf(f.execCreates[1]); got != want || got != "BAZ=qux FOO=bar" {
		t.Fatalf("mkdir Env = %q, real exec Env = %q, want both to carry the request environment", got, want)
	}
}

// Pause cancels the task context and separately calls Kill. If the Kill
// sweep finishes after the setup mkdir has stopped but before the real
// command starts, the sweep leaves the same worker available, so the
// runner must recheck admission at the handoff instead of launching the
// command on its captured worker ID after the sweep. The sweep here runs
// while the setup inspect is in flight, the ordering where setup is done
// and the requested command is still pending.
func TestExecDoesNotStartCommandAfterKillSweepDuringSetup(t *testing.T) {
	f := &fakeDocker{}
	var b *DockerBackend
	var swept atomic.Bool
	var killErr error
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/exec/") && swept.CompareAndSwap(false, true) {
			killErr = b.Kill(context.Background(), "t1")
		}
		f.ServeHTTP(w, r)
	})
	b = newFakeDockerBackend(t, handler)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if killErr != nil {
		t.Fatalf("Kill sweep: %v", killErr)
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Exec error = %v, want ErrNotFound for a task stopped during setup", err)
	}
	// Only the mkdir and the kill sweep may have created execs; the real
	// command must never be created, let alone started, after the sweep.
	if len(f.execCreates) != 2 {
		t.Fatalf("exec creates = %d, want mkdir plus kill sweep only: %v", len(f.execCreates), f.execCreates)
	}
	for _, create := range f.execCreates {
		if cmd := execCmd(create); len(cmd) > 0 && cmd[len(cmd)-1] == "true" {
			t.Fatalf("real command was created after the Kill sweep: %v", cmd)
		}
	}
	// A successful sweep leaves the worker available for the next exec.
	if tc.workerID != "worker-1" || f.seen("DELETE /containers/worker-1") {
		t.Fatal("successful Kill sweep removed or lost the worker")
	}
}

func dockerStderrFrame(payload string) []byte {
	var stream bytes.Buffer
	stream.Write([]byte{2, 0, 0, 0})
	_ = binary.Write(&stream, binary.BigEndian, uint32(len(payload)))
	stream.WriteString(payload)
	return stream.Bytes()
}

const degradedSetupWarning = "artex-exec-wrap: WARNING: landlock policy not applied (landlock: not supported by this kernel); the command runs without filesystem confinement. Set ARTEX_LANDLOCK=required to fail closed instead.\n"

// In the default enforce mode a worker that cannot install Landlock warns
// and still runs the mkdir unconfined. That warning is the only record that
// the setup write was unconfined, so it must survive a zero setup exit: if
// Docker then rejects the real command's exec create, no command wrapper
// ever runs to emit its own warning.
func TestExecSetupDegradationWarningSurvivesCommandCreateFailure(t *testing.T) {
	f := &fakeDocker{execStream: dockerStderrFrame(degradedSetupWarning), failExecCreateAt: 2}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err == nil {
		t.Fatal("Exec reported success although the command exec create failed")
	}
	if !strings.Contains(err.Error(), "landlock policy not applied") {
		t.Fatalf("error lost the setup degradation warning: %v", err)
	}
	// The setup process was proven stopped, so the worker is left alone.
	if tc.workerID != "worker-1" || f.seen("DELETE /containers/worker-1") {
		t.Fatal("proven-stopped setup removed or lost the worker")
	}
}

// On success the setup warning reaches the caller too, exactly once: the
// command wrapper normally emits the same warning, and duplicating it would
// bury the command's own stderr.
func TestExecSetupDegradationWarningSurfacedOnceOnSuccess(t *testing.T) {
	for _, tc := range []struct {
		name       string
		cmdStream  []byte
		wantCopies int
	}{
		{"command silent", nil, 1},
		{"command warns too", dockerStderrFrame(degradedSetupWarning), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDocker{execStreams: [][]byte{dockerStderrFrame(degradedSetupWarning), tc.cmdStream}}
			b := newFakeDockerBackend(t, f)
			seeded := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
			seeded.scopeHash = scopeFingerprint(nil, nil, nil)

			res, err := b.Exec(context.Background(), "t1", ExecRequest{
				Argv:      []string{"true"},
				Workdir:   "/workspace/i8",
				TimeoutMS: 1000,
			})
			if err != nil {
				t.Fatalf("Exec: %v", err)
			}
			if got := strings.Count(res.Stderr, "landlock policy not applied"); got != tc.wantCopies {
				t.Fatalf("stderr carries the degradation warning %d times, want %d: %q", got, tc.wantCopies, res.Stderr)
			}
		})
	}
}

// If Docker accepts the setup start but the acknowledgement is lost, the
// runner cannot prove the mkdir stopped. Like the command path, it must
// clean up the captured worker instead of returning and letting a retry or
// a replacement worker observe writes from a launch reported as failed.
func TestExecSetupStartFailureCleansUpWorker(t *testing.T) {
	f := &fakeDocker{execStartCode: 500}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err == nil {
		t.Fatal("Exec reported success although the setup start failed")
	}
	if len(f.execCreates) != 1 {
		t.Fatalf("real command ran after a failed setup start: %d exec creates", len(f.execCreates))
	}
	if tc.workerID != "" || !f.seen("DELETE /containers/worker-1") {
		t.Fatal("failed setup start did not clean up the captured worker")
	}
}

// A setup stream that breaks mid-frame leaves completion ambiguous: the
// mkdir may still be running. The stream error must not be ignored, and
// the captured worker must be cleaned up.
func TestExecSetupStreamErrorCleansUpWorker(t *testing.T) {
	// Header promises 100 stderr bytes, then the stream ends after one.
	broken := []byte{2, 0, 0, 0, 0, 0, 0, 100, 'x'}
	f := &fakeDocker{execStream: broken}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err == nil {
		t.Fatal("Exec reported success although the setup stream broke")
	}
	if len(f.execCreates) != 1 {
		t.Fatalf("real command ran after a broken setup stream: %d exec creates", len(f.execCreates))
	}
	if tc.workerID != "" || !f.seen("DELETE /containers/worker-1") {
		t.Fatal("broken setup stream did not clean up the captured worker")
	}
}

// Docker reports ExitCode 0 for an exec that is still running, so checking
// ExitCode alone can wave a live setup process through as a finished
// mkdir. Running must be checked too, and a setup that cannot be proven
// stopped cleans up the captured worker.
func TestExecSetupStillRunningCleansUpWorker(t *testing.T) {
	f := &fakeDocker{execRunning: true, execExitCode: 0}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err == nil {
		t.Fatal("Exec reported success although the setup exec was still running")
	}
	if len(f.execCreates) != 1 {
		t.Fatalf("real command ran while the setup exec was still running: %d exec creates", len(f.execCreates))
	}
	if tc.workerID != "" || !f.seen("DELETE /containers/worker-1") {
		t.Fatal("still-running setup did not clean up the captured worker")
	}
}

// A Kill that takes the lifecycle lock in the gap between admission and
// Exec's epoch/worker snapshot must fence the exec that admitted before it.
// If the snapshot is read in a separate lock section after admission, it
// reads the post-Kill state and the later admission checks compare that
// state with itself and pass. The fence goroutine stands in for that Kill:
// bumping mcpEpoch under cleanupMu is Kill's first action there, and a
// successful sweep leaves the same worker in place. It polls TryLock from
// inside admission, so it takes the lock the moment admission releases it,
// which is the ordering a queued Kill can also win.
func TestExecKillInAdmissionGapFencesCommand(t *testing.T) {
	f := &fakeDocker{}
	var b *DockerBackend
	var tc *taskContainers
	var fenceArmed atomic.Bool
	fenceDone := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/containers/proxy-1/start" && fenceArmed.CompareAndSwap(false, true) {
			go func() {
				for !tc.cleanupMu.TryLock() {
				}
				b.mu.Lock()
				tc.mcpEpoch++
				b.mu.Unlock()
				tc.cleanupMu.Unlock()
				close(fenceDone)
			}()
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/exec") && r.Body != nil {
			raw, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			if bytes.Contains(raw, []byte(`"mkdir"`)) {
				// Setup must not complete before the fence has run, so
				// the post-setup admission check is the one on trial.
				select {
				case <-fenceDone:
				case <-time.After(5 * time.Second):
				}
			}
		}
		f.ServeHTTP(w, r)
	})
	b = newFakeDockerBackend(t, handler)
	tc = seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	select {
	case <-fenceDone:
	case <-time.After(5 * time.Second):
		t.Fatal("fence never ran")
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Exec error = %v, want ErrNotFound for a task fenced in the admission gap", err)
	}
	for _, create := range f.execCreates {
		if cmd := execCmd(create); len(cmd) > 0 && cmd[len(cmd)-1] == "true" {
			t.Fatalf("real command was created after the fence: %v", cmd)
		}
	}
	if tc.workerID != "worker-1" || f.seen("DELETE /containers/worker-1") {
		t.Fatal("fence removed or lost the worker")
	}
}

// The final admission check must hold the admission lock through the exec
// start request. Otherwise a Kill can bump the epoch and finish its sweep
// between the check and the start, and the command then starts on the swept
// worker where the sweep can no longer reach it.
func TestExecKillWaitsForFinalAdmissionAndStart(t *testing.T) {
	f := &fakeDocker{}
	var b *DockerBackend
	var startBlocked atomic.Bool
	startEntered := make(chan struct{})
	releaseStart := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/exec/") && strings.HasSuffix(r.URL.Path, "/start") && startBlocked.CompareAndSwap(false, true) {
			close(startEntered)
			<-releaseStart
		}
		f.ServeHTTP(w, r)
	})
	b = newFakeDockerBackend(t, handler)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	type execResult struct {
		res ExecResponse
		err error
	}
	execDone := make(chan execResult, 1)
	go func() {
		res, err := b.Exec(context.Background(), "t1", ExecRequest{
			Argv:      []string{"true"},
			Workdir:   "/workspace",
			TimeoutMS: 1000,
		})
		execDone <- execResult{res, err}
	}()
	select {
	case <-startEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("exec start never reached Docker")
	}
	killDone := make(chan error, 1)
	go func() { killDone <- b.Kill(context.Background(), "t1") }()
	select {
	case err := <-killDone:
		close(releaseStart)
		t.Fatalf("Kill completed (%v) while the admitted exec start was still in flight; its sweep cannot fence that command", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(releaseStart)
	select {
	case got := <-execDone:
		if got.err != nil || got.res.ExitCode != 0 {
			t.Fatalf("Exec = %+v, %v, want a clean exit 0", got.res, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Exec never completed after the start was released")
	}
	select {
	case err := <-killDone:
		if err != nil {
			t.Fatalf("Kill after start: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Kill never completed after the start returned")
	}
	if tc.workerID != "worker-1" || f.seen("DELETE /containers/worker-1") {
		t.Fatal("successful Kill sweep removed or lost the worker")
	}
}

// The setup stream reader caps stderr at 4096 bytes. A setup failure whose
// diagnostic was cut by that cap must say so: returning the shortened
// stderr as complete hides part of the reason the command never ran.
func TestExecSetupFailurePreservesStderrTruncation(t *testing.T) {
	long := strings.Repeat("x", 5000) + "\n"
	for _, tc := range []struct {
		name   string
		code   int
		stderr string
	}{
		{"ordinary mkdir denial", 1, "mkdir: cannot create directory: " + long},
		{"policy refusal", 126, "artex-exec-wrap: refusing to run the command: " + long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDocker{execExitCode: tc.code, execStream: dockerStderrFrame(tc.stderr)}
			b := newFakeDockerBackendWithConfig(t, DockerConfig{Landlock: LandlockRequired}, f)
			seeded := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
			seeded.scopeHash = scopeFingerprint(nil, nil, nil)

			res, err := b.Exec(context.Background(), "t1", ExecRequest{
				Argv:      []string{"true"},
				Workdir:   "/workspace/i8",
				TimeoutMS: 1000,
			})
			if err != nil {
				t.Fatalf("proven-stopped setup failure must be a command result, not a backend error: %v", err)
			}
			if res.ExitCode != 126 {
				t.Fatalf("exit code = %d, want 126", res.ExitCode)
			}
			if !res.Truncated {
				t.Fatalf("setup stderr was capped at 4096 bytes but Truncated is false (stderr %d bytes)", len(res.Stderr))
			}
			if len(f.execCreates) != 1 {
				t.Fatalf("real command ran after a failed mkdir: %d exec creates", len(f.execCreates))
			}
		})
	}
}
