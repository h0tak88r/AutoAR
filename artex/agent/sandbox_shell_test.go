package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/landlock"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeShellRunner struct {
	mu    sync.Mutex
	calls []sandbox.ExecRequest
	fn    func(taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
}

func (f *fakeShellRunner) Exec(_ context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(taskID, req)
	}
	return sandbox.ExecResponse{}, nil
}

func (f *fakeShellRunner) CancelExec(context.Context, string, string) error { return nil }

func (f *fakeShellRunner) recorded() []sandbox.ExecRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]sandbox.ExecRequest, len(f.calls))
	copy(out, f.calls)
	return out
}

// realTmuxRunner executes tmux directly on the host for real-tmux integration
// tests (replacing containerWorkdir "/workspace" with a test temp dir).
type realTmuxRunner struct {
	workDir string
}

func (r *realTmuxRunner) Exec(ctx context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	argv := make([]string, len(req.Argv))
	copy(argv, req.Argv)
	for i := 0; i < len(argv)-1; i++ {
		if argv[i] == "-c" && strings.HasPrefix(argv[i+1], "/workspace") {
			argv[i+1] = r.workDir
		}
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = r.workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if ok := errorAs(err, &exitErr); ok {
			code = exitErr.ExitCode()
			err = nil
		}
	}
	return sandbox.ExecResponse{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: code}, err
}

func (r *realTmuxRunner) CancelExec(context.Context, string, string) error { return nil }

func errorAs(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

func findShellTool(t *testing.T, name string) actool.CoreTool {
	t.Helper()
	for _, tl := range SandboxShellSessionTools() {
		if tl.Name() == name {
			return tl
		}
	}
	t.Fatalf("missing tool %q", name)
	return nil
}

func resultText(r actool.Result) string {
	var b strings.Builder
	for _, blk := range r.Content {
		b.WriteString(blk.Text)
	}
	return b.String()
}

func TestSandboxInteractiveShellOptInDefaultOff(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"", false},
		{"0", false},
		{"false", false},
		{"1", true},
		{"true", true},
		{"ON", true},
		{"yes", true},
	} {
		t.Run("val="+tc.val, func(t *testing.T) {
			t.Setenv(SandboxInteractiveShellEnv, tc.val)
			if got := SandboxInteractiveShellEnabled(); got != tc.want {
				t.Fatalf("SandboxInteractiveShellEnabled(%q) = %v, want %v", tc.val, got, tc.want)
			}
		})
	}
}

func TestSandboxShellToolsFailClosedWithoutSandboxOrContext(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	openTool := findShellTool(t, "shell_open")

	// 1. Sandbox off -> refuses without local fallback.
	SetSandboxExecutor(nil)
	res, err := openTool.Call(t.Context(), json.RawMessage(`{"command":"python3"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(resultText(res), "ARTEX_SANDBOX=required") {
		t.Fatalf("expected sandbox-required error, got %+v", res)
	}

	// 2. Sandbox required, missing task context -> fails closed with zero runner calls.
	runner := &fakeShellRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	res, err = openTool.Call(t.Context(), json.RawMessage(`{"command":"python3"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(resultText(res), "sandbox") {
		t.Fatalf("expected missing sandbox context error, got %+v", res)
	}
	if len(runner.recorded()) != 0 {
		t.Fatalf("runner must not be called without sandbox context, got %d calls", len(runner.recorded()))
	}

	// 3. Globally disabled -> fails closed.
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "42", TaskDir: "/data/tasks/42"})
	res, err = openTool.Call(ctx, json.RawMessage(`{"command":"python3"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(resultText(res), "globally disabled") {
		t.Fatalf("expected globally disabled error, got %+v", res)
	}
}

func TestSandboxShellRejectsBadSessionIDsKeysAndModes(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	runner := &fakeShellRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "77", TaskDir: "/data/tasks/77"})

	sendTool := findShellTool(t, "shell_send")
	readTool := findShellTool(t, "shell_read")
	closeTool := findShellTool(t, "shell_close")
	openTool := findShellTool(t, "shell_open")

	for _, badID := range []string{"", "-t", "s1:0.0", "s1;id", "../s1", "foo"} {
		for _, tl := range []actool.CoreTool{readTool, closeTool} {
			res, err := tl.Call(ctx, json.RawMessage(`{"session_id":`+mustJSONStr(t, badID)+`}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError {
				t.Errorf("%s accepted invalid session_id %q", tl.Name(), badID)
			}
		}
		res, err := sendTool.Call(ctx, json.RawMessage(`{"session_id":`+mustJSONStr(t, badID)+`,"text":"id"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Errorf("shell_send accepted invalid session_id %q", badID)
		}
	}

	res, _ := sendTool.Call(ctx, json.RawMessage(`{"session_id":"s1","keys":["not-a-key"]}`), nil)
	if !res.IsError || !strings.Contains(resultText(res), "unknown key") {
		t.Fatalf("expected unknown key error, got %+v", res)
	}

	res, _ = sendTool.Call(ctx, json.RawMessage(`{"session_id":"s1","hex":["0xZZ"]}`), nil)
	if !res.IsError || !strings.Contains(resultText(res), "invalid hex") {
		t.Fatalf("expected invalid hex error, got %+v", res)
	}

	for _, mode := range []string{"dispatch", "monitor", "bogus"} {
		res, _ = openTool.Call(ctx, json.RawMessage(`{"command":"python3","mode":"`+mode+`"}`), nil)
		if !res.IsError {
			t.Errorf("shell_open accepted unsupported mode %q", mode)
		}
	}

	if len(runner.recorded()) != 0 {
		t.Fatalf("invalid inputs must not invoke runner, got %d calls", len(runner.recorded()))
	}
}

func TestSandboxShellEnforcesMaxSessionsCap(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	runner := &fakeShellRunner{
		fn: func(_ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
			if slices.Contains(req.Argv, "list-sessions") {
				var lines []string
				for i := 1; i <= sandboxShellMaxSessions; i++ {
					lines = append(lines, "s"+string(rune('0'+i))+"\t0\tbash")
				}
				return sandbox.ExecResponse{Stdout: strings.Join(lines, "\n")}, nil
			}
			return sandbox.ExecResponse{}, nil
		},
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "99", TaskDir: "/data/tasks/99"})

	res, err := findShellTool(t, "shell_open").Call(ctx, json.RawMessage(`{"command":"python3"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(resultText(res), "maximum concurrent interactive sessions") {
		t.Fatalf("expected session cap error, got %+v", res)
	}
}

func TestSandboxShellFullLifecycleUsesExactTargetsAndHexSend(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	sessions := map[string]bool{}
	paneOutput := "Python 3.11\n>>> "
	runner := &fakeShellRunner{
		fn: func(taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
			if taskID != "task-7" {
				t.Errorf("unexpected taskID %q", taskID)
			}
			if len(req.Argv) < 4 || req.Argv[0] != "tmux" || req.Argv[1] != "-S" || req.Argv[2] != "/tmp/artex-shell-task-7.sock" {
				t.Errorf("unexpected tmux prefix argv: %#v", req.Argv)
			}
			switch {
			case slices.Contains(req.Argv, "list-sessions"):
				if len(sessions) == 0 {
					return sandbox.ExecResponse{ExitCode: 1, Stderr: "no server running"}, nil
				}
				var lines []string
				for sid := range sessions {
					lines = append(lines, sid+"\t0\tpython3")
				}
				return sandbox.ExecResponse{Stdout: strings.Join(lines, "\n")}, nil
			case slices.Contains(req.Argv, "new-session"):
				idx := slices.Index(req.Argv, "-s")
				sessions[req.Argv[idx+1]] = true
				return sandbox.ExecResponse{Stderr: "artex-exec-wrap: WARNING: landlock policy not applied (fixture detail)"}, nil
			case req.Argv[3] == "has-session":
				sid := strings.TrimPrefix(req.Argv[5], "=")
				if !strings.HasPrefix(req.Argv[5], "=") {
					t.Errorf("has-session must use exact target '=sid', got %q", req.Argv[5])
				}
				if sessions[sid] {
					return sandbox.ExecResponse{}, nil
				}
				return sandbox.ExecResponse{ExitCode: 1}, nil
			case req.Argv[3] == "display-message":
				if !strings.HasPrefix(req.Argv[6], "=") || !strings.HasSuffix(req.Argv[6], ":") {
					t.Errorf("display-message must use exact pane target '=sid:', got %q", req.Argv[6])
				}
				return sandbox.ExecResponse{Stdout: "0\t"}, nil
			case req.Argv[3] == "send-keys":
				if !strings.HasPrefix(req.Argv[5], "=") || !strings.HasSuffix(req.Argv[5], ":") {
					t.Errorf("send-keys must use exact pane target '=sid:', got %q", req.Argv[5])
				}
				paneOutput += "SELECT 1;\n>>> "
				return sandbox.ExecResponse{}, nil
			case req.Argv[3] == "capture-pane":
				return sandbox.ExecResponse{Stdout: paneOutput}, nil
			case req.Argv[3] == "kill-session":
				if !strings.HasPrefix(req.Argv[5], "=") {
					t.Errorf("kill-session must use exact target '=sid', got %q", req.Argv[5])
				}
				delete(sessions, strings.TrimPrefix(req.Argv[5], "="))
				return sandbox.ExecResponse{}, nil
			default:
				t.Errorf("unexpected tmux argv: %#v", req.Argv)
				return sandbox.ExecResponse{ExitCode: 1}, nil
			}
		},
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
		TaskID: "task-7", TaskDir: "/data/tasks/task-7",
		PinPathGrants: func(context.Context) ([]sandbox.PathGrant, func(), error) {
			t.Error("interactive session requested extra filesystem rights")
			return nil, nil, fmt.Errorf("unexpected grant request")
		},
	})
	tc := &actool.ToolContext{WorkingDir: "/data/tasks/task-7/i5"}

	openRes, err := findShellTool(t, "shell_open").Call(ctx, json.RawMessage(`{"command":"python3","mode":"interactive","prompt_regex":">>>\\s*$"}`), tc)
	if err != nil || openRes.IsError {
		t.Fatalf("shell_open failed: %v %+v", err, openRes)
	}
	var opened struct {
		SessionID string `json:"session_id"`
		DoneBy    string `json:"done_by"`
		Warning   string `json:"landlock_warning"`
		Output    string `json:"output"`
	}
	if err := json.Unmarshal([]byte(resultText(openRes)), &opened); err != nil {
		t.Fatal(err)
	}
	if opened.Warning != "Worker reported that Landlock was not applied. Filesystem confinement may be unavailable." || opened.Output != paneOutput || strings.Contains(resultText(openRes), "fixture detail") {
		t.Errorf("unexpected policy warning or pane output: %s", resultText(openRes))
	}
	if !validSandboxSessionID(opened.SessionID) || opened.DoneBy != "prompt" {
		t.Fatalf("unexpected open result: %+v", opened)
	}

	sendRes, err := findShellTool(t, "shell_send").Call(ctx, json.RawMessage(`{"session_id":"`+opened.SessionID+`","text":"SELECT 1;","submit":true,"prompt_regex":">>>\\s*$"}`), tc)
	if err != nil || sendRes.IsError {
		t.Fatalf("shell_send failed: %v %+v", err, sendRes)
	}

	if strings.Contains(resultText(sendRes), "landlock_warning") {
		t.Error("warning leaked into a later call")
	}

	// Verify trailing ';' (0x3b) was encoded via -H hex send-keys.
	foundHexSemicolon := false
	for _, c := range runner.recorded() {
		if len(c.Argv) >= 8 && c.Argv[3] == "send-keys" && c.Argv[6] == "-H" && slices.Contains(c.Argv[7:], "3b") {
			foundHexSemicolon = true
		}
	}
	if !foundHexSemicolon {
		t.Fatal("expected shell_send text 'SELECT 1;' to be encoded with tmux send-keys -H including 3b")
	}

	closeRes, err := findShellTool(t, "shell_close").Call(ctx, json.RawMessage(`{"session_id":"`+opened.SessionID+`"}`), tc)
	if err != nil || closeRes.IsError || !strings.Contains(resultText(closeRes), `"closed":true`) {
		t.Fatalf("shell_close failed: %v %+v", err, closeRes)
	}
}

// TestSandboxShellRealTmuxIntegration runs against the real tmux binary when
// installed, proving:
//  1. Trailing ';' in shell_send.text is preserved verbatim (SELECT 1;).
//  2. Trailing '\;' in shell_open.command is preserved verbatim.
//  3. A stale session_id (e.g. s1) never writes to or kills another session
//     sharing its prefix (e.g. s10).
//  4. A command that exits immediately stays readable with running=false and
//     its exact exit_code via remain-on-exit.
func TestSandboxShellRealTmuxIntegration(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed on this host")
	}
	if _, err := exec.LookPath("base64"); err != nil {
		t.Skip("base64 not installed on this host")
	}

	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	workDir := t.TempDir()
	taskID := fmt.Sprintf("realtmux-%d", time.Now().UnixNano())
	sock := sandboxShellSocket(taskID)
	t.Cleanup(func() {
		_ = exec.Command("tmux", "-S", sock, "kill-server").Run()
		_ = os.Remove(sock)
	})

	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: &realTmuxRunner{workDir: workDir}})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: taskID, TaskDir: workDir})
	tc := &actool.ToolContext{WorkingDir: workDir}

	openTool := findShellTool(t, "shell_open")
	sendTool := findShellTool(t, "shell_send")
	readTool := findShellTool(t, "shell_read")
	closeTool := findShellTool(t, "shell_close")

	// 1. Immediate exit remains inspectable with exit_code=7 and trailing '\;' intact.
	res, err := openTool.Call(ctx, json.RawMessage(`{"command":"printf 'esc=%s\\n' 'ok\\;'; exit 7","mode":"interactive","quiet_ms":300,"startup_grace_ms":3000}`), tc)
	if err != nil || res.IsError {
		t.Fatalf("immediate-exit shell_open failed: %v %+v", err, res)
	}
	var imm struct {
		SessionID string `json:"session_id"`
		State     string `json:"state"`
		Running   bool   `json:"running"`
		ExitCode  *int   `json:"exit_code"`
		Output    string `json:"output"`
	}
	if err := json.Unmarshal([]byte(resultText(res)), &imm); err != nil {
		t.Fatal(err)
	}
	if imm.Running || imm.State != "exited" || imm.ExitCode == nil || *imm.ExitCode != 7 {
		t.Fatalf("expected exited with code 7, got %+v", imm)
	}
	if !strings.Contains(imm.Output, `esc=ok\;`) {
		t.Fatalf("trailing backslash-semicolon lost in shell_open.command: %q", imm.Output)
	}

	// 2. Open cat session and verify trailing ';' in shell_send.text is preserved verbatim.
	catRes, err := openTool.Call(ctx, json.RawMessage(`{"command":"cat","mode":"hands-free"}`), tc)
	if err != nil || catRes.IsError {
		t.Fatalf("cat shell_open failed: %v %+v", err, catRes)
	}
	var catSess struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal([]byte(resultText(catRes)), &catSess)

	sendRes, err := sendTool.Call(ctx, json.RawMessage(`{"session_id":"`+catSess.SessionID+`","text":"SELECT 1;","submit":true,"quiet_ms":400,"timeout_ms":4000}`), tc)
	if err != nil || sendRes.IsError {
		t.Fatalf("shell_send SELECT 1; failed: %v %+v", err, sendRes)
	}
	if !strings.Contains(resultText(sendRes), "SELECT 1;") {
		t.Fatalf("trailing semicolon was stripped! output=%s", resultText(sendRes))
	}

	// 3. Exact target isolation: create s9001 directly on the same socket, ensure
	// closed/nonexistent s900 cannot read, send to, or kill s9001.
	if err := exec.Command("tmux", "-S", sock, "new-session", "-d", "-s", "s9001", "-x", "80", "-y", "24", "--", "cat").Run(); err != nil {
		t.Fatalf("spawn s9001: %v", err)
	}
	_ = exec.Command("tmux", "-S", sock, "kill-session", "-t", "=s900").Run()

	if r, _ := sendTool.Call(ctx, json.RawMessage(`{"session_id":"s900","text":"SHOULD_NOT_HIT_S9001","submit":true,"wait":false}`), tc); !r.IsError {
		t.Fatalf("stale session s900 wrote to s9001: %+v", r)
	}
	if r, _ := closeTool.Call(ctx, json.RawMessage(`{"session_id":"s900"}`), tc); !r.IsError {
		t.Fatalf("stale session s900 closed s9001: %+v", r)
	}
	// s9001 must still be alive and clean.
	r9001, err := readTool.Call(ctx, json.RawMessage(`{"session_id":"s9001"}`), tc)
	if err != nil || r9001.IsError || strings.Contains(resultText(r9001), "SHOULD_NOT_HIT_S9001") {
		t.Fatalf("s9001 was affected by stale s900 calls: %v %+v", err, r9001)
	}
}

func mustJSONStr(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestInteractiveShellRecordsWorkerDegradationOnce pins the operator-visible
// signal for the one path that drops stderr: an interactive tmux exec. The
// worker's warning goes to the panel log exactly once per task, never into the
// terminal.
func TestInteractiveShellRecordsWorkerDegradationOnce(t *testing.T) {
	const taskID = "degraded-notice-test"
	l := &degradedNoticeLog
	l.mu.Lock()
	seen, order := l.seen, l.order
	l.seen, l.order = make(map[string]bool), nil
	l.mu.Unlock()
	t.Cleanup(func() {
		l.mu.Lock()
		l.seen, l.order = seen, order
		l.mu.Unlock()
	})

	var logged strings.Builder
	prev := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(prev) })

	runner := &fakeShellRunner{fn: func(string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		return sandbox.ExecResponse{Stderr: "artex-exec-wrap: WARNING: " + landlock.DegradedNotice + " (landlock: not supported by this kernel); the command runs without filesystem confinement."}, nil
	}}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: taskID, TaskDir: "/app/data/tasks/" + taskID})

	for i := 0; i < 3; i++ {
		if _, err := sandboxShellExec(ctx, []string{"tmux", "list-sessions"}, nil, 1000); err != nil {
			t.Fatalf("sandboxShellExec: %v", err)
		}
	}
	if got := strings.Count(logged.String(), "task "+taskID+": the worker cannot enforce the filesystem policy"); got != 1 {
		t.Fatalf("degradation logged %d times, want exactly one:\n%s", got, logged.String())
	}
	if got := len(runner.recorded()); got != 3 {
		t.Fatalf("runner calls = %d, want 3", got)
	}
}

// TestInteractiveShellSurfacesPolicyRefusal pins the other half: a wrapper that
// refuses to start must reach the operator as the refusal, not as "session not
// found".
func TestInteractiveShellSurfacesPolicyRefusal(t *testing.T) {
	runner := &fakeShellRunner{fn: func(string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		return sandbox.ExecResponse{ExitCode: 126, Stderr: "artex-exec-wrap: " + landlock.RefusedNotice + ": cannot enforce the filesystem policy (operation not permitted). Set ARTEX_LANDLOCK=enforce to run unconfined where the kernel cannot enforce it, or off to disable the policy."}, nil
	}}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "refusal-test", TaskDir: "/app/data/tasks/refusal-test"})

	if _, err := hasSandboxTmuxSession(ctx, "/tmp/x.sock", "s1", nil); err == nil || !strings.Contains(err.Error(), "refusing to run the command") {
		t.Fatalf("hasSandboxTmuxSession error = %v, want the wrapper's refusal", err)
	}
}
