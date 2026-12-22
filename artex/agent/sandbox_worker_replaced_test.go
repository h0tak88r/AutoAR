package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// failingBashRunner is a runner whose Exec fails with a given error.
type failingBashRunner struct{ err error }

func (r *failingBashRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, r.err
}

func (r *failingBashRunner) CancelExec(context.Context, string, string) error { return nil }

// A command that lost its worker to the timeout of another one is a failed
// command the worker can run again. It is not a runner outage: the task must
// not be paused for it, as it is when the runner cannot be reached.
func TestBashOnAReplacedWorkerIsAFailedCommandNotAnOutage(t *testing.T) {
	runner := &failingBashRunner{}
	outages := 0
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner, OnUnavailable: func(string, error) { outages++ }})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "77", TaskDir: "/data/tasks/77"})
	tool := &sandboxBashTool{}
	call := func() string {
		res, err := tool.Call(ctx, json.RawMessage(`{"command":"sleep 30"}`), &actool.ToolContext{WorkingDir: "/data/tasks/77"})
		if err != nil || !res.IsError {
			t.Fatalf("Bash on a failing runner: err=%v result=%+v", err, res)
		}
		return res.Flatten()
	}

	runner.err = fmt.Errorf("%w: runner error", sandbox.ErrWorkerReplaced)
	if out := call(); !strings.Contains(out, "worker container of the task was replaced") || !strings.Contains(out, "Run the command again") {
		t.Fatalf("replaced worker told to the model as: %s", out)
	}
	if outages != 0 {
		t.Fatalf("a replaced worker was reported as a runner outage %d time(s)", outages)
	}

	runner.err = fmt.Errorf("%w: connection refused", sandbox.ErrRunnerUnavailable)
	if out := call(); strings.Contains(out, "was replaced") {
		t.Fatalf("a runner outage was told to the model as a replaced worker: %s", out)
	}
	if outages != 1 {
		t.Fatalf("a runner outage was reported %d time(s), want 1", outages)
	}
}
