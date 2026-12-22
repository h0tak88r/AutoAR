package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// timeoutRecordingRunner keeps the timeout of every exec it is asked to run.
type timeoutRecordingRunner struct {
	mu       sync.Mutex
	timeouts []int
}

func (r *timeoutRecordingRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.mu.Lock()
	r.timeouts = append(r.timeouts, req.TimeoutMS)
	r.mu.Unlock()
	return sandbox.ExecResponse{Stdout: "ok\n"}, nil
}

func (r *timeoutRecordingRunner) CancelExec(context.Context, string, string) error { return nil }

// A sandboxed Bash call that names no timeout gets the default the Bash tool
// states to the model, not the longer default of the runner. A timeout the
// model names is passed on as it is.
func TestSandboxBashAppliesTheStatedDefaultTimeout(t *testing.T) {
	schema, _ := json.Marshal(actool.NewBash().InputSchema())
	if !strings.Contains(string(schema), "default 120000") {
		t.Fatalf("the Bash schema no longer states a default of 120000 ms: %s", schema)
	}
	if sandboxBashDefaultTimeoutMS != 120000 || sandboxBashDefaultTimeoutMS >= sandbox.DefaultTimeoutMS {
		t.Fatalf("sandboxBashDefaultTimeoutMS = %d, want the stated 120000, below the runner default %d", sandboxBashDefaultTimeoutMS, sandbox.DefaultTimeoutMS)
	}

	runner := &timeoutRecordingRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "77", TaskDir: "/data/tasks/77"})
	tool := &sandboxBashTool{}

	for _, input := range []string{
		`{"command":"true"}`,
		`{"command":"true","timeout_ms":0}`,
		`{"command":"true","timeout_ms":5000}`,
		`{"command":"true","timeout_ms":600000}`,
		`{"command":"true","timeout_ms":900000}`,
	} {
		res, err := tool.Call(ctx, json.RawMessage(input), &actool.ToolContext{WorkingDir: "/data/tasks/77"})
		if err != nil || res.IsError {
			t.Fatalf("Bash %s: err=%v result=%+v", input, err, res)
		}
	}
	want := []int{120000, 120000, 5000, 600000, 900000}
	runner.mu.Lock()
	got := append([]int(nil), runner.timeouts...)
	runner.mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("runner saw %d execs, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("exec %d ran with timeout_ms %d, want %d", i, got[i], want[i])
		}
	}
}
