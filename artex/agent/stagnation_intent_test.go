package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type instantBashRunner struct{ *blockingBashRunner }

func (instantBashRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}

// The tools that send requests say which intent they run for.
func TestToolCallsNameTheirIntent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	rec := &fakeWireRecorder{}
	ctx := WithRunInfo(wireTestContext("7", []string{"127.0.0.1/32"}, rec), RunInfo{TaskID: 7, IntentID: 41})
	in, _ := json.Marshal(map[string]any{"url": srv.URL + "/x"})
	if res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, in, &actool.ToolContext{}); err != nil || res.IsError {
		t.Fatalf("RawHTTP: %v %s", err, res.Flatten())
	}
	if len(rec.exchanges) != 1 || rec.exchanges[0].IntentID != 41 {
		t.Fatalf("exchanges = %+v, want one of intent 41", rec.exchanges)
	}

	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: instantBashRunner{&blockingBashRunner{}}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	var task string
	var intent int64
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "7", TaskDir: "/data/tasks/7"})
	ctx = WithBashLoopHooks(ctx, BashLoopHooks{Begin: func(taskID string, intentID int64, _ func()) BashLoopSession {
		task, intent = taskID, intentID
		return BashLoopSession{}
	}})
	if _, err := (&sandboxBashTool{}).Call(ctx, json.RawMessage(`{"command":"true"}`), &actool.ToolContext{WorkingDir: "/data/tasks/7"}); err != nil {
		t.Fatal(err)
	}
	if task != "7" || intent != 41 {
		t.Fatalf("Bash call of task %q intent %d, want 7 and 41", task, intent)
	}
}
