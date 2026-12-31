package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

type blockingBashRunner struct {
	mu          sync.Mutex
	started     chan struct{}
	calls       int
	execIDs     []string
	callTokens  []string
	cancelCalls []string
	cancelCh    chan string
	cancelErr   error
	partialOut  string
}

func (r *blockingBashRunner) Exec(ctx context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.mu.Lock()
	r.calls++
	call := r.calls
	r.execIDs = append(r.execIDs, req.ExecID)
	tok := ""
	if req.Capture != nil {
		tok = req.Capture.CallToken
	}
	r.callTokens = append(r.callTokens, tok)
	r.mu.Unlock()
	if call == 1 {
		close(r.started)
		select {
		case gotExecID := <-r.cancelCh:
			if gotExecID != req.ExecID {
				return sandbox.ExecResponse{}, errors.New("unexpected exec id canceled")
			}
			return sandbox.ExecResponse{ExitCode: 143, Stdout: r.partialOut}, nil
		case <-ctx.Done():
			return sandbox.ExecResponse{}, ctx.Err()
		}
	}
	return sandbox.ExecResponse{Stdout: "worker still alive\n"}, nil
}

func (r *blockingBashRunner) CancelExec(_ context.Context, _ string, execID string) error {
	r.mu.Lock()
	r.cancelCalls = append(r.cancelCalls, execID)
	err := r.cancelErr
	r.mu.Unlock()
	if err != nil {
		return err
	}
	r.cancelCh <- execID
	return nil
}

func TestBashToolPreemptionUsesCancelExecPreservesPartialOutputAndDigest(t *testing.T) {
	t.Setenv(traffic.BashPreemptRepeatEnv, "3")
	runner := &blockingBashRunner{
		started:    make(chan struct{}),
		cancelCh:   make(chan string, 1),
		partialOut: "partial line 1\npartial line 2\n",
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	guard := traffic.NewBashLoopGuard()
	var callToken atomic.Value
	baseCtx := context.Background()
	ctx := WithSandboxRunInfo(baseCtx, SandboxRunInfo{TaskID: "77", TaskDir: "/data/tasks/77"})
	ctx = WithBashLoopHooks(ctx, BashLoopHooks{
		Begin: func(taskID string, _ int64, cancel func()) BashLoopSession {
			call := guard.BeginBashCall(taskID, cancel)
			if callToken.Load() == nil {
				callToken.Store(call.Token())
			}
			return BashLoopSession{CallToken: call.Token(), Finish: call.Finish}
		},
	})
	tool := &sandboxBashTool{}
	input, _ := json.Marshal(map[string]any{"command": "curl -s http://target.test/api/loop"})
	resultCh := make(chan actool.Result, 1)
	go func() {
		res, _ := tool.Call(ctx, input, &actool.ToolContext{WorkingDir: "/data/tasks/77"})
		resultCh <- res
	}()
	select {
	case <-runner.started:
	case <-time.After(5 * time.Second):
		t.Fatal("first Bash call did not start")
	}
	tok, _ := callToken.Load().(string)
	if tok == "" {
		t.Fatal("missing call token")
	}
	sample := traffic.BashLoopSample{
		TaskID: "77", CallToken: tok, ExchangeID: "1700000003-0001", Method: "GET", Host: "target.test", Template: "/api/loop",
		Status: 200, ContentType: "application/json",
		Header:     map[string][]string{"Content-Type": {"application/json"}},
		Body:       []byte(`{"ok":true}`),
		DurationMS: 15,
	}
	for i := 0; i < 3; i++ {
		sample.ExchangeID = "170000000" + string(rune('1'+i)) + "-0001"
		guard.ObserveResponse(sample)
	}
	var first actool.Result
	select {
	case first = <-resultCh:
	case <-time.After(5 * time.Second):
		t.Fatal("preempted Bash call did not return")
	}
	text := first.Flatten()
	if strings.Contains(text, "sandbox execution failed") {
		t.Fatalf("preempted result contained misleading sandbox failure text: %s", text)
	}
	for _, want := range []string{"partial line 1", "partial line 2", "ARTEX proxy loop preemption", "GET", "target.test/api/loop", "last exchange_id", "change angle"} {
		if !strings.Contains(text, want) {
			t.Errorf("preempted result missing %q: %s", want, text)
		}
	}
	if ctx.Err() != nil {
		t.Fatalf("worker context was canceled by preemption: %v", ctx.Err())
	}

	runner.mu.Lock()
	cancelCalls := append([]string(nil), runner.cancelCalls...)
	execIDs := append([]string(nil), runner.execIDs...)
	runner.mu.Unlock()
	if len(cancelCalls) != 1 || len(execIDs) == 0 || cancelCalls[0] != execIDs[0] {
		t.Fatalf("CancelExec calls = %v, execIDs = %v", cancelCalls, execIDs)
	}

	second, _ := tool.Call(ctx, input, &actool.ToolContext{WorkingDir: "/data/tasks/77"})
	if second.IsError || !strings.Contains(second.Flatten(), "worker still alive") {
		t.Fatalf("next Bash call did not survive the preemption: %#v %q", second, second.Flatten())
	}
}

func TestBashToolPreemptionFallsBackCleanlyWhenCancelExecFails(t *testing.T) {
	t.Setenv(traffic.BashPreemptRepeatEnv, "2")
	runner := &blockingBashRunner{
		started:   make(chan struct{}),
		cancelCh:  make(chan string, 1),
		cancelErr: errors.New("runner cancel unsupported"),
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	guard := traffic.NewBashLoopGuard()
	var callToken atomic.Value
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "78", TaskDir: "/data/tasks/78"})
	ctx = WithBashLoopHooks(ctx, BashLoopHooks{
		Begin: func(taskID string, _ int64, cancel func()) BashLoopSession {
			call := guard.BeginBashCall(taskID, cancel)
			callToken.Store(call.Token())
			return BashLoopSession{CallToken: call.Token(), Finish: call.Finish}
		},
	})
	tool := &sandboxBashTool{}
	input, _ := json.Marshal(map[string]any{"command": "curl -s http://target.test/api/loop"})
	resultCh := make(chan actool.Result, 1)
	go func() {
		res, _ := tool.Call(ctx, input, &actool.ToolContext{WorkingDir: "/data/tasks/78"})
		resultCh <- res
	}()
	<-runner.started
	tok := callToken.Load().(string)
	for i := 0; i < 2; i++ {
		guard.ObserveResponse(traffic.BashLoopSample{
			TaskID: "78", CallToken: tok, ExchangeID: "ex-" + string(rune('1'+i)), Method: "GET", Host: "target.test", Template: "/api/loop",
			Status: 200, ContentType: "application/json", Body: []byte(`{"ok":true}`), DurationMS: 10,
		})
	}
	select {
	case res := <-resultCh:
		text := res.Flatten()
		if strings.Contains(text, "sandbox execution failed") {
			t.Fatalf("fallback preemption result contained misleading sandbox failure text: %s", text)
		}
		if !strings.Contains(text, "ARTEX proxy loop preemption") {
			t.Fatalf("fallback preemption missing digest: %s", text)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fallback preempted Bash call did not return")
	}
}

type fakeLocalBashCoreTool struct {
	actool.CoreTool
	callFn func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error)
}

func (f *fakeLocalBashCoreTool) Name() string { return "Bash" }
func (f *fakeLocalBashCoreTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return f.callFn(ctx, input, tc)
}

func TestLocalBashConcurrentCallsStayIsolatedAndPanicUnregisters(t *testing.T) {
	t.Setenv(traffic.BashPreemptRepeatEnv, "2")
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(nil)
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	guard := traffic.NewBashLoopGuard()
	var mu sync.Mutex
	tokens := map[string]string{}
	started := make(chan string, 2)
	releaseA := make(chan struct{})

	tool := &sandboxBashTool{
		CoreTool: &fakeLocalBashCoreTool{
			callFn: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
				var in struct {
					Command string `json:"command"`
				}
				_ = json.Unmarshal(input, &in)
				if in.Command == "panic" {
					panic("boom inside bash")
				}
				var gotProxy string
				for _, kv := range tc.Env {
					if v, ok := strings.CutPrefix(kv, "HTTP_PROXY="); ok {
						gotProxy = v
					}
				}
				mu.Lock()
				tokens[in.Command] = gotProxy
				mu.Unlock()
				started <- in.Command
				if in.Command == "worker-a" {
					select {
					case <-releaseA:
						return actool.Text("worker A ok"), nil
					case <-ctx.Done():
						return actool.Text("worker A unexpectedly canceled"), nil
					}
				}
				<-ctx.Done()
				return actool.Text("worker B stopped"), nil
			},
		},
	}

	var muTok sync.Mutex
	activeTokens := []string{}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 55})
	ctx = WithBashLoopHooks(ctx, BashLoopHooks{
		Begin: func(taskID string, _ int64, cancel func()) BashLoopSession {
			call := guard.BeginBashCall(taskID, cancel)
			tok := call.Token()
			muTok.Lock()
			activeTokens = append(activeTokens, tok)
			muTok.Unlock()
			return BashLoopSession{
				CallToken: tok,
				ProxyURL: func(raw string) string {
					return raw + "?call=" + tok
				},
				Finish: call.Finish,
			}
		},
	})

	origEnv := []string{"HTTP_PROXY=http://127.0.0.1:8788", "HTTPS_PROXY=http://127.0.0.1:8788", "FOO=bar"}
	tc := &actool.ToolContext{WorkingDir: "/tmp", Env: origEnv}
	inA, _ := json.Marshal(map[string]any{"command": "worker-a"})
	inB, _ := json.Marshal(map[string]any{"command": "worker-b"})

	resACh := make(chan actool.Result, 1)
	resBCh := make(chan actool.Result, 1)
	go func() {
		res, _ := tool.Call(ctx, inA, tc)
		resACh <- res
	}()
	<-started
	go func() {
		res, _ := tool.Call(ctx, inB, tc)
		resBCh <- res
	}()
	<-started

	// Original tc.Env must not have been mutated.
	if origEnv[0] != "HTTP_PROXY=http://127.0.0.1:8788" {
		t.Fatalf("caller tc.Env was mutated: %v", origEnv)
	}
	mu.Lock()
	proxyA, proxyB := tokens["worker-a"], tokens["worker-b"]
	mu.Unlock()
	if proxyA == proxyB || !strings.Contains(proxyA, "?call=") || !strings.Contains(proxyB, "?call=") {
		t.Fatalf("per-call proxy URLs not isolated: A=%q B=%q", proxyA, proxyB)
	}

	// Preempt only worker B using its token.
	tokB := strings.SplitN(proxyB, "?call=", 2)[1]
	for i := 0; i < 2; i++ {
		guard.ObserveResponse(traffic.BashLoopSample{
			TaskID: "55", CallToken: tokB, ExchangeID: "b-" + string(rune('1'+i)), Method: "GET", Host: "target.test", Template: "/api/loop",
			Status: 200, ContentType: "application/json", Body: []byte(`{"ok":true}`), DurationMS: 10,
		})
	}
	select {
	case resB := <-resBCh:
		if !strings.Contains(resB.Flatten(), "ARTEX proxy loop preemption") {
			t.Fatalf("worker B missing preemption digest: %s", resB.Flatten())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("worker B did not return after preemption")
	}

	// Release worker A and verify it completed normally without preemption.
	close(releaseA)
	select {
	case resA := <-resACh:
		if strings.Contains(resA.Flatten(), "canceled") || strings.Contains(resA.Flatten(), "preemption") {
			t.Fatalf("worker A was affected by worker B preemption: %s", resA.Flatten())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("worker A did not finish")
	}

	// Panic inside callBash must still call Finish() via defer so call does not leak.
	var panicked bool
	inPanic, _ := json.Marshal(map[string]any{"command": "panic"})
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_, _ = tool.Call(ctx, inPanic, tc)
	}()
	if !panicked {
		t.Fatal("expected panic to propagate")
	}
	muTok.Lock()
	panicTok := activeTokens[len(activeTokens)-1]
	muTok.Unlock()
	for i := 0; i < 3; i++ {
		guard.ObserveResponse(traffic.BashLoopSample{
			TaskID: "55", CallToken: panicTok, ExchangeID: "p-" + string(rune('1'+i)), Method: "GET", Host: "target.test", Template: "/api/loop",
			Status: 200, ContentType: "application/json", Body: []byte(`{"ok":true}`), DurationMS: 10,
		})
	}
	loopURL := &url.URL{Scheme: "http", Host: "target.test", Path: "/api/loop"}
	if resp := guard.PreemptResponse("55", panicTok, "GET", loopURL); resp != nil {
		t.Fatalf("panicked call leaked active registration: %+v", resp)
	}
}

// The text of the command reaches the proxy before the command runs, and what
// the proxy says is added to the result.
func TestBashToolShowsTheCommandToTheProxy(t *testing.T) {
	t.Parallel()
	var seen []string
	tool := &sandboxBashTool{CoreTool: &fakeLocalBashCoreTool{
		callFn: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			seen = append(seen, "run")
			return actool.Text("output"), nil
		},
	}}
	ctx := WithBashLoopHooks(WithRunInfo(t.Context(), RunInfo{TaskID: 55, IntentID: 3}), BashLoopHooks{
		Begin: func(string, int64, func()) BashLoopSession {
			return BashLoopSession{Command: func(c string) { seen = append(seen, c) }, Finish: func() string { return "a hint" }}
		},
	})
	res, err := tool.Call(ctx, []byte(`{"command":"xargs -P 5"}`), &actool.ToolContext{})
	if err != nil || strings.Join(seen, "|") != "xargs -P 5|run" || !strings.Contains(res.Flatten(), "output") || !strings.Contains(res.Flatten(), "a hint") {
		t.Fatalf("%v %q %s", err, seen, res.Flatten())
	}
}
