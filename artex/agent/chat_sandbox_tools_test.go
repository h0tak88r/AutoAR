package agent

import (
	"context"
	"iter"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/llm"
)

// requestProbe records the system prompt and tool names of each request.
type requestProbe struct {
	mu     sync.Mutex
	system string
	tools  map[string]bool
}

func (p *requestProbe) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.system = strings.Join(req.System, "\n\n")
	p.tools = map[string]bool{}
	for _, t := range req.Tools {
		p.tools[t.Name] = true
	}
	p.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}
}

func (p *requestProbe) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func TestChatWithholdsSandboxToolsWithoutSandboxContext(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     string
		withInfo bool
		withhold bool
	}{
		{"required_standalone", sandbox.ModeRequired, false, true},
		{"required_with_sandbox", sandbox.ModeRequired, true, false},
		{"sandbox_off", sandbox.ModeOff, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetSandboxExecutor(&SandboxExecutor{Mode: tc.mode})
			t.Cleanup(func() { SetSandboxExecutor(nil) })
			root := t.TempDir()
			ctx := t.Context()
			if tc.withInfo {
				ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "42", TaskDir: filepath.Join(root, "tasks", "42")})
			}
			p := &requestProbe{}
			c := NewChatAgent(p, "test-model", root, nil, 100000)
			if _, err := c.Chat(ctx, "assistant", "conv-805", "hello", 1, 0, false, nil); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"Bash", "WebFetch"} {
				if p.tools[name] == tc.withhold {
					t.Errorf("%s offered = %v, want %v", name, p.tools[name], !tc.withhold)
				}
			}
			if p.tools["py_exec"] {
				t.Error("a chat agent is offered py_exec")
			}
			if !p.tools["Read"] {
				t.Error("confined file tools must stay available")
			}
			if got := strings.Contains(p.system, chatNoSandboxNote); got != tc.withhold {
				t.Errorf("system prompt carries the no-sandbox note = %v, want %v", got, tc.withhold)
			}
		})
	}
}
