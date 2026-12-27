package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// stubborn runs the same command six times and then ends.
type stubborn struct {
	llm.Provider
	command string
	calls   int
}

func (m *stubborn) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg := llm.Message{Role: llm.RoleAssistant}
	if m.calls++; m.calls > 6 {
		msg.Content = append(msg.Content, llm.TextBlock("closing words"))
		return msg, "end_turn", llm.Usage{}, nil
	}
	in, _ := json.Marshal(map[string]string{"command": m.command})
	msg.Content = append(msg.Content, llm.ContentBlock{Type: llm.BlockToolUse, ID: fmt.Sprint("call-", m.calls), Name: "Bash", Input: in})
	return msg, "tool_use", llm.Usage{}, nil
}

// The numbers of a command's own requests are new each time. A command that goes on giving the
// same answer is a loop all the same.
func TestOwnRequestsHideNoLoop(t *testing.T) {
	const poll, fail = "sleep 5; curl -s https://app.example.com/export/7", "curl -sf https://app.example.com/export/7"
	for name, c := range map[string]struct {
		command string
		failed  bool
		answer  func(n int) string
		want    error
	}{
		"polls the same answer": {poll, false, func(int) string { return "pending" }, ErrPollLoopDetected},
		"polls and gets on":     {poll, false, func(n int) string { return fmt.Sprint("done ", n, " of 9") }, nil},
		"fails the same way":    {fail, true, func(int) string { return "curl: (22) error: 403" }, ErrFailLoopDetected},
		"fails in new ways":     {fail, true, func(n int) string { return fmt.Sprint("curl: (22) error: ", 500+n) }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			m, runs := &stubborn{command: c.command}, 0
			_, _, err := captureRun(WithFailLoopGuard(t.Context()), agentcore.Options{Provider: m, SystemPrompt: []string{"worker"},
				PermissionMode: permission.ModeBypass, NonStreaming: true, MaxTokens: 1000,
				Tools: []actool.CoreTool{writeTool("Bash", "Bash", obj(map[string]any{"command": map[string]any{"type": "string"}}), func(context.Context, json.RawMessage) (actool.Result, error) {
					runs++
					res := actool.Text(c.answer(runs))
					res.IsError = c.failed
					return appendBashLoopDigest(res, fmt.Sprintf("[recorded requests of this command: id for traffic_get, method, path, status]\n17983201%02d-0003 GET /export/7 403", runs)), nil
				})}}, "watch the export", func(db.Activity) {})
			if !errors.Is(err, c.want) || c.want != nil && runs != 3 {
				t.Fatalf("after %d runs: %v, want %v", runs, err, c.want)
			}
		})
	}
}
