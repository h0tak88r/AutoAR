package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// forgetful looks four times and then ends. Each of its calls says that the conversation is
// full, so Norma asks it for a summary before every call but the first.
type forgetful struct {
	calls   int
	seen    []string // the conversation of every call but the summaries
	rooms   []int    // output tokens of every summary request
	heads   []string // what every summary request was about
	summary func(n int) (text, stop string, err error)
}

func conversation(msgs []llm.Message) string {
	var b strings.Builder
	var add func([]llm.ContentBlock)
	add = func(blocks []llm.ContentBlock) {
		for _, c := range blocks {
			b.WriteString(c.Text + "\n")
			add(c.Content)
		}
	}
	for _, m := range msgs {
		add(m.Content)
	}
	return b.String()
}

func (m *forgetful) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	full := llm.Usage{InputTokens: 1_000_000, OutputTokens: 1}
	msg := llm.Message{Role: llm.RoleAssistant}
	if strings.Contains(strings.Join(req.System, " "), "summarizing conversations") {
		m.rooms, m.heads = append(m.rooms, req.MaxTokens), append(m.heads, conversation(req.Messages))
		text, stop, err := m.summary(len(m.rooms))
		if text != "" {
			msg.Content = append(msg.Content, llm.TextBlock(text))
		}
		return msg, stop, full, err
	}
	m.calls++
	m.seen = append(m.seen, conversation(req.Messages))
	if m.calls > 4 {
		msg.Content = append(msg.Content, llm.TextBlock("closing words"))
		return msg, "end_turn", full, nil
	}
	msg.Content = append(msg.Content, llm.ContentBlock{Type: llm.BlockToolUse, ID: fmt.Sprint("call-", m.calls), Name: "look", Input: json.RawMessage(`{}`)})
	return msg, "tool_use", full, nil
}

func (m *forgetful) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, usage, err := m.Complete(ctx, req)
		for _, b := range msg.Content {
			if b.Type == llm.BlockText && !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: b.Text}, nil) {
				return
			}
			if b.Type == llm.BlockToolUse && !(yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: b.ID, ToolName: b.Name}, nil) &&
				yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(b.Input)}, nil)) {
				return
			}
		}
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: usage}, nil)
	}
}

// A summary that was cut off, or that says nothing, never takes the place of a conversation:
// not of a worker's and not of the planner's, which builds its own compactor.
func TestSummaryThatIsNotWholeIsNotUsed(t *testing.T) {
	const first = "the invoice number is 4711" // what the first look showed
	whole := "<analysis>notes</analysis><summary>Looked once: " + first + "</summary>"
	always := func(text, stop string, err error) func(int) (string, string, error) {
		return func(int) (string, string, error) { return text, stop, err }
	}
	firstThen := func(text, stop string) func(int) (string, string, error) {
		return func(n int) (string, string, error) {
			if n == 1 {
				return text, stop, nil
			}
			return whole, "end_turn", nil
		}
	}
	for name, c := range map[string]struct {
		summary func(int) (string, string, error)
		rooms   []int // of the first requests
		most    int   // requests in all
		used    bool
	}{
		"whole":                      {always(whole, "end_turn", nil), []int{1000}, 4, true},
		"cut once":                   {firstThen("<analysis>notes</analysis><summary>Looked at the inv", "max_tokens"), []int{1000, 2000}, 5, true},
		"cut every time":             {always("<analysis>I will first go over", "max_tokens", nil), []int{1000, 2000, 4000, 4000, 4000, 4000}, 6, false},
		"cut, as some providers say": {always("Looked at the inv", "length", nil), []int{1000, 2000}, 6, false},
		"nothing":                    {always("", "end_turn", nil), []int{1000, 1000}, 6, false},
		"only the notes for it":      {always("<analysis>notes</analysis>", "end_turn", nil), []int{1000, 1000}, 6, false},
		"an empty frame":             {always("<analysis>notes</analysis>\n<summary>\n</summary>", "end_turn", nil), []int{1000, 1000}, 6, false},
		"refused":                    {always("I cannot help with that.", "refusal", nil), []int{1000, 1000}, 6, false},
		"more room is too much": {func(n int) (string, string, error) {
			if n%2 == 0 {
				return "", "", errors.New("status 400: maximum context length exceeded")
			}
			return "Looked at the inv", "max_tokens", nil
		}, []int{1000, 2000, 1000, 2000}, 6, false},
	} {
		for _, mode := range []struct {
			name              string
			complete, planner bool
		}{{"stream", false, false}, {"complete", true, false}, {"planner stream", false, true}, {"planner complete", true, true}} {
			t.Run(name+"/"+mode.name, func(t *testing.T) {
				m, looks := &forgetful{summary: c.summary}, 0
				opts := agentcore.Options{Provider: m, SystemPrompt: []string{"worker"}, PermissionMode: permission.ModeBypass, NonStreaming: mode.complete,
					MaxTokens: 1000, Compaction: &compaction.Config{ContextWindow: 60000, KeepRecent: 1},
					Tools: []actool.CoreTool{writeTool("look", "look", obj(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) {
						if looks++; looks == 1 {
							return actool.Text(first), nil
						}
						return actool.Text("nothing new"), nil
					})}}
				if mode.planner {
					endOnTerminalProof(&opts, func() bool { return false })
				}
				text, reason, err := captureRun(t.Context(), opts, "look around", func(db.Activity) {})
				if err != nil || reason != harness.ReasonCompleted || text != "closing words" || looks != 4 {
					t.Fatalf("the run ended with %q, %s, %v after %d looks", text, reason, err, looks)
				}
				if len(m.rooms) > c.most || !slices.Equal(m.rooms[:min(len(c.rooms), len(m.rooms))], c.rooms) {
					t.Errorf("summary requests with room for %v", m.rooms)
				}
				for i, head := range m.heads {
					if strings.Contains(head, "earlier conversation truncated") || !c.used && !strings.Contains(head, "look around") {
						t.Errorf("summary request %d is not about the whole conversation:\n%.300s", i+1, head)
					}
				}
				used := false
				for i, seen := range m.seen[1:] {
					if !strings.Contains(seen, first) {
						t.Errorf("call %d has forgotten the first look:\n%s", i+2, seen)
					}
					used = used || strings.Contains(seen, "Looked once: ")
				}
				if used != c.used {
					t.Errorf("a summary was used: %v", used)
				}
			})
		}
	}
}

// quiet ends a reply without an error when the run is paused in the middle of it.
type quiet struct {
	llm.Provider
	pause func()
	stop  string
}

func (q quiet) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "<summary>Looked at the inv"}, nil) && (q.stop == "" || yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: q.stop}, nil)) {
			q.pause()
		}
	}
}

func TestSummaryOfAPausedRun(t *testing.T) {
	for stop, want := range map[string]error{"": context.Canceled, "end_turn": nil} {
		ctx, pause := context.WithCancel(t.Context())
		var got error
		for _, err := range newWholeSummaries(quiet{pause: pause, stop: stop}).Stream(ctx, llm.CompletionRequest{System: []string{summaryRequestText}, MaxTokens: 1000}) {
			got = err
		}
		if !errors.Is(got, want) {
			t.Errorf("paused after the stop reason %q: %v, want %v", stop, got, want)
		}
		pause()
	}
}
