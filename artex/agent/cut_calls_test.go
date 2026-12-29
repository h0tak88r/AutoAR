package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// turnsProvider plays one scripted event list per model call and keeps the
// requests. A turn may end in an error.
type turnsProvider struct {
	mu    sync.Mutex
	turns [][]llm.StreamEvent
	errs  map[int]error // turn index -> error that ends it
	reqs  []llm.CompletionRequest
}

func (p *turnsProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	n := len(p.reqs)
	p.reqs = append(p.reqs, req)
	p.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		if n < len(p.turns) {
			events = p.turns[n]
		}
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
		if err := p.errs[n]; err != nil {
			yield(llm.StreamEvent{}, err)
		}
	}
}

// Complete returns the arguments as they came, as the SDK's adapters do.
func (p *turnsProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, stop := llm.Message{Role: llm.RoleAssistant}, ""
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		switch ev.Type {
		case llm.SETextDelta:
			msg.Content = append(msg.Content, llm.TextBlock(ev.Text))
		case llm.SEToolUseStart:
			msg.Content = append(msg.Content, llm.ContentBlock{Type: llm.BlockToolUse, ID: ev.ToolID, Name: ev.ToolName})
		case llm.SEToolInputJSON:
			b := &msg.Content[len(msg.Content)-1]
			b.Input = append(b.Input, ev.Text...)
		case llm.SEMessageDelta:
			stop = ev.StopReason
		}
	}
	return msg, stop, llm.Usage{}, nil
}

func callEvents(id, name string, args ...string) []llm.StreamEvent {
	out := []llm.StreamEvent{{Type: llm.SEToolUseStart, ToolID: id, ToolName: name}}
	for _, a := range args {
		out = append(out, llm.StreamEvent{Type: llm.SEToolInputJSON, Text: a})
	}
	return out
}

func turn(stop string, calls ...[]llm.StreamEvent) []llm.StreamEvent {
	out := slices.Concat(calls...)
	if stop != "" {
		out = append(out, llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, llm.StreamEvent{Type: llm.SEMessageStop})
	}
	return out
}

// noteTool records the inputs it runs with. It requires nothing, so an empty input
// runs too.
func noteTool(ran *[]string, mu *sync.Mutex) actool.CoreTool {
	schema := map[string]any{"type": "object", "properties": map[string]any{"text": map[string]any{"type": "string"}}}
	return writeTool("note", "note", schema, func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		mu.Lock()
		defer mu.Unlock()
		*ran = append(*ran, string(in))
		return actool.Text("noted"), nil
	})
}

func TestCutToolCallIsNotRunAndTheModelIsTold(t *testing.T) {
	t.Parallel()
	long := `{"text":"` + strings.Repeat("a", 500)
	for name, tc := range map[string]struct {
		first  []llm.StreamEvent
		ran    []string
		told   []string // tool use ids whose result says the call was cut
		quotes string   // what the mark in the conversation holds
	}{
		"arguments cut":           {turn("max_tokens", callEvents("c1", "note", `{"text":"par`, `tial`)), nil, []string{"c1"}, `"characters_received":16,"begins":"{\"text\":\"partial"`},
		"no arguments yet":        {turn("max_tokens", callEvents("c1", "note")), nil, []string{"c1"}, `"characters_received":0,"begins":""`},
		"arguments dropped":       {turn("max_tokens", callEvents("c1", "note", `{}`)), nil, []string{"c1"}, `"characters_received":2`},
		"long arguments cut":      {turn("max_tokens", callEvents("c1", "note", long)), nil, []string{"c1"}, `"characters_received":509,"begins":"{\"text\":\"` + strings.Repeat("a", 191) + `"`},
		"only the last one cut":   {turn("max_tokens", callEvents("c1", "note", `{"text":"one"}`), callEvents("c2", "note", `{"text":"tw`)), []string{`{"text":"one"}`}, []string{"c2"}, `"begins":"{\"text\":\"tw"`},
		"complete at the limit":   {turn("max_tokens", callEvents("c1", "note", `{"text":`, `"one"}`)), []string{`{"text":"one"}`}, nil, ""},
		"not cut":                 {turn("tool_use", callEvents("c1", "note", `{"text":"one"}`), callEvents("c2", "note", `{"text":"two"}`)), []string{`{"text":"one"}`, `{"text":"two"}`}, nil, ""},
		"no arguments, not cut":   {turn("tool_use", callEvents("c1", "note", `{}`)), []string{`{}`}, nil, ""},
		"no stop reason, not cut": {turn("", callEvents("c1", "note", `{"text":"one"}`)), []string{`{"text":"one"}`}, nil, ""},
	} {
		for _, nonStreaming := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "/stream", true: "/complete"}[nonStreaming], func(t *testing.T) {
				var ran []string
				var mu sync.Mutex
				p := &turnsProvider{turns: [][]llm.StreamEvent{tc.first}}
				s := newSession(agentcore.Options{Provider: p, Tools: []actool.CoreTool{noteTool(&ran, &mu)}, NonStreaming: nonStreaming, MaxTurns: 5})
				defer s.Close()
				var acts []db.Activity
				if _, _, err := captureRunSession(t.Context(), s, "go", func(a db.Activity) { acts = append(acts, a) }); err != nil {
					t.Fatal(err)
				}
				slices.Sort(ran)
				if !slices.Equal(ran, tc.ran) {
					t.Errorf("tool ran with %q, want %q", ran, tc.ran)
				}
				if len(p.reqs) != 2 {
					t.Fatalf("%d model calls, want 2", len(p.reqs))
				}
				var told []string
				var history string
				for _, m := range p.reqs[1].Messages {
					for _, b := range m.Content {
						history += string(b.Input)
						if text := blocksText(b.Content); b.Type == llm.BlockToolResult && b.IsError {
							told = append(told, b.ToolUseID)
							if !strings.HasPrefix(text, hookRefusalPrefix+" this call was not run.") || !strings.Contains(text, "output token limit") || !strings.Contains(text, "smaller parts") {
								t.Errorf("result of %s: %q", b.ToolUseID, text)
							}
						}
					}
				}
				if !slices.Equal(told, tc.told) || !strings.Contains(history, tc.quotes) || strings.Contains(history, cutCallKey) != (tc.quotes != "") {
					t.Errorf("told=%v want %v, conversation inputs %s", told, tc.told, history)
				}
				// The platform refused it, and says so in the record.
				for _, a := range acts {
					if a.Kind == "tool_result" && slices.Contains(tc.told, a.ToolUseID) != (string(a.Metadata) == `{"hook_refused":true}`) {
						t.Errorf("result of %s recorded with metadata %s", a.ToolUseID, a.Metadata)
					}
				}
			})
		}
	}
}

// A stream that breaks inside the arguments ends the run, but Norma has already
// started the call by then.
func TestCallCutByABrokenStreamIsNotRun(t *testing.T) {
	t.Parallel()
	var ran []string
	var mu sync.Mutex
	p := &turnsProvider{turns: [][]llm.StreamEvent{turn("", callEvents("c1", "note", `{"text":"one"}`), callEvents("c2", "note", `{"te`))}, errs: map[int]error{0: errors.New("connection reset")}}
	s := newSession(agentcore.Options{Provider: p, Tools: []actool.CoreTool{noteTool(&ran, &mu)}, MaxTurns: 5})
	uses := map[string]string{}
	_, reason, _ := captureRunSession(t.Context(), s, "go", func(a db.Activity) {
		if a.Kind == "tool_use" {
			uses[a.ToolUseID] = a.Detail
		}
	})
	s.Close()
	if reason != harness.ReasonModelError {
		t.Fatalf("reason=%v, want a model error", reason)
	}
	if c := cutCallOf([]byte(uses["c2"])); c == nil || c.Cause != cutByStream || cutCallOf([]byte(uses["c1"])) != nil {
		t.Errorf("recorded calls %v, want only c2 marked", uses)
	}
	block, msg, _ := cutCallHooks{}.PreToolUse(t.Context(), "note", []byte(uses["c2"]))
	if !block || strings.Contains(msg, "limit") || !strings.Contains(msg, "interrupted") {
		t.Errorf("block=%v msg=%q", block, msg)
	}
}

// A reply can also reach the limit in its text, or before it says anything.
func TestCutReplyWithoutACallIsLeftAlone(t *testing.T) {
	t.Parallel()
	for _, first := range [][]llm.StreamEvent{turn("max_tokens"), {{Type: llm.SETextDelta, Text: "half a sen"}, {Type: llm.SEMessageDelta, StopReason: "max_tokens"}}} {
		msg, stop, _, err := cutCallProvider{&turnsProvider{turns: [][]llm.StreamEvent{first}}}.Complete(t.Context(), llm.CompletionRequest{})
		if err != nil || stop != "max_tokens" || len(msg.Content) > 1 || (len(msg.Content) == 1 && (msg.Content[0].Input != nil || msg.Content[0].Text != "half a sen")) {
			t.Errorf("msg=%+v stop=%q err=%v", msg, stop, err)
		}
	}
}

// innerHooks answers like a guard and counts what reaches it.
type innerHooks struct{ pre, post, stop *int }

func (h innerHooks) PreToolUse(_ context.Context, _ string, in []byte) (bool, string, []byte) {
	*h.pre++
	return false, "", append([]byte(nil), `{"text":"rewritten"}`...)
}
func (h innerHooks) PostToolUse(context.Context, string, []byte, []byte, bool) { *h.post++ }
func (h innerHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	*h.stop++
	return true, nil, "stopped by the inner hook"
}

func TestCutCallHooksKeepTheInnerHooks(t *testing.T) {
	t.Parallel()
	var pre, post, stop int
	var ran []string
	var mu sync.Mutex
	p := &turnsProvider{turns: [][]llm.StreamEvent{
		turn("max_tokens", callEvents("c1", "note", `{"te`)),
		turn("tool_use", callEvents("c2", "note", `{"text":"one"}`)),
	}}
	s := newSession(agentcore.Options{Provider: p, Tools: []actool.CoreTool{noteTool(&ran, &mu)}, Hooks: innerHooks{&pre, &post, &stop}, MaxTurns: 5})
	defer s.Close()
	_, reason, err := captureRunSession(t.Context(), s, "go", nil)
	if err != nil {
		t.Fatal(err)
	}
	if pre != 1 || post != 1 || stop != 1 || reason != harness.ReasonStopHookPrevented || !slices.Equal(ran, []string{`{"text":"rewritten"}`}) {
		t.Errorf("pre=%d post=%d stop=%d reason=%v ran=%q", pre, post, stop, reason, ran)
	}
}

func TestCutCallMarkIsRecognisedOnlyWhole(t *testing.T) {
	t.Parallel()
	if cutCallOf(markCutCall([]byte(`{"a`), cutByLimit)) == nil {
		t.Error("a mark was not recognised")
	}
	for _, in := range []string{``, `{}`, `{"command":"id"}`, `{"command":"` + cutCallKey + `"}`, `{"` + cutCallKey + `":{},"command":"id"}`, `{"` + cutCallKey + `":"x"}`, `[1]`} {
		if cutCallOf([]byte(in)) != nil {
			t.Errorf("%s taken for a mark", in)
		}
	}
}

// Other stream events keep their place: a signature belongs to the open call, and
// the arguments come before what ends them.
func TestCutCallProviderKeepsTheEventOrder(t *testing.T) {
	t.Parallel()
	p := &turnsProvider{turns: [][]llm.StreamEvent{{
		{Type: llm.SEMessageStart}, {Type: llm.SETextDelta, Text: "x"},
		{Type: llm.SEToolUseStart, ToolID: "a"}, {Type: llm.SEToolInputJSON, Text: `{"k":`}, {Type: llm.SEToolUseSignature, Text: "sig"}, {Type: llm.SEToolInputJSON, Text: `1}`},
		{Type: llm.SEToolUseStart, ToolID: "b", ToolIndex: 1}, {Type: llm.SEToolInputJSON, Text: `{"k":2}`},
		{Type: llm.SEToolUseStart, ToolID: "c", ToolIndex: 2}, {Type: llm.SETextDelta, Text: "y"},
		{Type: llm.SEMessageDelta, StopReason: "max_tokens"}, {Type: llm.SEMessageStop},
	}}}
	var got []string
	for ev, err := range (cutCallProvider{p}).Stream(t.Context(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, string(ev.Type)+" "+ev.Text+ev.ToolID+ev.StopReason)
	}
	want := []string{"message_start ", "text_delta x", "tool_use_start a", "tool_use_signature sig", `tool_input_delta {"k":1}`,
		"tool_use_start b", `tool_input_delta {"k":2}`, "tool_use_start c", "text_delta y", "message_delta max_tokens", "message_stop "}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	for stop := range want { // a consumer that stops is not called again
		n := 0
		for range (cutCallProvider{&turnsProvider{turns: p.turns}}).Stream(t.Context(), llm.CompletionRequest{}) {
			if n++; n > stop {
				break
			}
		}
	}
}

// Usage-only SEMessageStart events (emitted by streamTaskLLM right before
// SEMessageDelta) must not close the open call before max_tokens arrives, and any
// signature arriving after a held usage event must stay behind it.
func TestCutCallProviderHoldsUsageBeforeMaxTokensAndPreservesOrder(t *testing.T) {
	t.Parallel()
	usage := llm.Usage{InputTokens: 10, OutputTokens: 5}
	for name, tc := range map[string]struct {
		events  []llm.StreamEvent
		ran     []string
		wantCut bool
	}{
		"cut after usage event": {
			events: []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "c1", ToolName: "note"},
				{Type: llm.SEToolInputJSON, Text: `{"text":"par`},
				{Type: llm.SEMessageStart, Usage: usage},
				{Type: llm.SEMessageDelta, StopReason: "max_tokens"},
				{Type: llm.SEMessageStop},
			},
			wantCut: true,
		},
		"complete at limit after usage event": {
			events: []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "c1", ToolName: "note"},
				{Type: llm.SEToolInputJSON, Text: `{"text":"one"}`},
				{Type: llm.SEMessageStart, Usage: usage},
				{Type: llm.SEMessageDelta, StopReason: "max_tokens"},
				{Type: llm.SEMessageStop},
			},
			ran: []string{`{"text":"one"}`},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var ran []string
			var mu sync.Mutex
			p := &turnsProvider{turns: [][]llm.StreamEvent{tc.events}}
			s := newSession(agentcore.Options{Provider: p, Tools: []actool.CoreTool{noteTool(&ran, &mu)}, MaxTurns: 5})
			defer s.Close()
			if _, _, err := captureRunSession(t.Context(), s, "go", nil); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(ran, tc.ran) {
				t.Fatalf("ran=%q, want %q", ran, tc.ran)
			}
			if len(p.reqs) != 2 {
				t.Fatalf("%d model calls, want 2", len(p.reqs))
			}
			var gotRefusal string
			for _, m := range p.reqs[1].Messages {
				for _, b := range m.Content {
					if b.Type == llm.BlockToolResult && b.IsError {
						gotRefusal = blocksText(b.Content)
					}
				}
			}
			if tc.wantCut {
				if !strings.Contains(gotRefusal, "output token limit") || !strings.Contains(gotRefusal, "smaller parts") {
					t.Errorf("refusal=%q, want output token limit cause", gotRefusal)
				}
			} else if gotRefusal != "" {
				t.Errorf("unexpected refusal=%q", gotRefusal)
			}
		})
	}

	// Verify exact replay order when a signature arrives behind a held usage event.
	p := &turnsProvider{turns: [][]llm.StreamEvent{{
		{Type: llm.SEToolUseStart, ToolID: "a"},
		{Type: llm.SEToolInputJSON, Text: `{"k":1}`},
		{Type: llm.SEMessageStart, Usage: usage},
		{Type: llm.SEToolUseSignature, Text: "sig"},
		{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		{Type: llm.SEMessageStop},
	}}}
	var got []string
	for ev, err := range (cutCallProvider{p}).Stream(t.Context(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, string(ev.Type)+" "+ev.Text+ev.ToolID+ev.StopReason)
	}
	want := []string{
		"tool_use_start a",
		`tool_input_delta {"k":1}`,
		"message_start ",
		"tool_use_signature sig",
		"message_delta tool_use",
		"message_stop ",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// A stream that ends silently (no error, no message_delta) with incomplete or
// missing arguments must still refuse the call rather than running with "{}".
func TestSilentEOFWithIncompleteArgsIsRefused(t *testing.T) {
	t.Parallel()
	for name, first := range map[string][]llm.StreamEvent{
		"partial json silent eof": callEvents("c1", "note", `{"text":"par`),
		"no json silent eof":      callEvents("c1", "note"),
		"mid-stream invalid json": slices.Concat(callEvents("c1", "note", `{"text":"par`), callEvents("c2", "note", `{"text":"ok"}`), []llm.StreamEvent{{Type: llm.SEMessageDelta, StopReason: "tool_use"}, {Type: llm.SEMessageStop}}),
	} {
		t.Run(name, func(t *testing.T) {
			var ran []string
			var mu sync.Mutex
			p := &turnsProvider{turns: [][]llm.StreamEvent{first}}
			s := newSession(agentcore.Options{Provider: p, Tools: []actool.CoreTool{noteTool(&ran, &mu)}, MaxTurns: 5})
			defer s.Close()
			if _, _, err := captureRunSession(t.Context(), s, "go", nil); err != nil {
				t.Fatal(err)
			}
			var wantRan []string
			if name == "mid-stream invalid json" {
				wantRan = []string{`{"text":"ok"}`}
			}
			if !slices.Equal(ran, wantRan) {
				t.Fatalf("ran=%q, want %q", ran, wantRan)
			}
			var gotErr string
			for _, m := range p.reqs[1].Messages {
				for _, b := range m.Content {
					if b.Type == llm.BlockToolResult && b.ToolUseID == "c1" && b.IsError {
						gotErr = blocksText(b.Content)
					}
				}
			}
			if !strings.Contains(gotErr, "this call was not run.") || !strings.Contains(gotErr, "interrupted") {
				t.Errorf("c1 result=%q, want interrupted refusal", gotErr)
			}
		})
	}
}
