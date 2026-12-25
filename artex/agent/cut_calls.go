package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"iter"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// A reply can end inside the arguments of a tool call: the output token limit was
// reached, or the stream broke. Norma then replaces the arguments with "{}" and
// runs the call. The model reads that a parameter is missing, which it did send,
// and a tool without required parameters runs with its defaults.
//
// cutCallProvider puts a mark in place of such arguments, and cutCallHooks refuses
// a marked call and says why.

const (
	cutCallKey   = "artex_cut_off_call"
	cutByLimit   = "output token limit"
	cutByStream  = "the reply was interrupted"
	cutCallBegin = 200 // characters kept of what was received
)

type cutCall struct {
	Cause      string `json:"cause"`
	Characters int    `json:"characters_received"`
	Begins     string `json:"begins"`
}

// markCutCall returns the mark for arguments that are not complete, or raw as it
// is. An empty object counts as cut: some APIs return it for arguments they
// dropped, and a call that takes none is only asked for again.
func markCutCall(raw []byte, cause string) []byte {
	raw = bytes.TrimSpace(raw)
	if json.Valid(raw) && !bytes.Equal(raw, []byte("{}")) {
		return raw
	}
	text := strings.ToValidUTF8(string(raw), "?")
	begins := []rune(text)
	mark, _ := json.Marshal(map[string]cutCall{cutCallKey: {
		Cause: cause, Characters: utf8.RuneCountInString(text), Begins: string(begins[:min(len(begins), cutCallBegin)]),
	}})
	return mark
}

// cutCallOf returns the mark an input holds, or nil.
func cutCallOf(input []byte) *cutCall {
	var in map[string]json.RawMessage
	if json.Unmarshal(input, &in) != nil || len(in) != 1 || in[cutCallKey] == nil {
		return nil
	}
	var c cutCall
	if json.Unmarshal(in[cutCallKey], &c) != nil {
		return nil
	}
	return &c
}

type cutCallProvider struct{ inner llm.Provider }

// Stream holds the arguments of a call back until they end. Norma reads them only
// then, so nothing is delayed. Usage-only SEMessageStart events (such as the
// synthetic usage delta emitted by streamTaskLLM right before SEMessageDelta) are
// held until the open call closes so a trailing max_tokens still sees open==true.
func (p cutCallProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		var args bytes.Buffer
		var held []llm.StreamEvent
		open := false
		end := func(cause string) bool { // false = the consumer stopped
			if !open {
				return true
			}
			raw := bytes.Clone(args.Bytes())
			toReplay := held
			open = false
			args.Reset()
			held = nil
			if cause != "" {
				raw = markCutCall(raw, cause)
			} else if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && !json.Valid(trimmed) {
				raw = markCutCall(raw, cutByStream)
			}
			if len(raw) > 0 && !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(raw)}, nil) {
				return false
			}
			for _, h := range toReplay {
				if !yield(h, nil) {
					return false
				}
			}
			return true
		}
		for ev, err := range p.inner.Stream(ctx, req) {
			cause := ""
			switch {
			case err != nil:
				cause = cutByStream
			case ev.Type == llm.SEToolInputJSON && open:
				args.WriteString(ev.Text)
				continue
			case ev.Type == llm.SEToolUseSignature && open:
				if len(held) > 0 {
					held = append(held, ev)
					continue
				}
				if !yield(ev, nil) {
					return
				}
				continue
			case open && ev.Type == llm.SEMessageStart && ev.StopReason == "":
				held = append(held, ev)
				continue
			case ev.StopReason == "max_tokens":
				cause = cutByLimit
			}
			if !end(cause) || !yield(ev, err) {
				return
			}
			if err == nil && ev.Type == llm.SEToolUseStart {
				open = true
			}
		}
		end(cutByStream)
	}
}

func (p cutCallProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, stop, usage, err := p.inner.Complete(ctx, req)
	if err != nil {
		return msg, stop, usage, err
	}
	var cloned bool
	last := len(msg.Content) - 1
	for i := range msg.Content {
		if msg.Content[i].Type != llm.BlockToolUse {
			continue
		}
		var marked []byte
		if stop == "max_tokens" && i == last {
			marked = markCutCall(msg.Content[i].Input, cutByLimit)
		} else if trimmed := bytes.TrimSpace(msg.Content[i].Input); len(trimmed) > 0 && !json.Valid(trimmed) {
			marked = markCutCall(msg.Content[i].Input, cutByStream)
		} else {
			continue
		}
		if !bytes.Equal(marked, msg.Content[i].Input) {
			if !cloned {
				msg.Content = slices.Clone(msg.Content)
				cloned = true
			}
			msg.Content[i].Input = marked
		}
	}
	return msg, stop, usage, err
}

// cutCallHooks refuses marked calls before any other hook sees them. inner may be
// nil.
type cutCallHooks struct{ inner harness.HookRunner }

func (h cutCallHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if c := cutCallOf(input); c != nil {
		msg := "this call was not run. Your reply was interrupted before its arguments were complete, and they were lost. Send the call again."
		if c.Cause == cutByLimit {
			msg = "this call was not run. Your reply reached the output token limit before its arguments were complete, and they were lost. " +
				"Send the call again with shorter arguments: write a long file or script in several smaller parts, then use it."
		}
		hookRefusalTrackerFromContext(ctx).record(name, hookRefusalPrefix+" "+msg)
		return true, msg, nil
	}
	if h.inner == nil {
		return false, "", nil
	}
	return h.inner.PreToolUse(ctx, name, input)
}

func (h cutCallHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h cutCallHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner == nil {
		return false, nil, ""
	}
	return h.inner.Stop(ctx, messages)
}
