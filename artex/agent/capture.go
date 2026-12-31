package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// captureRun drives one agent turn-to-completion over Session.Prompt and emits a
// coalesced ActivityRecord per execution step (tool_use / tool_result / text /
// thinking / result). It is shared by every LLM agent in the system (worker,
// planner, …) so their execution is visible instead of a black box — the old
// agentcore.Run discarded every event. The emitted records carry only
// Kind/Tool/ToolUseID/IsError/Summary/Detail; the caller's emit fills in
// IntentID/Worker. Returns the final assistant text + terminal error.
//
// KindText/KindThinking arrive as streaming deltas (one event per fragment); a
// contiguous run is coalesced into a single record so the trace shows whole
// messages, not dozens of fragments.
func captureRun(ctx context.Context, opts agentcore.Options, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	s := newSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)
	return captureRunSession(ctx, s, input, emit)
}

// Keep the wrapper on the trace, and the dispatched name on both activity rows.
// A hook can refuse the wrapper before the inner tool ever runs.
type toolActivityMeta struct {
	InnerTool         string `json:"inner_tool,omitempty"`
	HookRefused       bool   `json:"hook_refused,omitempty"`
	PlatformRefused   bool   `json:"platform_refused,omitempty"`
	PlatformRefusal   string `json:"platform_refusal,omitempty"`
	CoordinationError bool   `json:"coordination_error,omitempty"`
	Interrupted       bool   `json:"interrupted,omitempty"`
}

func (m toolActivityMeta) raw() json.RawMessage {
	if m == (toolActivityMeta{}) {
		return nil
	}
	raw, _ := json.Marshal(m)
	return raw
}

// captureRunSession is captureRun over an existing session, so a caller can run
// multiple prompts on the SAME conversation (e.g. a settlement round that reuses
// the worker's accumulated context after the main run hit max_turns).
func captureRunSession(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	ctx, cancelPoll := context.WithCancelCause(ctx)
	defer cancelPoll(nil)
	pollDet := newPollLoopDetector()
	// The failure-loop guard is worker-only (WithFailLoopGuard): the engine
	// settles a worker's ErrFailLoopDetected into an operator handoff and
	// emits the result activity, but the other runs sharing this capture path
	// (planner, chat, goals) have no such handling and would skip their
	// KindResult bookkeeping on the early return.
	var failDet *failLoopDetector
	if failLoopGuardFromContext(ctx) {
		failDet = newFailLoopDetector()
	}
	gateHooks, _ := gateConstantHooksFromContext(ctx)
	gateDet := newGateConstantDetector(gateHooks)
	ctx, auditTrace := intercept.WithTrace(ctx, input, approvalHistory(s.Messages()))
	defer auditTrace.Finish()
	// Observe each model call's stop reason, so a provider refusal is reported as
	// one (terminalText) and is not answered with an idle-turn rerun (steerHooks).
	ctx = WithStopTracker(ctx)
	hookRefusals := newHookRefusalTracker()
	ctx = withHookRefusalTracker(ctx, hookRefusals)
	ctx = intercept.WithCoordinationErrorMarks(ctx)
	var reason harness.TerminalReason
	rec := func(r db.Activity) {
		if r.Kind == "text" || r.Kind == "tool_result" {
			auditTrace.Append(db.InterceptContextEntry{Kind: r.Kind, Tool: r.Tool, ToolUseID: r.ToolUseID, Text: r.Detail, IsError: r.IsError})
		}
		if emit != nil {
			emit(r)
		}
	}
	type toolCall struct{ name, inner string }
	calls := map[string]toolCall{}

	var tbuf strings.Builder
	var tkind string
	flush := func() {
		if tbuf.Len() == 0 {
			return
		}
		s := strings.TrimSpace(tbuf.String())
		k := tkind
		tbuf.Reset()
		tkind = ""
		if s != "" {
			rec(db.Activity{Kind: k, Summary: firstLine(s, 200), Detail: s})
		}
	}
	addDelta := func(kind, text string) {
		if text == "" {
			return
		}
		if tkind != "" && tkind != kind {
			flush()
		}
		tkind = kind
		tbuf.WriteString(text)
	}
	lastTool := &runTrace{startedAt: time.Now()}
	var lastUsage *llm.Usage

	var finalText string
	var rerr error
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			flush()
			if ctx.Err() != nil { // engine/user cancellation, not a provider failure
				sum, detail := terminalText(ctx, &harness.Terminal{Reason: reason, Err: ctx.Err()}, lastTool)
				rec(activityWithUsage(db.Activity{Kind: "result", IsError: false, Summary: firstLine(sum, 400), Detail: detail}, lastUsage))
				return finalText, reason, ctx.Err()
			}
			rec(activityWithUsage(db.Activity{Kind: "result", IsError: true, Summary: "execution error: " + err.Error(), Detail: err.Error()}, lastUsage))
			return finalText, reason, err
		}
		switch ev.Kind {
		case harness.KindToolUse:
			if ev.ToolUse == nil {
				continue
			}
			intercept.TouchStatefulHeartbeat(ctx)
			flush()
			call := toolCall{name: ev.ToolUse.Name}
			if inner, _, ok := intercept.UnwrapExtraTool(call.name, ev.ToolUse.Input); ok {
				call.inner = inner
			}
			calls[ev.ToolUse.ID] = call
			in := string(ev.ToolUse.Input)
			lastTool.start(ev.ToolUse.ID, ev.ToolUse.Name, in)
			auditTrace.Start(ev.ToolUse.ID, ev.ToolUse.Name, ev.ToolUse.Input)
			pollDet.onToolUse(ev.ToolUse.ID, ev.ToolUse.Name, in)
			failDet.onToolUse(ev.ToolUse.ID, ev.ToolUse.Name, in)
			gateDet.onToolUse(ev.ToolUse.ID, ev.ToolUse.Name, in)
			rec(db.Activity{Kind: "tool_use", Tool: ev.ToolUse.Name, ToolUseID: ev.ToolUse.ID,
				Summary: ev.ToolUse.Name + " " + firstLine(in, 200), Detail: in, Metadata: toolActivityMeta{InnerTool: call.inner}.raw()})
		case harness.KindToolResult:
			if ev.ToolResult == nil {
				continue
			}
			intercept.TouchStatefulHeartbeat(ctx)
			flush()
			out := blocksText(ev.ToolResult.Content)
			lastTool.done(ev.ToolResult.ToolUseID)
			auditTrace.Complete(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError)
			call := calls[ev.ToolResult.ToolUseID]
			delete(calls, ev.ToolResult.ToolUseID)
			meta := toolActivityMeta{InnerTool: call.inner}
			var fallbackTool string
			if ev.ToolResult.IsError {
				meta.HookRefused = hookRefusals.consume(call.name, out)
				if !meta.HookRefused {
					meta.PlatformRefusal, meta.PlatformRefused = hookRefusals.consumePlatformRefusal(call.name, out)
				}
				if ctx.Err() != nil && !meta.HookRefused && !meta.PlatformRefused {
					meta.Interrupted = true
				}
				// The guard checks the wrapper, while a deferred handler checks
				// its own name. Consume only the mark from the path that ran.
				fallbackTool = call.name
				if call.inner != "" && !meta.HookRefused {
					fallbackTool = call.inner
				}
			}
			meta.CoordinationError = intercept.ConsumeCoordinationError(ctx, ev.ToolResult.ToolUseID, fallbackTool, out)
			rec(db.Activity{Kind: "tool_result", Tool: call.name, ToolUseID: ev.ToolResult.ToolUseID,
				IsError: ev.ToolResult.IsError, Summary: firstLine(out, 200), Detail: out, Metadata: meta.raw()})
			out = traffic.WithoutOwnRequests(out) // AutoAR
			if gRecs, sweepDetected := gateDet.onToolResultMulti(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError); len(gRecs) > 0 || sweepDetected {
				if gateHooks.RecordGateConstant != nil {
					for _, gRec := range gRecs {
						if fid, rerr := gateHooks.RecordGateConstant(gRec); rerr == nil && fid > 0 {
							rec(db.Activity{
								Kind:    "text",
								Summary: fmt.Sprintf("Recorded gate_constant fact #%d on %s%s (HTTP %d across %d probes)", fid, gRec.Host, gRec.Path, gRec.Status, gRec.SampleCount),
							})
						}
					}
				}
				if sweepDetected && !gateHooks.DisableSweepAbort {
					cancelPoll(ErrSweepLoopDetected)
					return finalText, reason, ErrSweepLoopDetected
				}
			}
			if pollDet.onToolResult(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError) {
				cancelPoll(ErrPollLoopDetected)
				return finalText, reason, ErrPollLoopDetected
			}
			if ferr := failDet.onToolResult(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError); ferr != nil {
				cancelPoll(ferr)
				return finalText, reason, ferr
			}
		case harness.KindText:
			addDelta("text", ev.Text)
		case harness.KindThinking:
			addDelta("thinking", ev.Text)
		case harness.KindUsage:
			// live cumulative token usage (per model turn). Emitted as a non-rendered
			// "usage" activity carrying only the token fields; the UI uses the latest
			// one for a running session's live token count. Don't flush() here — the
			// buffered final-answer text must stay for the KindResult de-dup.
			if ev.Usage != nil {
				u := *ev.Usage
				lastUsage = &u
				rec(db.Activity{Kind: "usage",
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
			}
		case harness.KindResult:
			if ev.Terminal != nil {
				if ev.Terminal.Reason != harness.ReasonAbortedStreaming {
					sidequestion.Finish(ctx, ev.Terminal.Messages)
				}
				finalText = ev.Terminal.Text
				reason = ev.Terminal.Reason
				// the buffered tail text usually equals Terminal.Text (final answer);
				// drop it to avoid a duplicate record, the result row carries it.
				if tkind == "text" && strings.TrimSpace(tbuf.String()) == strings.TrimSpace(ev.Terminal.Text) {
					tbuf.Reset()
					tkind = ""
				}
				flush() // flush any trailing thinking / non-final text
				sum, detail := ev.Terminal.Text, ev.Terminal.Text
				if sum == "" || ev.Terminal.Reason == harness.ReasonAbortedTools || ev.Terminal.Reason == harness.ReasonAbortedStreaming {
					sum, detail = terminalText(ctx, ev.Terminal, lastTool)
				}
				u := ev.Terminal.Usage // cumulative token usage for this session
				code, _, _, hasAbort := AbortReason(ctx)
				isErr := ev.Terminal.Err != nil && !(hasAbort && code == "operator_handoff")
				rec(db.Activity{Kind: "result", IsError: isErr,
					Summary: firstLine(sum, 400), Detail: detail,
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
				if ev.Terminal.Err != nil {
					rerr = ev.Terminal.Err
				}
			}
		}
	}
	flush() // safety: any unflushed text if the stream ended without KindResult
	return finalText, reason, rerr
}

func activityWithUsage(activity db.Activity, usage *llm.Usage) db.Activity {
	if usage == nil {
		return activity
	}
	u := *usage
	activity.InputTokens = &u.InputTokens
	activity.OutputTokens = &u.OutputTokens
	activity.CacheReadTokens = &u.CacheReadTokens
	activity.CacheWriteTokens = &u.CacheWriteTokens
	return activity
}

// blocksText concatenates the text of a tool-result's content blocks.
func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	return b.String()
}

// firstLine returns a single-line, rune-capped preview for the summary column.
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}

// Preserve the recorded session's visible messages, excluding thinking blocks.
// This is audit context; the judge receives only bounded, paired execution
// evidence selected from it, never assistant prose or thinking blocks.
func approvalHistory(messages []llm.Message) []db.InterceptContextEntry {
	var entries []db.InterceptContextEntry
	for _, message := range messages {
		for _, block := range message.Content {
			entry := db.InterceptContextEntry{Kind: string(message.Role)}
			switch block.Type {
			case llm.BlockText:
				entry.Text = block.Text
			case llm.BlockToolUse:
				entry.Kind, entry.Tool, entry.ToolUseID, entry.Text = "tool_use", block.Name, block.ID, string(block.Input)
			case llm.BlockToolResult:
				entry.Kind, entry.ToolUseID, entry.Text, entry.IsError = "tool_result", block.ToolUseID, blocksText(block.Content), block.IsError
			default:
				continue
			}
			entries = append(entries, entry)
		}
	}
	return entries
}
