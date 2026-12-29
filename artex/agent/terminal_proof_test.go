package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// These tests run the real harness loop with a scripted model and stub tools:
// no database.

type proofTurn struct {
	calls     []string // tools the model calls; none = closing text
	stop      string   // "" = tool_use, or end_turn without calls
	beforeErr func()   // optional synchronization before yielding err in Stream
	err       error    // the model call fails after the content
}

// proofModel plays the turns and counts the compaction summaries it is asked for.
type proofModel struct {
	turns     []proofTurn
	calls     int
	summaries int
}

func (m *proofModel) next(req llm.CompletionRequest) (llm.Message, string, func(), error) {
	if strings.Contains(strings.Join(req.System, " "), "summarizing conversations") {
		m.summaries++
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("<summary>short</summary>")}}, "end_turn", nil, nil
	}
	turn := proofTurn{}
	if m.calls < len(m.turns) {
		turn = m.turns[m.calls]
	}
	m.calls++
	msg := llm.Message{Role: llm.RoleAssistant}
	for _, name := range turn.calls {
		msg.Content = append(msg.Content, llm.ContentBlock{Type: llm.BlockToolUse, ID: name + "-" + string(rune('0'+m.calls)), Name: name, Input: json.RawMessage(`{}`)})
	}
	stop := "tool_use"
	if len(turn.calls) == 0 {
		msg.Content = append(msg.Content, llm.TextBlock("closing words"))
		stop = "end_turn"
	}
	if turn.stop != "" {
		stop = turn.stop
	}
	return msg, stop, turn.beforeErr, turn.err
}

// proofUsage makes every turn look full, so the compactor wants a summary.
var proofUsage = llm.Usage{InputTokens: 1_000_000, OutputTokens: 1}

func (m *proofModel) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, stop, _, err := m.next(req)
	return msg, stop, proofUsage, err
}

func (m *proofModel) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, beforeErr, err := m.next(req)
		for _, b := range msg.Content {
			evs := []llm.StreamEvent{{Type: llm.SETextDelta, Text: b.Text}}
			if b.Type == llm.BlockToolUse {
				evs = []llm.StreamEvent{{Type: llm.SEToolUseStart, ToolID: b.ID, ToolName: b.Name}, {Type: llm.SEToolInputJSON, Text: string(b.Input)}}
			}
			for _, ev := range evs {
				if !yield(ev, nil) {
					return
				}
			}
		}
		if err != nil {
			if beforeErr != nil {
				// Trigger finalizeTool() on the preceding tool_use block so the
				// streamed tool runs to completion before the stream fails.
				if !yield(llm.StreamEvent{Type: llm.SETextDelta}, nil) {
					return
				}
				beforeErr()
			}
			yield(llm.StreamEvent{}, err)
			return
		}
		if yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: proofUsage}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
		}
	}
}

type proofRun struct {
	model  *proofModel
	proof  *terminalProof
	reason harness.TerminalReason
	result db.Activity
	ran    map[string]int
}

// runProof plays turns against a ToolSet whose stub tools behave as named:
// goal_met and prove_goal settle the task, prove_one leaves a goal open (as
// prove_goal, renamed by the caller through tools), and so on.
func runProof(t *testing.T, nonStreaming bool, tools map[string]func(context.Context, *ToolSet) actool.Result, edit func(*agentcore.Options), turns ...proofTurn) proofRun {
	t.Helper()
	tsx := &ToolSet{}
	run := proofRun{model: &proofModel{turns: turns}, ran: map[string]int{}}
	opts := agentcore.Options{
		Provider:       run.model,
		SystemPrompt:   []string{"planner"},
		PermissionMode: permission.ModeBypass,
		NonStreaming:   nonStreaming,
		MaxTokens:      1000,
		Compaction:     &compaction.Config{ContextWindow: 60000, KeepRecent: 1},
	}
	var ranMu sync.Mutex
	for name, body := range tools {
		opts.Tools = append(opts.Tools, writeTool(name, name, obj(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			ranMu.Lock()
			run.ran[name]++
			ranMu.Unlock()
			return body(ctx, tsx), nil
		}))
	}
	if edit != nil {
		edit(&opts)
	}
	run.proof = endOnTerminalProof(&opts, func() bool { return tsx.GoalMet })
	_, reason, err := captureRun(t.Context(), opts, "plan", func(r db.Activity) {
		if r = run.proof.describe(r, tsx); r.Kind == "result" {
			run.result = r
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	run.reason = reason
	return run
}

func settles(_ context.Context, tsx *ToolSet) actool.Result {
	tsx.GoalMet, tsx.Reason = true, "all 2 goals are met"
	return actool.Text("the task is complete")
}

func answers(text string) func(context.Context, *ToolSet) actool.Result {
	return func(context.Context, *ToolSet) actool.Result { return actool.Text(text) }
}

func refuses(text string) func(context.Context, *ToolSet) actool.Result {
	return func(context.Context, *ToolSet) actool.Result { return actool.Errorf(text) }
}

type proofTools = map[string]func(context.Context, *ToolSet) actool.Result

func eachProofMode(t *testing.T, fn func(t *testing.T, nonStreaming bool)) {
	t.Run("stream", func(t *testing.T) { fn(t, false) })
	t.Run("complete", func(t *testing.T) { fn(t, true) })
}

// After the call that completes the task the model is not asked again, neither
// for a closing sentence nor for a compaction summary.
func TestTerminalProofEndsTheRun(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"goal_met", "prove_goal"} {
		t.Run(tool, func(t *testing.T) {
			eachProofMode(t, func(t *testing.T, nonStreaming bool) {
				run := runProof(t, nonStreaming, proofTools{tool: settles, "note": answers("ok")}, nil, proofTurn{calls: []string{"note", tool}})
				if run.model.calls != 1 || run.model.summaries != 0 {
					t.Fatalf("model calls = %d, summaries = %d; want 1 and 0", run.model.calls, run.model.summaries)
				}
				if run.reason != harness.ReasonCompleted || run.ran[tool] != 1 {
					t.Fatalf("reason = %q, tool ran %d times", run.reason, run.ran[tool])
				}
				if run.result.IsError || run.result.Summary != "Task goals met: all 2 goals are met" || run.result.Detail != run.result.Summary {
					t.Fatalf("result row = %+v", run.result)
				}
				if run.result.InputTokens == nil || *run.result.InputTokens != proofUsage.InputTokens {
					t.Fatalf("the result row lost the usage of the run: %+v", run.result)
				}
			})
		})
	}
}

// Everything short of a clean, accepted proof leaves the model its next turn,
// with the compaction it would have had.
func TestTerminalProofLeavesTheModelItsTurn(t *testing.T) {
	t.Parallel()
	refusedButMet := func(_ context.Context, tsx *ToolSet) actool.Result {
		tsx.GoalMet = true
		return actool.Errorf("refused")
	}
	for name, tc := range map[string]struct {
		tools proofTools
		turn  proofTurn
	}{
		"goal_met refused":              {proofTools{"goal_met": refuses("goal_met refused: 1 of 2 goals of this task are still open")}, proofTurn{calls: []string{"goal_met"}}},
		"goal still open":               {proofTools{"prove_goal": answers("goal 4 marked met")}, proofTurn{calls: []string{"prove_goal"}}},
		"sibling failed":                {proofTools{"goal_met": settles, "note": refuses("not recorded")}, proofTurn{calls: []string{"goal_met", "note"}}},
		"proof failed, sibling passed":  {proofTools{"goal_met": refusedButMet, "note": answers("ok")}, proofTurn{calls: []string{"goal_met", "note"}}},
		"another tool":                  {proofTools{"note": settles}, proofTurn{calls: []string{"note"}}},
		"model stopped at its cap":      {proofTools{"goal_met": settles}, proofTurn{calls: []string{"goal_met"}, stop: "max_tokens"}},
		"model stopped by a refusal":    {proofTools{"goal_met": settles}, proofTurn{calls: []string{"goal_met"}, stop: "refusal"}},
		"model stopped by content rule": {proofTools{"goal_met": settles}, proofTurn{calls: []string{"goal_met"}, stop: "content_filter"}},
	} {
		t.Run(name, func(t *testing.T) {
			eachProofMode(t, func(t *testing.T, nonStreaming bool) {
				run := runProof(t, nonStreaming, tc.tools, nil, tc.turn)
				if run.model.calls != 2 || run.model.summaries == 0 {
					t.Fatalf("model calls = %d, summaries = %d; want 2 and at least 1", run.model.calls, run.model.summaries)
				}
				if run.proof.reached.Load() || run.result.Detail != "closing words" {
					t.Fatalf("reached = %v, result row = %+v", run.proof.reached.Load(), run.result)
				}
			})
		})
	}
}

// A cap on one turn does not hold back a proof given on a later one.
func TestTerminalProofAfterACutTurn(t *testing.T) {
	t.Parallel()
	eachProofMode(t, func(t *testing.T, nonStreaming bool) {
		run := runProof(t, nonStreaming, proofTools{"goal_met": settles, "note": answers("ok")}, nil,
			proofTurn{calls: []string{"note"}, stop: "max_tokens"}, proofTurn{calls: []string{"goal_met"}})
		if run.model.calls != 2 || !run.proof.reached.Load() {
			t.Fatalf("model calls = %d, reached = %v", run.model.calls, run.proof.reached.Load())
		}
	})
}

// A streamed tool can run before the model call fails. The failed turn is not in
// the conversation, so the retry goes to the model; its own proof ends the run.
func TestTerminalProofOfAFailedModelCallDoesNotCount(t *testing.T) {
	t.Parallel()
	goalMetDone := make(chan struct{}, 2)
	settleSignal := func(ctx context.Context, tsx *ToolSet) actool.Result {
		res := settles(ctx, tsx)
		select {
		case goalMetDone <- struct{}{}:
		default:
		}
		return res
	}
	failed := proofTurn{
		calls:     []string{"goal_met"},
		beforeErr: func() { <-goalMetDone },
		err:       errors.New("prompt is too long"),
	}
	retries := &retryCompactor{}
	run := runProof(t, false, proofTools{"goal_met": settleSignal, "note": answers("ok")}, func(o *agentcore.Options) { o.Compaction, o.Compactor = nil, retries },
		proofTurn{calls: []string{"note"}}, failed, proofTurn{calls: []string{"note"}}, proofTurn{calls: []string{"goal_met"}})
	if run.ran["goal_met"] != 2 || run.ran["note"] != 2 || run.model.calls != 4 || retries.reactive != 1 {
		t.Fatalf("ran = %v, model calls = %d, reactive = %d; want the retried call answered by the model", run.ran, run.model.calls, retries.reactive)
	}
}

// Even when an earlier turn had a partial prove_goal retained in history, a
// failed later model call that flipped GoalMet must not suppress the retry.
func TestTerminalProofOfAFailedModelCallAfterPartialProofDoesNotCount(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	settled := make(chan struct{}, 2)
	prove := func(ctx context.Context, tsx *ToolSet) actool.Result {
		if calls.Add(1) == 1 {
			return actool.Text("goal 1 marked met")
		}
		res := settles(ctx, tsx)
		select {
		case settled <- struct{}{}:
		default:
		}
		return res
	}
	failed := proofTurn{
		calls:     []string{"prove_goal"},
		beforeErr: func() { <-settled },
		err:       errors.New("prompt is too long"),
	}
	retries := &retryCompactor{}
	run := runProof(t, false, proofTools{"prove_goal": prove, "note": answers("ok")}, func(o *agentcore.Options) { o.Compaction, o.Compactor = nil, retries },
		proofTurn{calls: []string{"prove_goal"}}, failed, proofTurn{calls: []string{"note"}}, proofTurn{calls: []string{"prove_goal"}})
	if run.ran["prove_goal"] != 3 || run.ran["note"] != 1 || run.model.calls != 4 || retries.reactive != 1 {
		t.Fatalf("ran = %v, model calls = %d, reactive = %d; want the retried call answered by the model", run.ran, run.model.calls, retries.reactive)
	}
}

// A sibling interrupted by the run's time budget gets an error result from the
// harness: the model gets its wrap-up turn.
func TestTerminalProofWithAnInterruptedSibling(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	defer close(release)
	hang := func(context.Context, *ToolSet) actool.Result {
		<-release
		return actool.Text("too late")
	}
	run := runProof(t, false, proofTools{"goal_met": settles, "slow": hang}, func(o *agentcore.Options) {
		o.MaxDuration = 300 * time.Millisecond
		o.Settlement = &harness.Settlement{Prompt: "wrap up", MaxTurns: 1}
	}, proofTurn{calls: []string{"goal_met", "slow"}})
	if run.model.calls != 2 || run.reason != harness.ReasonTimeout {
		t.Fatalf("model calls = %d, reason = %q; want a wrap-up turn", run.model.calls, run.reason)
	}
}

// The proof may come on the last turn of the budget: the wrap-up prompt then
// follows it, and is not sent. The run keeps the reason it ended for.
func TestTerminalProofOnTheLastTurn(t *testing.T) {
	t.Parallel()
	run := runProof(t, false, proofTools{"goal_met": settles}, func(o *agentcore.Options) {
		o.MaxTurns = 1
		o.Settlement = &harness.Settlement{Prompt: "wrap up", MaxTurns: 1}
	}, proofTurn{calls: []string{"goal_met"}})
	if run.model.calls != 1 || run.model.summaries != 0 || run.reason != harness.ReasonMaxTurns {
		t.Fatalf("model calls = %d, summaries = %d, reason = %q", run.model.calls, run.model.summaries, run.reason)
	}
}

type stopAgainHooks struct {
	passHooks
	stops *atomic.Int64
}

func (h stopAgainHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	h.stops.Add(1)
	return false, []string{"look again"}, "" // the harness asks once per turn
}

// Once over, the run stays over: a Stop hook that asks for more is answered
// locally too.
func TestTerminalProofStaysReached(t *testing.T) {
	t.Parallel()
	eachProofMode(t, func(t *testing.T, nonStreaming bool) {
		var stops atomic.Int64
		run := runProof(t, nonStreaming, proofTools{"goal_met": settles}, func(o *agentcore.Options) {
			o.Hooks = stopAgainHooks{stops: &stops}
		}, proofTurn{calls: []string{"goal_met"}})
		if run.model.calls != 1 || run.model.summaries != 0 || stops.Load() != 1 {
			t.Fatalf("model calls = %d, summaries = %d, stop hooks = %d", run.model.calls, run.model.summaries, stops.Load())
		}
		if !run.proof.check([]llm.Message{llm.UserText("a conversation without the proof")}) {
			t.Fatal("the run is open again")
		}
	})
}

type plainCompactor struct{ pre int }

func (c *plainCompactor) Pre(_ context.Context, msgs []llm.Message, _ int) []llm.Message {
	c.pre++
	return msgs
}
func (c *plainCompactor) Reactive(_ context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	return msgs, false
}
func (c *plainCompactor) IsOverflow(error) bool { return false }

// retryCompactor recovers from every overflow.
type retryCompactor struct {
	plainCompactor
	reactive int
}

func (c *retryCompactor) IsOverflow(error) bool { return true }
func (c *retryCompactor) Reactive(_ context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	c.reactive++
	return msgs, true
}

type viewCompactor struct {
	plainCompactor
	views int
}

func (c *viewCompactor) View(_ context.Context, msgs []llm.Message) []llm.Message {
	c.views++
	return llm.MessagesForAPI(msgs)
}

// A host compactor (noa) keeps its per-request view, and one without a view does
// not get one. Without any context management the proof still ends the run.
func TestTerminalProofKeepsTheCompactorOfTheRun(t *testing.T) {
	t.Parallel()
	turns := []proofTurn{{calls: []string{"note"}}, {calls: []string{"goal_met"}}}
	tools := proofTools{"goal_met": settles, "note": answers("ok")}
	with := &viewCompactor{}
	run := runProof(t, false, tools, func(o *agentcore.Options) { o.Compaction, o.Compactor = nil, with }, turns...)
	if run.model.calls != 2 || with.pre != 2 || with.views < 2 {
		t.Fatalf("model calls = %d, pre = %d, views = %d", run.model.calls, with.pre, with.views)
	}
	opts := agentcore.Options{Compactor: &plainCompactor{}}
	endOnTerminalProof(&opts, func() bool { return false })
	if _, ok := opts.Compactor.(harness.ContextView); ok {
		t.Fatal("a compactor without a view was given one")
	}
	run = runProof(t, false, tools, func(o *agentcore.Options) { o.Compaction = nil }, turns...)
	if run.model.calls != 2 || !run.proof.reached.Load() {
		t.Fatalf("without a compactor: model calls = %d, reached = %v", run.model.calls, run.proof.reached.Load())
	}
}
