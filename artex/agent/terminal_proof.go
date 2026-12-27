package agent

import (
	"context"
	"iter"
	"sync/atomic"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// terminalProof ends a planner run locally once the task is proven complete.
// The harness gives the model another turn after every tool result; after the
// call that settles the last goal that turn can only produce a closing sentence,
// and it may pay for a compaction summary first. From that point on this
// provider answers itself, with an empty end_turn, and no compaction runs.
type terminalProof struct {
	llm.Provider
	met func() bool // the planner's ToolSet recorded the task as complete

	cutShort atomic.Bool // the last model call hit its output cap or was refused
	reached  atomic.Bool // sticky: a later turn of the same run is not sent either
}

// endOnTerminalProof installs the shortcut. It must run after enableNoa, so that
// it is the outermost provider and holds the compactor the run really uses.
func endOnTerminalProof(opts *agentcore.Options, met func() bool) *terminalProof {
	proof := &terminalProof{Provider: opts.Provider, met: met}
	if opts.Compactor == nil && opts.Compaction != nil {
		// What agentcore builds from Compaction, which it ignores next to a Compactor.
		opts.Compactor = compaction.New(*opts.Compaction, compaction.ProviderSummarizer(newWholeSummaries(opts.Provider), opts.MaxTokens, opts.NonStreaming)) // AutoAR: newWholeSummaries
		opts.Compaction = nil
	}
	if opts.Compactor != nil {
		inner := opts.Compactor
		wrapped := &proofCompactor{Compactor: inner, proof: proof}
		opts.Compactor = wrapped
		if view, ok := inner.(harness.ContextView); ok {
			opts.Compactor = proofContextCompactor{proofCompactor: wrapped, ContextView: view}
		}
	}
	opts.Provider = proof
	return proof
}

// check reports whether the run is over. The conversation decides, not the flag
// alone: a tool that ran during a model call that failed afterwards is not in it,
// and the retried call goes to the model as usual.
func (p *terminalProof) check(msgs []llm.Message) bool {
	if p.reached.Load() {
		return true
	}
	if p.cutShort.Load() || !endsWithProof(msgs) || !p.met() {
		return false
	}
	p.reached.Store(true)
	return true
}

// endsWithProof reports whether the last assistant message called goal_met or
// prove_goal and every call of that message succeeded. A sibling that failed or
// was interrupted (the harness then writes an error result for it) leaves the
// model its turn.
func endsWithProof(msgs []llm.Message) bool {
	last := len(msgs) - 1
	for last >= 0 && msgs[last].Role != llm.RoleAssistant {
		last--
	}
	if last < 0 {
		return false
	}
	succeeded := map[string]bool{}
	for _, m := range msgs[last+1:] {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolResult && !b.IsError {
				succeeded[b.ToolUseID] = true
			}
		}
	}
	proof := false
	for _, call := range msgs[last].ToolUses() {
		if !succeeded[call.ID] {
			return false
		}
		proof = proof || call.Name == "goal_met" || call.Name == "prove_goal"
	}
	return proof
}

// describe gives the result row of a run that ended here the text its model was
// not asked for.
func (p *terminalProof) describe(r db.Activity, tsx *ToolSet) db.Activity {
	if r.Kind == "result" && !r.IsError && p.reached.Load() {
		r.Detail = "Task goals met: " + tsx.Reason
		r.Summary = firstLine(r.Detail, 400)
	}
	return r
}

func (p *terminalProof) observe(stop string) {
	if stop == "max_tokens" || IsRefusalStop(stop) {
		p.cutShort.Store(true)
	}
}

func (p *terminalProof) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if p.check(req.Messages) {
		return llm.Message{Role: llm.RoleAssistant}, "end_turn", llm.Usage{}, nil
	}
	p.cutShort.Store(false)
	m, stop, usage, err := p.Provider.Complete(ctx, req)
	if err != nil {
		p.cutShort.Store(true)
	}
	p.observe(stop)
	return m, stop, usage, err
}

func (p *terminalProof) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.check(req.Messages) {
			if yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			}
			return
		}
		p.cutShort.Store(false)
		for ev, err := range p.Provider.Stream(ctx, req) {
			if err != nil {
				p.cutShort.Store(true)
			}
			p.observe(ev.StopReason)
			if !yield(ev, err) {
				return
			}
		}
	}
}

// proofCompactor leaves the conversation alone once the run is over.
type proofCompactor struct {
	harness.Compactor
	proof *terminalProof
}

func (c *proofCompactor) Pre(ctx context.Context, msgs []llm.Message, lastInputTokens int) []llm.Message {
	if c.proof.check(msgs) {
		return msgs
	}
	return c.Compactor.Pre(ctx, msgs, lastInputTokens)
}

// proofContextCompactor keeps the per-request view of a compactor that has one.
type proofContextCompactor struct {
	*proofCompactor
	harness.ContextView
}
