package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// PlanningNothingLeft starts the reason stored when the planner declared that
// nothing useful is left to test. The engine ends the hunt on it.
const PlanningNothingLeft = "nothing left to test: "

// plannerBatchMax bounds how many directions one round is asked for.
const plannerBatchMax = 8

type workerCountKey struct{}

// WithWorkerCount tells a planning round how many workers the task has. Without
// it the round neither hears about free workers nor is asked about them.
func WithWorkerCount(ctx context.Context, n int) context.Context {
	return context.WithValue(ctx, workerCountKey{}, n)
}

func workerCountFrom(ctx context.Context) int {
	n, _ := ctx.Value(workerCountKey{}).(int)
	return n
}

// plannerWorkersBlock tells the planner how much work the workers have and how
// many directions fit: one for each free worker and one in reserve for every one.
func plannerWorkersBlock(ctx context.Context, ts *db.ExplorationStore) string {
	workers := workerCountFrom(ctx)
	if workers <= 0 {
		return ""
	}
	sup, err := ts.WorkSupply(ctx)
	if err != nil {
		return ""
	}
	b := fmt.Sprintf("\n\n[Workers]: %d in all; %d directions running, %d waiting. ", workers, sup.Running, sup.Ready)
	if room := min(2*workers-sup.Running-sup.Ready, plannerBatchMax); room > 0 {
		b += fmt.Sprintf("Room for up to %d new directions this round (this number replaces the limit of 4 above): work for every free worker, and one in reserve for each worker, because planning takes minutes. Only independent, untested ones; fewer is right when nothing else is worth a test.", room)
	} else {
		b += "The reserve is full: add a direction only when it is worth more than those that wait."
	}
	if stale, err := ts.StaleWaiting(ctx); err == nil && len(stale) > 0 {
		ids := make([]string, len(stale))
		for i, id := range stale {
			ids[i] = fmt.Sprintf("#%d", id)
		}
		b += " Planned before the newest results came in: " + strings.Join(ids, ", ") + ". Withdraw with kill_work what those results already answered or made pointless."
	}
	return b
}

// idleQuestion asks a round that ends without a new direction, once, why a worker
// stays free. One per Plan call, so a retry does not ask again.
type idleQuestion struct{ asked atomic.Bool }

type idleQuestionKey struct{}

func idleQuestionFrom(ctx context.Context) *idleQuestion {
	q, _ := ctx.Value(idleQuestionKey{}).(*idleQuestion)
	return q
}

// idleQuestionText is the message for a round that is about to end, or "" when it
// may end: it added work, nobody is free, the planner has declared a wait or the
// end, or nothing has changed since it was last asked. It is also asked with no
// lead on record: a model that announces directions without calling add_intent
// leaves no other trace.
func (p *Planner) idleQuestionText(ctx context.Context, ts *db.ExplorationStore, tools *ToolSet, before db.WorkSupply, refusals []string, env dataEnvelope) string {
	q, workers := idleQuestionFrom(ctx), workerCountFrom(ctx)
	if q == nil || workers <= 0 || tools.GoalMet || tools.planningOutcome.declared() {
		return ""
	}
	sup, err := ts.WorkSupply(ctx)
	if err != nil || sup.Planned > before.Planned || sup.Running+sup.Ready >= workers {
		return ""
	}
	if open, err := ts.HasOpenGoal(); err != nil || !open {
		return ""
	}
	leads, err := ts.OpenLeads(ctx)
	if err != nil {
		return ""
	}
	busy := sup.Running+sup.Ready > 0
	key := strings.Join(leads, "\n")
	// While other work runs, one question for each state of the hunt: another one
	// needs a new lead, or a direction planned since.
	if busy && !p.newLeads(ts.ID(), fmt.Sprintf("%d\n%s", sup.Planned, key)) {
		return ""
	}
	if q.asked.Swap(true) {
		return ""
	}
	var b strings.Builder
	b.WriteString("[Check by the engine, not by a person] This round has created no direction: ")
	if len(refusals) == 0 {
		b.WriteString("add_intent was not called")
	} else {
		b.WriteString("add_intent was refused")
	}
	fmt.Fprintf(&b, ". Text starts no work. %d of %d workers have nothing to do; %d directions run, %d wait.", workers-sup.Running-sup.Ready, workers, sup.Running, sup.Ready)
	if len(refusals) > 0 {
		b.WriteString("\n" + env.wrap("add_intent_errors", strings.Join(refusals, "\n")))
	}
	if len(leads) > 0 {
		tools.planningOutcome.warn()
		b.WriteString("\nOpen, and no direction was planned since:\n" + env.wrap("open_leads", key))
	}
	b.WriteString("\nCall add_intent now for what is worth a test and does not depend on a running direction.")
	if busy {
		b.WriteString(" If nothing is, say why in one sentence and end the round.")
	} else {
		b.WriteString(" If nothing is, call report_planning_wait, or report_nothing_left when no useful test is left.")
	}
	return b.String()
}

// newLeads reports whether the planner has not been asked in exactly this state yet.
func (p *Planner) newLeads(expID int64, key string) bool {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	if p.askedLeads == nil {
		p.askedLeads = map[int64]string{}
	}
	if p.askedLeads[expID] == key {
		return false
	}
	p.askedLeads[expID] = key
	return true
}

// idleHooks puts the question into the running conversation: one more turn, where
// a second round would read the whole situation again.
type idleHooks struct {
	harness.HookRunner
	question func(context.Context) string
}

func (h idleHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.HookRunner == nil {
		return false, "", nil
	}
	return h.HookRunner.PreToolUse(ctx, name, input)
}

func (h idleHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.HookRunner != nil {
		h.HookRunner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h idleHooks) Stop(ctx context.Context, messages []llm.Message) (prevent bool, blocking []string, msg string) {
	if h.HookRunner != nil {
		prevent, blocking, msg = h.HookRunner.Stop(ctx, messages)
	}
	if !prevent && len(blocking) == 0 {
		if q := h.question(ctx); q != "" {
			blocking = []string{q}
		}
	}
	return prevent, blocking, msg
}

func (o *planningOutcome) declared() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.wait != nil || o.nothingLeft != ""
}

func (o *planningOutcome) over() string { o.mu.Lock(); defer o.mu.Unlock(); return o.nothingLeft }
func (o *planningOutcome) warn()        { o.mu.Lock(); defer o.mu.Unlock(); o.warned = true }

// reportNothingLeft is how the planner ends a hunt whose goals are not all met.
// Without it an empty round and a finished hunt look the same.
func (t *ToolSet) reportNothingLeft() actool.CoreTool {
	return t.writeExpTool("report_nothing_left", "Ends the hunt: no direction runs or waits, and no useful test is left. Goals that are still open stay marked as not reached. Refused while work runs or waits, and once while something open was never planned.", obj(map[string]any{
		"reason": str("One or two sentences for the operator: what was tested, and why no further test is worth it."),
	}, "reason"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct{ Reason string }
		_ = json.Unmarshal(in, &a)
		reason := strings.Join(strings.Fields(a.Reason), " ")
		if reason == "" {
			return actool.Errorf("reason is required"), nil
		}
		sup, err := t.ts.WorkSupply(ctx)
		if err != nil {
			return actool.Result{}, err
		}
		if n := sup.Running + sup.Ready; n > 0 {
			return actool.Errorf(fmt.Sprintf("%d directions still run or wait. End the round; you are asked again when they are done.", n)), nil
		}
		leads, err := t.ts.OpenLeads(ctx)
		if err != nil {
			return actool.Result{}, err
		}
		o := &t.planningOutcome
		o.mu.Lock()
		defer o.mu.Unlock()
		if len(leads) > 0 && !o.warned {
			o.warned = true
			return actool.Errorf("Not planned yet:\n" + strings.Join(leads, "\n") + "\nPlan what is worth a test. Call this again when none of it is, and say why in the reason."), nil
		}
		o.nothingLeft = reason
		return actool.Text("Recorded. The hunt ends with this round."), nil
	})
}
