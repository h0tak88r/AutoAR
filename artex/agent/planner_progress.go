package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

type planningWait struct {
	IDs    []int64 `json:"prerequisite_ids"`
	Reason string  `json:"reason"`
}
type planningOutcome struct {
	mu   sync.Mutex
	wait *planningWait
}

func (o *planningOutcome) set(w planningWait) { o.mu.Lock(); defer o.mu.Unlock(); o.wait = &w }
func (o *planningOutcome) get() *planningWait { o.mu.Lock(); defer o.mu.Unlock(); return o.wait }

type PlanningNoProgressError struct {
	Detail              string
	Retryable           bool
	FrontierGatePayload string
	// TimedOut marks a round that ended by its own run budget (the harness
	// terminal reason ReasonTimeout) rather than by a dead end. It is a
	// timeout, so the round is retried with backoff instead of parking the
	// task in needs_attention, but it is not Retryable: the next attempt waits
	// for its scheduled check, it does not start immediately.
	TimedOut bool
}

func (e *PlanningNoProgressError) Error() string {
	return "planning made no dispatchable progress: " + e.Detail
}

// The wrapper observes explicit provider refusal flags, without interpreting
// natural-language refusal text or retrying it on a different provider. When a
// planner budget meter is attached, it also enforces the lifetime hard ceiling
// before sending any further LLM requests.
type planningProvider struct {
	llm.Provider
	refused atomic.Bool
	budget  *PlannerMeter
}

func (p *planningProvider) observe(stop string) {
	if stop == "refusal" || stop == "content_filter" {
		p.refused.Store(true)
	}
}
func (p *planningProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if p.budget != nil && p.budget.HardExhausted() {
		return llm.Message{}, "", llm.Usage{}, ErrTaskBudgetExhausted
	}
	m, s, u, e := p.Provider.Complete(ctx, req)
	p.observe(s)
	return m, s, u, e
}
func (p *planningProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.budget != nil && p.budget.HardExhausted() {
			yield(llm.StreamEvent{}, ErrTaskBudgetExhausted)
			return
		}
		for ev, err := range p.Provider.Stream(ctx, req) {
			p.observe(ev.StopReason)
			if !yield(ev, err) {
				return
			}
		}
	}
}

const legacyReportPlanningWaitDescription = "When no ready or running work remains, report why ALL remaining useful steps depend on specific existing prerequisites. For a future clock time or service window, first create the future work with add_intent(not_before=<RFC3339 with timezone>), reusing an existing matching future intent; then cite that scheduled intent (and any other real prerequisites) here. Cite same-task future-scheduled/paused/blocked intents, or confirmed blocked facts with evidence and revisit_condition. This records a wait only, never goal completion; ordinary prose is insufficient; if other authorized work is ready, dispatch it instead of waiting."

func (t *ToolSet) reportPlanningWait() actool.CoreTool {
	return t.writeExpTool("report_planning_wait", legacyReportPlanningWaitDescription+" When no ready/running work exists, graph_overview wait_candidates lists up to 5 currently eligible prerequisite IDs.", obj(map[string]any{
		"prerequisite_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "minItems": 1, "maxItems": 32},
		"reason":           str("Explain which unmet goal needs each cited prerequisite and why no independent authorized step can run now."),
	}, "prerequisite_ids", "reason"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var w planningWait
		if err := json.Unmarshal(in, &w); err != nil {
			return actool.Errorf("invalid waiting declaration"), nil
		}
		if _, err := t.ts.ValidatePlanningWait(ctx, w.IDs, w.Reason, time.Now()); err != nil {
			msg := err.Error()
			if errors.Is(err, db.ErrInvalidWaitPrerequisite) {
				msg += ". Refresh graph_overview and cite an eligible wait_candidates entry (same-task paused/blocked intent, future scheduled intent, or evidenced blocked fact)."
			}
			return actool.Errorf(msg), nil
		}
		t.planningOutcome.set(w)
		return actool.Text("Prerequisites validated. Waiting will be rechecked when this round ends; the task remains unfinished."), nil
	})
}

// Plan validates the resulting queue, not the model's final text. One immediate
// recovery is allowed. Engine scheduling supplies later bounded recovery cycles.
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, hooks harness.HookRunner, emit func(db.Activity)) (_ bool, _ string, err error) {
	if ts == nil {
		return p.planOnce(ctx, taskID, as, ts, goal, triggers, hooks, emit)
	}
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	defer func() { p.noteReassessment(ctx, err) }()
	// Here rather than in planOnce: the retry below shares the limits.
	role := newPlannerRoleHooks(hooks, ts.WorkerWorkStarted)
	hooks = role
	budgetRound := budgetRoundFrom(ctx)
	if budgetRound.Meter != nil {
		defer budgetRound.Meter.Finish()
	}
	p.compactor.OnPlannerRound(ctx, ts)
	if taskClockFrom(ctx).Final || budgetRound.WrapUp {
		return p.planOnce(ctx, taskID, as, ts, goal, triggers, hooks, emit)
	}
	parentCtx := ctx
	if p.runTimeout > 0 {
		var cancel context.CancelFunc
		grace := p.settlementGrace
		if grace <= 0 {
			grace = 2 * time.Minute
		}
		ctx, cancel = context.WithTimeout(ctx, p.runTimeout+grace)
		defer cancel()
	}
	// A failed round is recorded against the input it was given. Input that
	// arrives while it runs (a goal edit, a hint, a worker fact) then differs
	// from the recorded fingerprint and reopens planning, instead of being
	// absorbed into the failure.
	start, err := ts.PlanningSnapshot(ctx)
	if err != nil {
		return false, "", err
	}
	var reason string
	for attempt := 0; attempt < 2; attempt++ {
		role.newSession()
		var met bool
		met, reason, err = p.planOnce(ctx, taskID, as, ts, goal, triggers, hooks, emit)
		if parentCtx.Err() != nil {
			return false, reason, parentCtx.Err()
		}
		if err == nil || met {
			return met, reason, err
		}
		if errors.Is(err, ErrTaskBudgetExhausted) || (budgetRound.Meter != nil && budgetRound.Meter.Exhausted()) {
			return false, reason, err
		}
		if ctx.Err() != nil {
			err = ctx.Err()
			break
		}
		var veto *FrontierCompletenessVetoError
		if errors.As(err, &veto) {
			if attempt == 1 {
				// Defensive bound: never loop past one retry per round, and do
				// not stall cells whose guidance was never delivered yet.
				p.unmarkFrontierSpotsPrompted(taskID, ts, veto.Spots)
				return false, reason, nil
			}
			if emit != nil {
				emit(db.Activity{
					Worker:  "planner",
					Kind:    "text",
					Summary: fmt.Sprintf("Frontier completeness gate vetoed early stop (%d uncovered blind spots); retrying once", len(veto.Spots)),
					Detail:  veto.Payload,
				})
			}
			triggers = append(append([]TriggerEvent(nil), triggers...), TriggerEvent{Kind: "uncovered_frontier_gate", Detail: veto.Payload})
			continue
		}
		var empty *PlanningNoProgressError
		if !errors.As(err, &empty) || !empty.Retryable || attempt == 1 {
			break
		}
		if emit != nil {
			emit(db.Activity{Worker: "planner", Kind: "text", IsError: true, Summary: "Empty planning round detected; retrying once with the observed queue and tool failures", Detail: err.Error()})
		}
		triggers = append(append([]TriggerEvent(nil), triggers...), TriggerEvent{Kind: "planning_recovery", Detail: err.Error()})
		if empty.FrontierGatePayload != "" {
			triggers = append(triggers, TriggerEvent{Kind: "uncovered_frontier_gate", Detail: empty.FrontierGatePayload})
		}
	}
	if parentCtx.Err() != nil {
		return false, reason, parentCtx.Err()
	}
	// A per-round timeout is recoverable; a human/task cancellation is not.
	// Use the still-live task context to persist the failed round before exit.
	if ctx.Err() != nil {
		ctx = parentCtx
	}
	snap, queryErr := ts.PlanningSnapshot(ctx)
	if queryErr != nil {
		return false, reason, errors.Join(err, queryErr)
	}
	// A worker/human may have supplied runnable work just after the last check.
	if snap.Ready > 0 || snap.Running > 0 {
		var empty *PlanningNoProgressError
		if errors.As(err, &empty) && empty.Retryable {
			return false, "work became available", ts.SavePlanningProgress(ctx, snap, "active", "Work became available after the empty-round check", nil)
		}
		return false, reason, err // Do not hide provider/storage errors because unrelated work exists.
	}
	now := time.Now()
	state := "retrying"
	next := now.Add(30 * time.Second)
	var nextPtr *time.Time = &next
	var empty *PlanningNoProgressError
	if errors.As(err, &empty) {
		state = "stalled"
		switch {
		case empty.TimedOut:
			// The round ran out of its run budget: that is a timeout, not a
			// dead end. RecordPlanningRetry stores the row with its next
			// check, so the engine wakes the task again instead of parking
			// it in needs_attention with no timer.
			state = "retrying"
			nextPtr = nil
		case !empty.Retryable:
			state = "needs_attention"
			nextPtr = nil
		}
	}
	snap.Fingerprint = start.Fingerprint
	var saveErr error
	if state == "retrying" {
		// A provider, storage or timeout error: the store schedules the backoff
		// from the failures already recorded, then needs_attention.
		saveErr = ts.RecordPlanningRetry(ctx, snap, err.Error(), now)
	} else {
		saveErr = ts.SavePlanningProgress(ctx, snap, state, err.Error(), nextPtr)
	}
	if saveErr != nil {
		return false, reason, errors.Join(err, saveErr)
	}
	if emit != nil {
		progress, readErr := ts.PlanningProgress(ctx)
		if readErr != nil {
			return false, reason, errors.Join(err, readErr)
		}
		raw, _ := json.Marshal(progress)
		emit(db.Activity{Worker: "planner", Kind: "text", IsError: true, Summary: "Planning " + progress.State + ": goal unfinished and no executable work; " + err.Error(), Detail: string(raw)})
	}
	return false, reason, err
}

func (p *Planner) checkPlanningProgress(ctx context.Context, ts *db.ExplorationStore, tools *ToolSet, before db.PlanningSnapshot, terminal harness.TerminalReason, refused bool, toolErrors []string) error {
	after, err := ts.PlanningSnapshot(ctx)
	if err != nil {
		return err
	}
	// No open goals: preserve direct/goalless callers without inventing work or declaring completion.
	// Uncovered frontier cells of a coverage-mode task are unfinished work all the
	// same, so that round is held to the acceptance check below.
	uncovered := 0
	candidatesOmitted := false
	if after.OpenGoals == 0 {
		if uncovered, err = tools.coverageFrontierOpen(); err != nil {
			return err
		}
		if uncovered == 0 {
			if candidatesOmitted, err = tools.coverageFrontierCandidatesOmitted(); err != nil {
				return err
			}
			if !candidatesOmitted {
				return nil
			}
		}
	}
	if after.Ready > 0 || after.Running > 0 || after.Done > before.Done {
		return ts.SavePlanningProgress(ctx, after, "active", "Verified runnable/running work or worker completion", nil)
	}
	if w := tools.planningOutcome.get(); w != nil {
		now := time.Now()
		next, hasScheduled, err := ts.ValidatePlanningWaitKind(ctx, w.IDs, w.Reason, now)
		if err == nil {
			if hasScheduled {
				return ts.SavePlanningProgress(ctx, after, "waiting", w.Reason, &next)
			}
			return ts.WaitForPerson(ctx, after, w.Reason, now) // AutoAR: the question outlives the checks
		}
		toolErrors = append(toolErrors, "waiting declaration became invalid: "+err.Error())
	}
	detail := fmt.Sprintf("open_goals=%d ready=%d running=%d; terminal=%s. No valid wait was registered. Use add_intent for a useful non-duplicate authorized step, or report_planning_wait with existing prerequisite IDs. Do not mark unmet goals complete.", after.OpenGoals, after.Ready, after.Running, terminal)
	if uncovered > 0 {
		detail = fmt.Sprintf("uncovered_frontier_cells=%d %s", uncovered, detail)
	}
	if candidatesOmitted {
		detail = "frontier_candidates_omitted=true " + detail
	}
	if len(toolErrors) > 0 {
		detail += " Tool failures: " + strings.Join(toolErrors, "; ")
	}
	if refused {
		detail = "provider refused the request; do not automatically retry. " + detail
	}
	return &PlanningNoProgressError{Detail: detail, Retryable: !refused && terminal == harness.ReasonCompleted && (after.OpenGoals > 0 || uncovered > 0 || candidatesOmitted), TimedOut: !refused && terminal == harness.ReasonTimeout}
}

const planningRoundContract = `
Large-graph planning contract:
- Open goals take precedence over recent met goals. Use list_goals pagination when open_goals_total exceeds the visible list.
- planning_continuations and list_planning_continuations search old checkpoints and blocker facts beyond recent windows. Read node_detail and validate current relevance before continuing; a candidate is not permission to repeat work.
- Round acceptance: when an unmet goal has no ready/running work, dispatch useful authorized non-duplicate work or call report_planning_wait with existing prerequisite IDs. A normal response alone is not progress. Never duplicate paused or scheduled work to satisfy a dispatch count.
- If all remaining steps depend on a real prerequisite, explain why no independent step is available. Waiting never proves completion. Do not mark an unmet goal done to end a round.
- Scheduling and waiting: when the next action must wait for a future clock time or window (a checkpoint, service-hours gate, or rate window), create that future work with add_intent(not_before=<RFC3339 timestamp with timezone>). Before adding it, reuse an existing matching future intent instead of duplicating it. Only when no ready or running work remains, call report_planning_wait citing the scheduled intent(s) and all relevant prerequisites; if other authorized work is ready, continue dispatching it and do not register a wait. Never create a worker intent whose plan is to sleep or poll until the time arrives: a worker run has a fixed wall-clock budget and sleeping consumes it, ending as exhausted. report_planning_wait accepts only future-scheduled, paused, or blocked intents, or confirmed blocked facts with evidence and revisit_condition.
- Record incomplete work with checkpoint, and externally blocked work with evidence and revisit_condition. Budget exhaustion is incomplete work, not a negative result. The planner dispatches remaining execution through add_intent.
`
