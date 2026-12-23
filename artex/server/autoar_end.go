package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

// Nobody watches a hunt, so AutoAR gives it one hard ceiling, and it waits by itself
// while no model answers. Everything else about its end is upstream's.
const (
	huntMaxChecks = 1000           // checks of one run; days of work for several workers
	huntOutageMax = 24 * time.Hour // without a model
	huntPlanRetry = 30 * time.Minute
	huntSlowPlans = 6 // more planning rounds that run out of time; each one costs a whole round of the model

	// planStalled starts the reason of a planning round that added nothing (agent.PlanningNoProgressError).
	planStalled = "planning made no dispatchable progress: "
)

// huntOutageWaits is how long the workers of a hunt wait after each round of failed
// model calls; the last one repeats. Changed by tests.
var huntOutageWaits = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute}

// huntOutage tracks one hunt's failing model calls.
type huntOutage struct {
	mu    sync.Mutex
	since time.Time // first failure; zero while the model answers
	until time.Time // no check starts before
	step  int
	ok    time.Time           // last check that got its answers
	first map[int64]time.Time // when a check first failed
}

func (e *Engine) outage(taskID string) *huntOutage {
	v, _ := e.outages.LoadOrStore(taskID, &huntOutage{first: map[int64]time.Time{}})
	return v.(*huntOutage)
}

// modelHeld reports whether the hunt waits for the model to come back.
func (e *Engine) modelHeld(taskID string) bool {
	return !e.modelRetryAt(taskID).IsZero()
}

// modelRetryAt is when a hunt that waits for the model tries again, or zero.
func (e *Engine) modelRetryAt(taskID string) time.Time {
	v, ok := e.outages.Load(taskID)
	if !ok {
		return time.Time{}
	}
	o := v.(*huntOutage)
	o.mu.Lock()
	defer o.mu.Unlock()
	if !time.Now().Before(o.until) {
		return time.Time{}
	}
	return o.until
}

// endModelWait lets the checks of a hunt start again. What is known about single
// checks stays.
func (e *Engine) endModelWait(taskID string) {
	if v, ok := e.outages.Load(taskID); ok {
		o := v.(*huntOutage)
		o.mu.Lock()
		o.since, o.until, o.step = time.Time{}, time.Time{}, 0
		o.mu.Unlock()
	}
}

// modelsBack lets a hunt that waits for a model go on now and not after the rest of
// its wait. It reports whether the hunt waited for one.
func (e *Engine) modelsBack(ctx context.Context, t *Task) bool {
	if t.Store == nil || e.IsPaused(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
		return false
	}
	if !e.modelHeld(t.ID) {
		p, err := t.Store.PlanningProgress(ctx)
		if err != nil || p.State != "retrying" {
			return false
		}
	}
	e.ResumePlanning(t)
	return true
}

func (e *Engine) modelAnswered(taskID string) {
	if v, ok := e.outages.Load(taskID); ok {
		o := v.(*huntOutage)
		o.mu.Lock()
		o.since, o.until, o.step, o.ok = time.Time{}, time.Time{}, 0, time.Now()
		o.mu.Unlock()
	}
}

// modelFailed plans the next try of a check whose model calls failed. again is
// false when the model answered other checks since this one first failed: then the
// check is the problem. down is set once the model has been away for too long.
func (e *Engine) modelFailed(taskID string, intentID int64, now time.Time) (again, down bool, wait time.Duration) {
	o := e.outage(taskID)
	o.mu.Lock()
	defer o.mu.Unlock()
	if first, seen := o.first[intentID]; seen && o.ok.After(first) {
		delete(o.first, intentID)
		return false, false, 0
	} else if !seen {
		o.first[intentID] = now
	}
	if o.since.IsZero() {
		o.since = now
	}
	if now.Sub(o.since) >= huntOutageMax {
		o.since, o.until, o.step = time.Time{}, time.Time{}, 0 // a resume starts afresh
		return true, true, 0
	}
	if now.Before(o.until) { // another worker of the hunt failed a moment ago
		return true, false, 0
	}
	wait = huntOutageWaits[min(o.step, len(huntOutageWaits)-1)]
	o.step++
	o.until = now.Add(wait)
	return true, false, wait
}

// holdForModel puts the check back and lets the hunt wait. False means the check
// is settled like any other failure.
func (e *Engine) holdForModel(t *Task, intentID int64, token string, cause error) bool {
	again, down, wait := e.modelFailed(t.ID, intentID, time.Now())
	if !again {
		return false
	}
	if err := t.Store.SettleIntentClaim(intentID, token, "open"); err != nil {
		log.Printf("[autoar] task %s intent #%d: put back after a model failure: %v", t.ID, intentID, err)
		return true
	}
	e.noteModelWait(t, down, wait, cause)
	return true
}

func (e *Engine) noteModelWait(t *Task, down bool, wait time.Duration, cause error) {
	switch {
	case down:
		e.pauseHunt(t, "Paused: no model has answered for 24 hours. Last error: "+huntError(cause)+" Resume the hunt when the models work again; it goes on where it stopped.")
	case wait > 0:
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true,
			Summary: fmt.Sprintf("No model answers. The hunt waits and tries again in %d min. Last error: %s", int(wait.Minutes()), huntError(cause))})
	}
}

// holdGoals waits like holdForModel when no model answers the first call of a hunt,
// which works out its goals. True means try again; false, that the hunt was stopped
// meanwhile or that waiting does not help. createGoals' own errors wrap no other.
func (e *Engine) holdGoals(ctx context.Context, t *Task, cause error) bool {
	if !e.unattended || errors.Unwrap(cause) == nil || errors.Is(cause, agent.ErrGoalDecompositionContract) ||
		!retryableWorkerModelError(harness.ReasonModelError, cause) || !isRetryableStreamError(cause) {
		return false
	}
	again, down, wait := e.modelFailed(t.ID, 0, time.Now())
	e.noteModelWait(t, down, wait, cause)
	for e.modelHeld(t.ID) {
		if sleepCtx(ctx, time.Second) {
			break
		}
	}
	return again && ctx.Err() == nil
}

var providerMessage = regexp.MustCompile(`"message"\s*:\s*("(?:[^"\\]|\\.)*")`)

// plainError is the sentence a model provider answered with, without the JSON and
// the steps around it. A text without such an answer stays as it is.
func plainError(text string) string {
	var plain string
	if m := providerMessage.FindStringSubmatch(text); m != nil && json.Unmarshal([]byte(m[1]), &plain) == nil && plain != "" {
		return plain
	}
	return text
}

func huntError(err error) string {
	if err == nil {
		return "none."
	}
	return strings.TrimRight(preview(plainError(err.Error()), 240), ". ") + "."
}

func (e *Engine) pauseHunt(t *Task, reason string) { e.pauseHuntNoted(t, reason, nil) }

func (e *Engine) pauseHuntNoted(t *Task, reason string, meta json.RawMessage) {
	if err := e.m.applyTaskPause(t.ID, reason); err != nil {
		log.Printf("[autoar] task %s: pause: %v", t.ID, err)
		return
	}
	e.Pause(t.ID, agent.AbortPausedByOrchestrator)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: reason, Metadata: meta})
}

// huntOver pauses a hunt that used up its checks. It is asked before every planning
// round. Paused and not ended: only a paused hunt can be resumed. The note starts the
// next allowance.
func (e *Engine) huntOver(ctx context.Context, t *Task) bool {
	n, err := t.Store.ChecksOfRun(ctx)
	if err != nil {
		log.Printf("[autoar] task %s: count the checks: %v", t.ID, err)
		return false
	}
	if n < huntMaxChecks {
		return false
	}
	e.pauseHuntNoted(t, fmt.Sprintf("Paused: %d checks are the most one run of a hunt makes. Resume it for another %d.", huntMaxChecks, huntMaxChecks), db.EndNote)
	return true
}

// deadEnd reports whether planning gave up because a round added nothing. One that its
// time budget (agents.run_seconds) cut off is none: slow answers did that, not a lack of ideas.
func deadEnd(reason string) bool {
	why, empty := strings.CutPrefix(reason, planStalled)
	return empty && (strings.HasPrefix(why, "provider refused") || !strings.Contains(why, "terminal="+string(harness.ReasonTimeout)+"."))
}

// huntStuck keeps planning alive while no model answers, or none in time. Upstream gives
// up after a few failed rounds and waits for a person; after a deadEnd a hunt still does.
func (e *Engine) huntStuck(ctx context.Context, t *Task) {
	p, err := t.Store.PlanningProgress(ctx)
	if err != nil || p.State != "needs_attention" || deadEnd(p.Reason) ||
		e.IsPaused(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
		return
	}
	if time.Duration(p.Failures-db.MaxPlanningFailures)*huntPlanRetry >= huntOutageMax {
		e.pauseHunt(t, "Paused: planning has failed for 24 hours. Last error: "+huntError(errors.New(p.Reason))+" Resume the hunt when the models work again.")
		return
	}
	if strings.HasPrefix(p.Reason, planStalled) && p.Failures-db.MaxPlanningFailures > huntSlowPlans {
		e.pauseHunt(t, fmt.Sprintf("Paused: planning ran out of time %d times in a row. Resume the hunt to try again, or give the planner a faster model first.", p.Failures))
		return
	}
	if err := t.Store.RetryPlanningAt(ctx, time.Now().Add(huntPlanRetry)); err != nil {
		log.Printf("[autoar] task %s: plan the next planning round: %v", t.ID, err)
	}
}
