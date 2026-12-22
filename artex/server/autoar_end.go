package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

// In AutoAR mode nobody watches a hunt, so it has to end or pause by itself and
// say why. Upstream leaves it "running" when the planner has no more ideas or no
// model answers, plans for ever when the planner never stops, and parks a check
// that loops until a person looks at it.
const (
	huntMaxChecks  = 1000           // checks of one run; days of work for several workers
	huntIdleChecks = 40             // finished checks in a row without anything new
	huntOutageMax  = 24 * time.Hour // without a model, or waiting for something
	huntPlanRetry  = 30 * time.Minute

	// Empty planning rounds in a row that end a hunt with something open, and the
	// wait between those after the first db.MaxPlanningFailures.
	huntSilentRounds = 6
	huntSilentRetry  = 5 * time.Minute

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
		if err != nil || p.State != "retrying" || strings.Contains(p.Reason, "terminal=completed") {
			return false // a planner that only stays silent does not wait for a model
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

func huntError(err error) string {
	if err == nil {
		return "none."
	}
	return strings.TrimRight(preview(agent.PlainError(err.Error()), 240), ". ") + "."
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

// finishHunt ends the hunt and stops what still runs in it.
func (e *Engine) finishHunt(t *Task, reason string) {
	won, err := e.m.SetTaskStatusGuarded(t.ID, "done", "")
	if err != nil || !won {
		log.Printf("[autoar] task %s: finish: won=%v err=%v", t.ID, won, err)
		return
	}
	e.cancelExec(t.ID, agent.AbortGoalMet)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: reason, Metadata: db.EndNote})
}

// huntOver ends or pauses a hunt that ran into a limit. It is asked before every planning round.
func (e *Engine) huntOver(ctx context.Context, t *Task) bool {
	run, err := t.Store.HuntRun(ctx)
	if err != nil {
		log.Printf("[autoar] task %s: read the progress: %v", t.ID, err)
		return false
	}
	switch {
	case run.Idle >= huntIdleChecks:
		e.finishHunt(t, fmt.Sprintf("Finished: the last %d checks brought nothing new. Add a goal or a hint to go on in another direction.", run.Idle))
	case run.Checks >= huntMaxChecks:
		// Paused and not ended: only a paused hunt can be resumed. The note starts the next allowance.
		e.pauseHuntNoted(t, fmt.Sprintf("Paused: %d checks are the most one run of a hunt makes. Resume it for another %d.", huntMaxChecks, huntMaxChecks), db.EndNote)
	default:
		return false
	}
	return true
}

// huntStuck looks at how the last planning round ended. Upstream gives up after
// a few failed rounds and leaves the hunt running with nothing to do.
func (e *Engine) huntStuck(ctx context.Context, t *Task) {
	p, err := t.Store.PlanningProgress(ctx)
	if err != nil || e.IsPaused(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
		return
	}
	waiting := func() int {
		n, err := t.Store.OpenPersonWork(ctx)
		if err != nil {
			log.Printf("[autoar] task %s: what waits for a person: %v", t.ID, err)
		}
		return n
	}
	if p.State == "waiting" {
		if at, err := t.Store.LastCheckChange(ctx); err == nil && time.Since(at) > huntOutageMax {
			e.pauseHunt(t, "Paused: the hunt has waited 24 hours without a new check. "+huntError(fmt.Errorf("It waits for: %s", p.Reason)))
		}
		return
	}
	if p.State != "needs_attention" {
		return
	}
	stalled, over := strings.HasPrefix(p.Reason, planStalled), strings.HasPrefix(p.Reason, agent.PlanningNothingLeft)
	silent := stalled && strings.Contains(p.Reason, "terminal=completed") && !strings.Contains(p.Reason, "provider refused the request")
	if silent || over {
		// Something came in after the round read the hunt: it goes on with that.
		now, err := t.Store.PlanningSnapshot(ctx)
		if err != nil || e.isSettling(t.ID) {
			return
		}
		if now.Fingerprint != p.Fingerprint {
			t.Notify()
			return
		}
	}
	switch {
	case stalled && strings.Contains(p.Reason, "provider refused the request"):
		e.pauseHunt(t, "Paused: the planning model declined to work on this hunt. Reword the goal, or choose another planner model in Settings, then resume.")
	case silent || over:
		if nodes, err := t.Store.Stats(); err == nil && nodes["intent"] == 0 {
			e.pauseHunt(t, "Paused: the planning model gave no usable answer three times, so no check was made. Look at the planner model in Settings, then resume.")
			return
		}
		if n := waiting(); n > 0 {
			e.pauseHunt(t, fmt.Sprintf("Paused: everything else is done, and %d checks or approvals wait for you.", n))
			return
		}
		if over {
			e.finishHunt(t, "Finished: nothing useful is left to test. "+huntError(errors.New(strings.TrimPrefix(p.Reason, agent.PlanningNothingLeft)))+" Goals that are still open were not reached.")
			return
		}
		// A planner that only stays silent has not said that it is done.
		leads, err := t.Store.OpenLeads(ctx)
		if len(leads) > 0 && p.Failures < huntSilentRounds {
			if err := t.Store.RetryPlanningAt(ctx, time.Now().Add(huntSilentRetry)); err != nil {
				log.Printf("[autoar] task %s: plan the next planning round: %v", t.ID, err)
			}
			return
		}
		note := "Finished: the planner has no more checks to add. Goals that are still open were not reached."
		if err == nil && len(leads) > 0 {
			note += " Never planned: " + huntError(errors.New(strings.Join(leads, "; ")))
		}
		e.finishHunt(t, note)
	case stalled && p.Failures >= db.MaxPlanningFailures:
		e.pauseHunt(t, "Paused: planning was cut off "+strconv.Itoa(p.Failures)+" times without a new check. Look at the planner model in Settings, then resume.")
	case time.Duration(p.Failures-db.MaxPlanningFailures)*huntPlanRetry >= huntOutageMax:
		e.pauseHunt(t, "Paused: planning has failed for 24 hours. Last error: "+huntError(fmt.Errorf("%s", p.Reason))+" Resume the hunt when the models work again.")
	default:
		if err := t.Store.RetryPlanningAt(ctx, time.Now().Add(huntPlanRetry)); err != nil {
			log.Printf("[autoar] task %s: plan the next planning round: %v", t.ID, err)
		}
	}
}
