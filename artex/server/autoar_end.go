package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Nobody watches a hunt, so AutoAR gives it one hard ceiling, and it waits by itself
// while no model answers. Everything else about its end is upstream's.
const (
	huntMaxChecks = 1000           // checks of one run; days of work for several workers
	huntOutageMax = 24 * time.Hour // without a model
	huntPlanRetry = 30 * time.Minute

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
	switch {
	case down:
		e.pauseHunt(t, "Paused: no model has answered for 24 hours. Last error: "+huntError(cause)+" Resume the hunt when the models work again; it goes on where it stopped.")
	case wait > 0:
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true,
			Summary: fmt.Sprintf("No model answers. The hunt waits and tries again in %d min. Last error: %s", int(wait.Minutes()), huntError(cause))})
	}
	return true
}

func huntError(err error) string {
	if err == nil {
		return "none."
	}
	return strings.TrimRight(preview(err.Error(), 240), ". ") + "."
}

func (e *Engine) pauseHunt(t *Task, reason string) {
	if err := e.m.applyTaskPause(t.ID, reason); err != nil {
		log.Printf("[autoar] task %s: pause: %v", t.ID, err)
		return
	}
	e.Pause(t.ID, agent.AbortPausedByOrchestrator)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: reason})
}

// huntOver settles a hunt that used up its checks. It is asked before every planning round.
func (e *Engine) huntOver(ctx context.Context, t *Task) bool {
	n, err := t.Store.ChecksOfRun(ctx)
	if err != nil {
		log.Printf("[autoar] task %s: count the checks: %v", t.ID, err)
		return false
	}
	if n < huntMaxChecks {
		return false
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Metadata: db.EndNote,
		Summary: fmt.Sprintf("Stopped after %d checks, the most one run of a hunt makes. Resume it for another %d.", n, huntMaxChecks)})
	e.settleTask(ctx, t, false)
	return true
}

// huntStuck keeps planning alive while no model answers. Upstream gives up after a
// few failed rounds and waits for a person; a round that only added nothing
// (planStalled) still does.
func (e *Engine) huntStuck(ctx context.Context, t *Task) {
	p, err := t.Store.PlanningProgress(ctx)
	if err != nil || p.State != "needs_attention" || strings.HasPrefix(p.Reason, planStalled) ||
		e.IsPaused(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
		return
	}
	if time.Duration(p.Failures-db.MaxPlanningFailures)*huntPlanRetry >= huntOutageMax {
		e.pauseHunt(t, "Paused: planning has failed for 24 hours. Last error: "+huntError(errors.New(p.Reason))+" Resume the hunt when the models work again.")
		return
	}
	if err := t.Store.RetryPlanningAt(ctx, time.Now().Add(huntPlanRetry)); err != nil {
		log.Printf("[autoar] task %s: plan the next planning round: %v", t.ID, err)
	}
}
