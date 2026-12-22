package server

import (
	"context"
	"log"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// plannedSupply is the state of a hunt as its last planning round saw it.
type plannedSupply struct {
	db.WorkSupply
	dry    bool // that round added no direction
	failed int  // rounds in a row that failed since
}

// planErrorRetry is the wait after a round that failed while other work runs; it
// doubles with each further failure, up to 32 minutes. Without it a free worker
// waits for the next result or the heartbeat.
const planErrorRetry = 2 * time.Minute

// planLastCall is how long before a hunt's time limit no further round is worth it
// while work runs: a direction it adds could not finish.
const planLastCall = 3 * time.Minute

// workersShort reports whether a change is worth a planning round while work is in
// flight. Both must hold:
//   - After the free workers have taken what waits, less than one direction per two
//     workers is in reserve. A round takes one to three minutes, so it has to start
//     before a worker is out of work.
//   - Something came in that the last round has not seen: a direction ended or stopped
//     for a person, a new hint, or a finding. After a round that added nothing, a finding alone does not
//     count: the direction it belongs to ends soon.
//
// So a hunt has at most one round for each direction and each pass of the
// brainstormer, and usually one for several directions.
func (e *Engine) workersShort(t *Task) bool {
	v, ok := e.planned.Load(t.ID)
	if !ok {
		return false
	}
	if dl := e.taskDeadline(t); dl > 0 && time.Until(time.Unix(dl, 0)) < planLastCall {
		return false
	}
	last := v.(plannedSupply)
	now, err := t.Store.WorkSupply(context.Background())
	if err != nil {
		return false
	}
	workers := e.m.taskWorkers(t)
	if now.Ready+now.Running >= workers+(workers+1)/2 {
		return false
	}
	return now.Ended > last.Ended || now.Paused > last.Paused || now.Hints > last.Hints || (!last.dry && now.Findings > last.Findings)
}

// pausedDirection wakes the planner when a direction stopped for a person: its
// worker is free. Not without an open goal, where the wake-up would end the task
// and strand the question.
func (e *Engine) pausedDirection(t *Task) {
	if !e.unattended {
		return
	}
	if open, err := t.Store.HasOpenGoal(); err == nil && open {
		t.Notify()
	}
}

// supplyBefore reads what the round that starts now can see.
func (e *Engine) supplyBefore(ctx context.Context, t *Task) (db.WorkSupply, bool) {
	s, err := t.Store.WorkSupply(ctx)
	if err != nil {
		log.Printf("[planner] task %s: read the work supply: %v", t.ID, err)
	}
	return s, err == nil
}

// supplyPlanned remembers what the round saw. A failed one has seen nothing: its
// changes stay new, and it is tried again while other work runs.
func (e *Engine) supplyPlanned(ctx context.Context, t *Task, before db.WorkSupply, triggers []agent.TriggerEvent, failed bool) {
	if failed {
		t.keepTriggers(triggers)
		v, _ := e.planned.LoadOrStore(t.ID, plannedSupply{})
		last := v.(plannedSupply)
		time.AfterFunc(planErrorRetry<<min(last.failed, 4), t.Notify)
		last.failed++
		e.planned.Store(t.ID, last)
		return
	}
	after, err := t.Store.WorkSupply(ctx)
	e.planned.Store(t.ID, plannedSupply{WorkSupply: before, dry: err == nil && after.Planned == before.Planned})
}

// keepTriggers puts the changes of a round that failed back in front of the next one.
func (t *Task) keepTriggers(evs []agent.TriggerEvent) {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	t.pendingTriggers = append(evs[:len(evs):len(evs)], t.pendingTriggers...)
}
