package server

import (
	"log"
	"slices"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// The planner rests while enough good checks wait and nothing new has come in: it could only
// put more checks behind them. What it was to be told waits for its next round.
const (
	planRestChecks   = 16 // so many checks that a worker can take...
	planRestPriority = 6  // ...with at least this priority
	// planRestMax is the longest rest. A round also looks after the running checks: it can
	// steer one or end it.
	planRestMax = 30 * time.Minute
)

// planRest is the planner's last round, as far as the next one depends on it.
type planRest struct {
	since  time.Time // when it ended; zero before the first round and after a failed one
	node   int64     // the newest node when it began
	nudges uint64    // the task's count when it began
}

func (r *planRest) note(done bool, node int64, nudges uint64) {
	*r = planRest{}
	if done {
		*r = planRest{since: time.Now(), node: node, nudges: nudges}
	}
}

// plannerRests reports whether the round that src asks for can wait. The words of a person,
// a finding, a callback and an approval begin a round at once, and so does every wake-up that
// is not the end of a check (Task.nudges): it comes from a change that a person made to the
// hunt. It counts also when it came during the last round, or together with ended checks.
func (e *Engine) plannerRests(t *Task, src string, r *planRest) bool {
	if !e.unattended || src == "recovery" || time.Since(r.since) >= planRestMax || t.nudges.Load() != r.nudges {
		return false
	}
	t.trigMu.Lock()
	others := slices.ContainsFunc(t.pendingTriggers, func(ev agent.TriggerEvent) bool { return ev.Kind != "done" })
	t.trigMu.Unlock()
	if others {
		return false
	}
	waiting, news, err := t.Store.WaitingAndNews(planRestPriority, r.node)
	if err != nil || news || waiting < planRestChecks {
		return false
	}
	log.Printf("[planner] task %s rests: %d checks wait and nothing new was found", t.ID, waiting)
	return true
}
