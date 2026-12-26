package server

import (
	"context"
	"log"
	"sync"
	"time"
)

// seedGrace holds back the planner wakes of the seed intent's own writes while the
// seed works alone (bootstrap_grace_seconds). A held wake is delivered once, when the
// window ends: with the seed run, after the configured time, or on an OOB callback or
// an operator hint. Every other event calls Task.Notify itself and is never held.
type seedGrace struct {
	mu    sync.Mutex
	wake  func() // must not block: it is called under mu
	timer *time.Timer
	open  bool
	due   bool
}

// newSeedGrace opens a window that closes by itself after d. With d <= 0 it is closed
// from the start and notify wakes at once.
func newSeedGrace(d time.Duration, wake func()) *seedGrace {
	g := &seedGrace{wake: wake}
	if d > 0 {
		g.mu.Lock() // the timer may fire before the field is set
		defer g.mu.Unlock()
		g.open = true
		g.timer = time.AfterFunc(d, g.close)
	}
	return g
}

func (g *seedGrace) notify() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open {
		g.due = true
		return
	}
	g.wake()
}

// endSeedGrace ends the window of the seed run that is going on, if there is one.
func (t *Task) endSeedGrace() {
	if g := t.seedGrace.Load(); g != nil {
		g.close()
	}
}

// close ends the window and delivers a held wake. It can be called several times and
// from any goroutine.
func (g *seedGrace) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.open {
		return
	}
	g.open = false
	g.timer.Stop()
	if g.due {
		g.wake()
	}
}

// seedGraceLeft is what remains of the grace of a seed run claimed at claimedAt. A
// task whose setting cannot be read has none.
func seedGraceLeft(ctx context.Context, t *Task, claimedAt time.Time) time.Duration {
	opts, err := t.Store.LaunchOptions(ctx)
	if err != nil {
		log.Printf("[seed] task %s cannot read bootstrap_grace_seconds, the seed runs without it: %v", t.ID, err)
		return 0
	}
	if opts.BootstrapGraceSeconds <= 0 {
		return 0
	}
	return time.Until(claimedAt.Add(time.Duration(opts.BootstrapGraceSeconds) * time.Second))
}
