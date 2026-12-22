package server

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

// time.Ticker keeps one tick for a slow receiver and delivers it at once, so
// a planning round longer than the heartbeat interval was followed by a
// second round immediately. A tick that fired before the last real round
// ended is stale.
func TestStaleHeartbeatAfterLongRound(t *testing.T) {
	base := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name          string
		tick, lastEnd time.Time
		want          bool
	}{
		{"no round yet", base, time.Time{}, false},
		{"tick fired during the round", base.Add(5 * time.Minute), base.Add(7 * time.Minute), true},
		{"tick fired after the round", base.Add(12 * time.Minute), base.Add(7 * time.Minute), false},
		{"tick at the same instant", base.Add(7 * time.Minute), base.Add(7 * time.Minute), false},
	} {
		if got := staleHeartbeat(tc.tick, tc.lastEnd); got != tc.want {
			t.Errorf("%s: staleHeartbeat=%v, want %v", tc.name, got, tc.want)
		}
	}

	// The mechanism with a real ticker: a receiver busy for longer than the
	// interval gets the held tick at once, and that tick is stale.
	const interval = 20 * time.Millisecond
	tk := time.NewTicker(interval)
	defer tk.Stop()
	<-tk.C
	time.Sleep(3 * interval) // a long round
	roundEnd := time.Now()
	select {
	case tick := <-tk.C:
		if !staleHeartbeat(tick, roundEnd) {
			t.Fatalf("held tick %v after a round ending %v was not stale", tick, roundEnd)
		}
	case <-time.After(interval / 2):
		t.Fatal("ticker did not hold a tick for the busy receiver; the regression premise changed")
	}

	// A heartbeat inside a retry backoff wait is not stale (no round ran
	// since), so the stored next_check is what holds it: a heartbeat (10 min
	// at least) cannot shorten the 30 min wait, and the 30 s and 5 min waits
	// end before any heartbeat. Needs PostgreSQL (ARTEX_PG_DSN).
	t.Run("heartbeat inside a retry backoff wait", func(t *testing.T) {
		skipWithoutDSN(t)
		_, task, _ := planningLoopFixture(t)
		ctx := t.Context()
		snap, err := task.Store.PlanningSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		every := plannerHeartbeatInterval(task)
		roundEnd := base
		for failures, wait := range []time.Duration{30 * time.Second, 5 * time.Minute, 30 * time.Minute} {
			if err := task.Store.RecordPlanningRetry(ctx, snap, "synthetic provider outage", roundEnd); err != nil {
				t.Fatal(err)
			}
			p, err := task.Store.PlanningProgress(ctx)
			if err != nil || p.NextCheck == nil || !p.NextCheck.Equal(roundEnd.Add(wait)) {
				t.Fatalf("failure %d: %+v %v, want next_check +%v", failures+1, p, err, wait)
			}
			for tick := roundEnd.Add(every); tick.Before(*p.NextCheck); tick = tick.Add(every) {
				if staleHeartbeat(tick, roundEnd) {
					t.Fatalf("heartbeat %v after the round was dropped as stale", tick.Sub(roundEnd))
				}
				if allowed, err := task.Store.PlanningAllowed(ctx, tick); err != nil || allowed {
					t.Fatalf("heartbeat %v into the %v wait would plan (%v)", tick.Sub(roundEnd), wait, err)
				}
			}
			if allowed, err := task.Store.PlanningAllowed(ctx, *p.NextCheck); err != nil || !allowed {
				t.Fatalf("failure %d: still held at next_check (%v)", failures+1, err)
			}
			roundEnd = *p.NextCheck
		}
	})
}

// Resume clears the recovery state and nudges a round. When it lands while a
// failing round is still running, that round's failure is saved after the
// reset; the engine must clear it again, or the operator's Resume is lost and
// the task stays running with no planning. Needs PostgreSQL (ARTEX_PG_DSN);
// skipped without it.
func TestPlannerProgressResumeDuringFailingRound(t *testing.T) {
	skipWithoutDSN(t)
	_, task, e := planningLoopFixture(t)
	provider := &planningLoopProvider{}
	provider.response = func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		switch call {
		case 1:
			e.Resume(task) // the operator presses Resume while this round runs
			e.ResumePlanning(task)
			return planningText("Request refused."), "content_filter", nil
		case 2:
			return planningTool("add_intent", map[string]any{"summary": "Compare supplied fixture A=2 and B=3 offline"}), "tool_use", nil
		default:
			return planningText("queued"), "end_turn", nil
		}
	}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	w, _ := fixtureWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)
	waitPlanning(t, 5*time.Second, func() bool { return provider.calls.Load() >= 2 })
	e.StopTask(task.ID)
}

// A heartbeat right after a round that nothing followed would only repeat it.
func TestIdleHeartbeat(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		edgeSkipped bool
		lastEnd     time.Time
		want        bool
	}{
		"a minute after a round":              {false, now.Add(-time.Minute), true},
		"a worker finished since":             {true, now.Add(-time.Minute), false},
		"a full interval without any news":    {false, now.Add(-10 * time.Minute), false},
		"no round yet in this process":        {false, time.Time{}, false},
		"finished work and an old last round": {true, now.Add(-time.Hour), false},
	} {
		if got := idleHeartbeat(tc.edgeSkipped, tc.lastEnd, 10*time.Minute, now); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
