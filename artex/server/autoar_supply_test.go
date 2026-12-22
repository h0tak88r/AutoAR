package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestRoundWhenWorkersRunShort(t *testing.T) {
	e, task, id := endTestHunt(t)
	task.WorkerCount = 2
	seen := func(s db.WorkSupply, dry bool) { e.planned.Store(task.ID, plannedSupply{WorkSupply: s, dry: dry}) }
	now := func() db.WorkSupply {
		t.Helper()
		s, err := task.Store.WorkSupply(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	want := func(short bool, when string) {
		t.Helper()
		if got := e.workersShort(task); got != short {
			t.Fatalf("%s: short=%v, supply %+v", when, got, now())
		}
	}
	insertNode(t, e.m, id, "intent", "running", "")
	want(false, "no round yet in this process")
	seen(now(), false)
	want(false, "a free worker, but nothing new since the last round")
	insertNode(t, e.m, id, "finding", "confirmed", "")
	want(true, "a finding while a worker is free")
	seen(db.WorkSupply{Running: 1}, true)
	want(false, "a finding alone after a round that added nothing")
	insertNode(t, e.m, id, "hint", "active", "")
	want(true, "a new hint while a worker is free")
	seen(now(), true)
	want(false, "that hint has been planned")
	addChecks(t, e, task, 1)
	want(true, "a direction ended")
	e.deadline.Store(task.ID, time.Now().Add(time.Minute).Unix())
	want(false, "the time limit is a minute away")
	e.deadline.Delete(task.ID)
	seen(now(), true)
	insertNode(t, e.m, id, "intent", "paused", "")
	want(true, "a direction waits for a person, so its worker is free")
	insertNode(t, e.m, id, "intent", "running", "")
	want(true, "all workers busy, nothing in reserve")
	insertNode(t, e.m, id, "intent", "open", "")
	want(false, "all workers busy, one in reserve")
}

// Two workers, twelve directions of different length, one far longer than the
// others. Nobody stands idle for long, the rounds stay few, and the hunt ends by itself.
func TestWorkersStayBusyAndTheHuntEnds(t *testing.T) {
	agent.SetHuntingRules(true)
	t.Cleanup(func() { agent.SetHuntingRules(false) })
	m, task, e := planningLoopFixture(t)
	e.unattended = true
	task.WorkerCount = 2
	const directions, planTime = 12, 150 * time.Millisecond

	var mu sync.Mutex
	added, rounds := 0, 0
	planner := &planningLoopProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
		last, _ := json.Marshal(req.Messages[len(req.Messages)-1])
		if strings.Contains(string(last), "tool_result") {
			return planningText("Round over."), "end_turn", nil
		}
		time.Sleep(planTime)
		mu.Lock()
		defer mu.Unlock()
		rounds++
		var items []map[string]any
		for range 2 { // a careful planner: never more than two at once
			if added < directions {
				added++
				items = append(items, map[string]any{"summary": fmt.Sprintf("Compare fixture pair %s", strings.Repeat("x", added))})
			}
		}
		if len(items) == 0 {
			if s, err := task.Store.WorkSupply(context.Background()); err == nil && s.Ready+s.Running > 0 {
				return planningText("Everything is planned."), "end_turn", nil
			}
			return planningTool("report_nothing_left", map[string]any{"reason": "All pairs are compared."}), "tool_use", nil
		}
		return planningTool("add_intent", map[string]any{"intents": items}), "tool_use", nil
	}}
	p := agent.NewPlanner(planner, "fixture", t.TempDir(), nil, 100000, 6)
	p.SetNonStreaming(func() bool { return true })
	var busy time.Duration
	var first, last time.Time
	long, meanwhile := false, 0 // directions done while the long one ran
	worker := &planningLoopProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		d := 400 * time.Millisecond
		if call == 2 {
			d = 2500 * time.Millisecond
		}
		mu.Lock()
		if first.IsZero() {
			first = time.Now()
		}
		busy += d
		long = long || call == 2
		mu.Unlock()
		time.Sleep(d)
		mu.Lock()
		defer mu.Unlock()
		last = time.Now()
		if call == 2 {
			long = false
		} else if long {
			meanwhile++
		}
		return planningText("Compared: no difference."), "end_turn", nil
	}}
	w := agent.NewWorker(worker, "fixture-worker", t.TempDir(), nil, 100000, 4)
	w.SetNonStreaming(func() bool { return true })
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	e.Run(t.Context(), task)
	defer e.StopTask(task.ID)
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		t.Logf("%d directions in %.1fs, %d rounds, workers busy %.0f%%, %d done beside the long one, status %s",
			worker.calls.Load(), last.Sub(first).Seconds(), rounds, 100*busy.Seconds()/(2*last.Sub(first).Seconds()), meanwhile, m.TaskStatus(task.ID))
	}()
	// The note is written right after the status.
	waitPlanning(t, 25*time.Second, func() bool { return m.TaskStatus(task.ID) == "done" && lastNote(t, e, task) != "" })
	sup, err := task.Store.WorkSupply(context.Background())
	if err != nil || sup.Ended != directions {
		t.Fatalf("supply %+v, %v", sup, err)
	}
	if note := lastNote(t, e, task); note != "Finished: nothing useful is left to test. All pairs are compared. Goals that are still open were not reached." {
		t.Fatalf("note %q", note)
	}
	if meanwhile < 3 {
		t.Fatalf("only %d directions were done beside the long one", meanwhile)
	}
	if rounds > directions {
		t.Fatalf("%d rounds for %d directions", rounds, directions)
	}
}

// A few empty rounds do not end a hunt with something open; a hunt whose planner
// says that nothing is left, or has nothing open, ends.
func TestHuntEndsOnlyWithNothingOpen(t *testing.T) {
	ctx := context.Background()
	silent := planStalled + "open_goals=1; terminal=completed."
	stuck := func(e *Engine, task *Task, reason string, failures int) {
		t.Helper()
		snap, err := task.Store.PlanningSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.m.pg.Exec(`INSERT INTO planner_progress(exploration_id,state,reason,fingerprint,failures) VALUES($1,'needs_attention',$2,$3,$4)
ON CONFLICT(exploration_id) DO UPDATE SET state='needs_attention',reason=$2,fingerprint=$3,failures=$4,next_check_at=NULL`, task.ExpID, reason, snap.Fingerprint, failures); err != nil {
			t.Fatal(err)
		}
		e.huntStuck(ctx, task)
	}
	e, task, id := endTestHunt(t)
	addChecks(t, e, task, 1)
	insertNode(t, e.m, id, "hint", "active", "")
	for failures := db.MaxPlanningFailures; failures < huntSilentRounds; failures++ {
		stuck(e, task, silent, failures)
		p, err := task.Store.PlanningProgress(ctx)
		if err != nil || e.m.TaskStatus(task.ID) == "done" || p.NextCheck == nil || time.Until(*p.NextCheck) > huntSilentRetry {
			t.Fatalf("after %d empty rounds: status %q, %+v, %v", failures, e.m.TaskStatus(task.ID), p, err)
		}
	}
	stuck(e, task, silent, huntSilentRounds)
	if note := lastNote(t, e, task); e.m.TaskStatus(task.ID) != "done" || !strings.Contains(note, "Never planned: hint #") {
		t.Fatalf("status %q, note %q", e.m.TaskStatus(task.ID), note)
	}

	e, task, _ = endTestHunt(t)
	addChecks(t, e, task, 1)
	stuck(e, task, silent, db.MaxPlanningFailures)
	if e.m.TaskStatus(task.ID) != "done" {
		t.Fatal("a hunt with nothing open goes on")
	}

	// A hint that came in after the planner gave up is looked at first.
	e, task, id = endTestHunt(t)
	addChecks(t, e, task, 1)
	if err := task.Store.SavePlanningProgress(ctx, mustSnapshot(t, task), "needs_attention", agent.PlanningNothingLeft+"All tested.", nil); err != nil {
		t.Fatal(err)
	}
	insertNode(t, e.m, id, "hint", "active", "")
	e.huntStuck(ctx, task)
	if e.m.TaskStatus(task.ID) == "done" || len(task.notify) != 1 {
		t.Fatalf("status %q, wake-ups %d", e.m.TaskStatus(task.ID), len(task.notify))
	}
}

func mustSnapshot(t *testing.T, task *Task) db.PlanningSnapshot {
	t.Helper()
	s, err := task.Store.PlanningSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}
