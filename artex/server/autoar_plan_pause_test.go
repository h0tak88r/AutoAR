package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func waitingChecks(t *testing.T, task *Task, n, priority int) (last int64) {
	t.Helper()
	for i := range n {
		id, err := task.Store.AddIntent(map[string]any{"summary": fmt.Sprintf("read area %d of app.example.com", i)}, priority, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		last = id
	}
	return last
}

func TestPlannerRestsWhileEnoughWaits(t *testing.T) {
	const (
		negative = "negative"
		none     = ""
	)
	for _, tc := range []struct {
		name     string
		waiting  int
		priority int
		src      string
		kind     string // what was recorded since the last round
		payload  map[string]any
		origin   string
		wake     func(e *Engine, task *Task)
		attended bool
		failed   bool
		since    time.Duration
		rests    bool
	}{
		{name: "a check ended without a result", waiting: 16, priority: 6, rests: true},
		{name: "and left a refusal", waiting: 16, priority: 6, kind: db.KindFact, payload: map[string]any{"summary": "closed", "outcome": negative}, origin: "work#1", rests: true},
		{name: "and the engine wrote its own note", waiting: 16, priority: 6, kind: db.KindFact, payload: map[string]any{"summary": "stopped", "subtype": db.FactSubtypeAutoCheckpoint, "outcome": none}, origin: "system", rests: true},
		{name: "the clock asks", waiting: 20, priority: 9, src: "heartbeat", wake: func(*Engine, *Task) {}, rests: true},
		{name: "too few wait", waiting: 15, priority: 9},
		{name: "what waits is of little use", waiting: 40, priority: 5},
		{name: "a verified fact", waiting: 16, priority: 6, kind: db.KindFact, payload: map[string]any{"summary": "a member reads foreign notes", "outcome": "verified"}, origin: "work#1"},
		{name: "a new observation", waiting: 16, priority: 6, kind: db.KindFact, payload: map[string]any{"summary": "a second portal is linked"}, origin: "work#1"},
		{name: "a finding", waiting: 16, priority: 6, kind: db.KindFinding, payload: map[string]any{"summary": "a member reads foreign notes"}, origin: "work#1"},
		{name: "an answer of the operator", waiting: 16, priority: 6, kind: db.KindHint, payload: map[string]any{"text": "the account is ready"}, origin: "human"},
		{name: "a hint of the operator", waiting: 16, priority: 6, wake: func(_ *Engine, task *Task) { task.NotifyHint("human", []string{"look at the portal"}) }},
		{name: "a callback", waiting: 16, priority: 6, wake: func(_ *Engine, task *Task) { task.NotifyOOB(1, "a name was looked up") }},
		{name: "a person added an account", waiting: 16, priority: 6, wake: func(_ *Engine, task *Task) { task.Notify() }},
		{name: "a person added an account when a check ended", waiting: 16, priority: 6, wake: func(_ *Engine, task *Task) { task.NotifyDone(1); task.Notify(); task.NotifyDone(2) }},
		{name: "the clock asks after a person added an account", waiting: 16, priority: 6, src: "heartbeat", wake: func(_ *Engine, task *Task) { task.Notify() }},
		{name: "a person resumed the hunt", waiting: 16, priority: 6, wake: func(e *Engine, task *Task) { task.NotifyDone(1); e.ResumePlanning(task) }},
		{name: "planning was stuck", waiting: 16, priority: 6, src: "recovery"},
		{name: "half an hour is over", waiting: 16, priority: 6, since: planRestMax},
		{name: "the last round failed", waiting: 16, priority: 6, failed: true},
		{name: "ARTEX without AutoAR", waiting: 16, priority: 6, attended: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, task, _ := endTestHunt(t)
			e.unattended = !tc.attended
			node := waitingChecks(t, task, tc.waiting, tc.priority)
			var rest planRest
			rest.note(!tc.failed, node, task.nudges.Load())
			rest.since = rest.since.Add(-tc.since)
			if tc.kind != "" {
				state := "confirmed"
				if tc.kind == db.KindHint {
					state = "active"
				}
				if _, err := task.Store.AddNode(tc.kind, tc.payload, 0, state, tc.origin, nil); err != nil {
					t.Fatal(err)
				}
			}
			if tc.wake == nil {
				tc.wake = func(_ *Engine, task *Task) { task.NotifyDone(1) }
			}
			tc.wake(e, task)
			if tc.src == "" {
				tc.src = "edge"
			}
			if got := e.plannerRests(task, tc.src, &rest); got != tc.rests {
				t.Fatalf("rests = %v, want %v", got, tc.rests)
			}
		})
	}
}

// A round takes minutes. What a person changes meanwhile starts the next one, also when checks
// ended in the same time and the hunt would rest otherwise.
func TestChangeDuringARoundIsPlanned(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	e.unattended, task.PlanQuietMode = true, false
	begun, end := make(chan struct{}, 9), make(chan struct{})
	model := &planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		begun <- struct{}{}
		<-end
		return planningText("The queue is good as it is."), "end_turn", nil
	}}
	planner := agent.NewPlanner(model, "fixture-planner", t.TempDir(), nil, 100000, 4)
	planner.SetNonStreaming(func() bool { return true })
	worker, _ := fixtureWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, worker })
	waitingChecks(t, task, 18, 7)
	rounds := func() (n int) {
		if err := e.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND worker='planner' AND kind='round'`, task.ExpID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ctx, stop := context.WithCancel(context.Background())
	over := make(chan struct{})
	go func() { defer close(over); e.plannerLoop(ctx, task) }()
	defer func() { stop(); <-over }()

	task.Notify()
	select {
	case <-begun:
	case <-time.After(20 * time.Second):
		close(end)
		t.Fatal("the first round does not begin")
	}
	task.NotifyDone(901)
	task.Notify()
	task.NotifyDone(902)
	close(end)
	waitUntil(t, "the round for the change", func() bool { return rounds() == 2 && e.inflightCount(task.ID) == 0 })
	time.Sleep(50 * time.Millisecond)
	task.NotifyDone(903)
	time.Sleep(200 * time.Millisecond)
	if n := rounds(); n != 2 {
		t.Fatalf("%d rounds, the change was planned already", n)
	}
}

// Checks that end one after the other start no round, a hint does, and the round is told
// about all of them.
func TestPlannerIsToldLaterNotNever(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	e.unattended, task.PlanQuietMode = true, false // as AutoAR starts its hunts
	var last atomic.Value
	model := &planningLoopProvider{response: func(_ int, r llm.CompletionRequest) (llm.Message, string, error) {
		raw, _ := json.Marshal(r.Messages)
		last.Store(string(raw))
		return planningText("The queue is good as it is."), "end_turn", nil
	}}
	planner := agent.NewPlanner(model, "fixture-planner", t.TempDir(), nil, 100000, 4)
	planner.SetNonStreaming(func() bool { return true })
	worker, _ := fixtureWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, worker })
	waitingChecks(t, task, 18, 7)
	rounds := func() (n int) {
		if err := e.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND worker='planner' AND kind='round'`, task.ExpID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ctx, stop := context.WithCancel(context.Background())
	over := make(chan struct{})
	go func() { defer close(over); e.plannerLoop(ctx, task) }()
	defer func() { stop(); <-over }()
	quiet := func() bool { return e.inflightCount(task.ID) == 0 }

	task.Notify()
	waitUntil(t, "the first round", func() bool { return rounds() == 1 && quiet() })
	time.Sleep(50 * time.Millisecond)
	for i := range 3 {
		task.NotifyDone(int64(901 + i))
		time.Sleep(100 * time.Millisecond)
	}
	if n := rounds(); n != 1 {
		t.Fatalf("%d rounds while 18 checks wait and nothing new came in", n)
	}
	task.NotifyHint("human", []string{"look at the partner portal"})
	waitUntil(t, "the round for the hint", func() bool { return rounds() == 2 && quiet() })
	text, _ := last.Load().(string)
	for _, want := range []string{"901", "902", "903", "partner portal"} {
		if !strings.Contains(text, want) {
			t.Errorf("the round is not told about %q", want)
		}
	}
}
