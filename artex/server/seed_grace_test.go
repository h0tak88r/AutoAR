package server

import (
	"context"
	"iter"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type toolStep struct{ tool, input string }

var (
	assetStep   = toolStep{"insert_assets", `{"assets":[{"type":"ip","ip":"127.0.0.1"}]}`}
	findingStep = toolStep{"report_finding", `{"summary":"IDOR on upload","detail":"tenant crossover","evidence":"HTTP 200","risk":"high"}`}
)

// steppedProvider is a model that makes one tool call per turn and then ends the run.
// Before every turn but the first it waits for next, so that a test can look at the
// task while the run is still going, after the previous call has been executed.
type steppedProvider struct {
	steps []toolStep
	turn  atomic.Int64
	ready chan struct{}
	next  chan struct{}
}

func (p *steppedProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		n := int(p.turn.Add(1)) - 1
		if n > 0 {
			p.ready <- struct{}{}
			select {
			case <-p.next:
			case <-ctx.Done():
				yield(llm.StreamEvent{}, ctx.Err())
				return
			}
		}
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		if n < len(p.steps) {
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "call-" + string(rune('a'+n)), ToolName: p.steps[n].tool},
				{Type: llm.SEToolInputJSON, Text: p.steps[n].input},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		}
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *steppedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// steppedRun is one intent running through runIntent under a steppedProvider. No
// planner loop runs in these tests, so a wake stays in the task's notify channel.
type steppedRun struct {
	t        *testing.T
	task     *Task
	intentID int64
	p        *steppedProvider
	done     chan struct{}
}

// startSteppedRun claims the open intent of the task and runs it. claimAge moves the
// claim into the past.
func startSteppedRun(t *testing.T, g *gateServer, task *Task, claimAge time.Duration, steps ...toolStep) *steppedRun {
	t.Helper()
	intent, token, claimedAt := g.s.engine.claimNext(task, "work#1")
	if intent == nil {
		t.Fatal("no intent claimed")
	}
	return startClaimedRun(t, g, task, intent, token, claimedAt.Add(-claimAge), "", steps...)
}

// startClaimedRun runs an intent the test has claimed, with the message of an operator
// unless that is empty.
func startClaimedRun(t *testing.T, g *gateServer, task *Task, intent *db.Node, token string, claimedAt time.Time, message string, steps ...toolStep) *steppedRun {
	t.Helper()
	takeWake(task)
	r := &steppedRun{t: t, task: task, intentID: intent.ID, done: make(chan struct{}),
		p: &steppedProvider{steps: steps, ready: make(chan struct{}, 100), next: make(chan struct{})}}
	worker := agent.NewWorker(r.p, "test-model", g.m.dir, nil, 0, 8)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer close(r.done)
		g.s.engine.runIntent(ctx, task, "work#1", worker, intent, token, claimedAt, "", message)
	}()
	t.Cleanup(func() { cancel(); r.wait() })
	return r
}

// executed waits until the tool call of the current turn has been executed.
func (r *steppedRun) executed() {
	r.t.Helper()
	select {
	case <-r.p.ready:
	case <-r.done:
		r.t.Fatal("the run ended before the tool call was executed")
	case <-time.After(20 * time.Second):
		r.t.Fatal("the tool call was not executed")
	}
}

// proceed lets the model take its next turn.
func (r *steppedRun) proceed() { r.p.next <- struct{}{} }

func (r *steppedRun) wait() {
	r.t.Helper()
	select {
	case <-r.done:
	case <-time.After(20 * time.Second):
		r.t.Error("the run did not end")
	}
}

// takeWake reports whether a planner wake was pending and consumes it.
func takeWake(task *Task) bool {
	select {
	case <-task.notify:
		return true
	default:
		return false
	}
}

func triggerKinds(task *Task) []string {
	var kinds []string
	for _, ev := range task.drainTriggers() {
		kinds = append(kinds, ev.Kind)
	}
	return kinds
}

func addTestIntent(t *testing.T, task *Task, origin string) int64 {
	t.Helper()
	id, err := task.Store.AddIntent(map[string]any{"summary": "try the direct solution"}, 8, nil, origin)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// Without a grace the first write of the seed wakes the planner during the run, a
// second asset write does not, every finding does, and so does the end.
func TestSeedWriteWakesPlannerWithoutGrace(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	addTestIntent(t, task, "seed")
	r := startSteppedRun(t, g, task, 0, assetStep, assetStep, findingStep)
	for i, want := range []bool{true, false, true} {
		r.executed()
		if got := takeWake(task); got != want {
			t.Fatalf("wake after write %d = %v, want %v", i+1, got, want)
		}
		r.proceed()
	}
	r.wait()
	if !takeWake(task) {
		t.Fatal("the end of the seed did not wake the planner")
	}
	if kinds := triggerKinds(task); len(kinds) != 2 || kinds[0] != "finding" || kinds[1] != "done" {
		t.Fatalf("triggers = %v, want finding and done", kinds)
	}
}

func graceTask(t *testing.T, g *gateServer, seconds int) *Task {
	t.Helper()
	return g.newTask(t, db.TaskCreateOptions{Launch: db.TaskLaunchOptions{BootstrapGraceSeconds: seconds}})
}

// Inside the window neither an asset batch nor a finding wakes the planner. The finding
// is queued for whatever round comes next, and the end of the seed wakes at once.
func TestSeedGraceHoldsWritesUntilSeedEnds(t *testing.T) {
	g := newGateServer(t)
	task := graceTask(t, g, 600)
	addTestIntent(t, task, "seed")
	r := startSteppedRun(t, g, task, 0, assetStep, findingStep)
	for i := range 2 {
		r.executed()
		if takeWake(task) {
			t.Fatalf("write %d woke the planner inside the window", i+1)
		}
		if i == 0 {
			r.proceed()
		}
	}
	if kinds := triggerKinds(task); len(kinds) != 1 || kinds[0] != "finding" {
		t.Fatalf("triggers during the window = %v, want the finding", kinds)
	}
	r.proceed()
	r.wait()
	if !takeWake(task) {
		t.Fatal("the end of the seed did not wake the planner")
	}
	if kinds := triggerKinds(task); len(kinds) != 1 || kinds[0] != "done" {
		t.Fatalf("triggers at the end = %v, want done", kinds)
	}
}

// Every other event wakes the planner at once inside the window. An OOB callback and an
// operator hint also end the window; an automatic hint does not.
func TestSeedGraceLetsOtherEventsThrough(t *testing.T) {
	g := newGateServer(t)
	for name, tc := range map[string]struct {
		event func(task *Task)
		ends  bool
	}{
		"oob callback":   {func(task *Task) { task.NotifyOOB(0, "dns callback") }, true},
		"operator hint":  {func(task *Task) { task.NotifyHint("human", []string{"look at the upload form"}) }, true},
		"automatic hint": {func(task *Task) { task.NotifyHint("target_health", []string{"the target answers 503"}) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			task := graceTask(t, g, 600)
			addTestIntent(t, task, "seed")
			r := startSteppedRun(t, g, task, 0, assetStep, findingStep)
			r.executed()
			if takeWake(task) {
				t.Fatal("a wake was pending before the event")
			}
			tc.event(task)
			if !takeWake(task) {
				t.Fatal("the event did not wake the planner")
			}
			r.proceed()
			r.executed()
			if got := takeWake(task); got != tc.ends {
				t.Fatalf("wake after the next finding of the seed = %v, want %v", got, tc.ends)
			}
			r.proceed()
			r.wait()
		})
	}
}

// When the window expires during the run, the held wake is delivered then, and the
// writes after it behave as without a grace.
func TestSeedGraceExpiresDuringRun(t *testing.T) {
	g := newGateServer(t)
	task := graceTask(t, g, 1)
	addTestIntent(t, task, "seed")
	start := time.Now()
	r := startSteppedRun(t, g, task, 0, assetStep, assetStep, findingStep)
	r.executed()
	select {
	case <-task.notify:
	case <-time.After(20 * time.Second):
		t.Fatal("the end of the window did not wake the planner")
	}
	if d := time.Since(start); d < time.Second {
		t.Fatalf("the planner woke after %v, before the end of the window", d)
	}
	for i, want := range []bool{false, true} {
		r.proceed()
		r.executed()
		if got := takeWake(task); got != want {
			t.Fatalf("wake after write %d = %v, want %v", i+2, got, want)
		}
	}
	r.proceed()
	r.wait()
}

// The window is counted from the claim of the run, and only the seed has one.
func TestSeedGraceAppliesOnlyToSeedInsideWindow(t *testing.T) {
	g := newGateServer(t)
	for name, tc := range map[string]struct {
		origin   string
		seconds  int
		claimAge time.Duration
	}{
		"seed claimed longer ago than the grace": {"seed", 5, 5 * time.Second},
		"planner intent":                         {"planner", 600, 0},
	} {
		t.Run(name, func(t *testing.T) {
			task := graceTask(t, g, tc.seconds)
			addTestIntent(t, task, tc.origin)
			r := startSteppedRun(t, g, task, tc.claimAge, findingStep)
			r.executed()
			if !takeWake(task) {
				t.Fatal("the finding was held")
			}
			r.proceed()
			r.wait()
		})
	}
}

// The operator answers the paused seed: like a hint, that ends the wait.
func TestSeedGraceNotForOperatorReply(t *testing.T) {
	g := newGateServer(t)
	task := graceTask(t, g, 600)
	id := addTestIntent(t, task, "seed")
	if err := task.Store.SetIntentState(id, "paused"); err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	token, err := task.Store.ClaimPausedIntentToken(id)
	if err != nil || token == "" {
		t.Fatalf("claim %q, %v", token, err)
	}
	r := startClaimedRun(t, g, task, intent, token, time.Now(), "try the upload form", findingStep)
	r.executed()
	if !takeWake(task) {
		t.Fatal("the finding was held")
	}
	r.proceed()
	r.wait()
}

// An operator pause of the intent wakes nobody by itself. The held wake is delivered.
func TestSeedGraceDeliversHeldWakeWhenIntentIsPaused(t *testing.T) {
	g := newGateServer(t)
	for name, steps := range map[string][]toolStep{
		"after a write": {assetStep},
		"without one":   {{"record_fact", `{"facts":[{"summary":"checked robots.txt","evidence":"404","confidence":"observed","source":"tool_output"}]}`}},
	} {
		t.Run(name, func(t *testing.T) {
			task := graceTask(t, g, 600)
			addTestIntent(t, task, "seed")
			r := startSteppedRun(t, g, task, 0, steps...)
			r.executed()
			if err := g.s.engine.ControlWork(context.Background(), r.intentID, "pause"); err != nil {
				t.Fatal(err)
			}
			r.wait()
			if got, want := takeWake(task), name == "after a write"; got != want {
				t.Fatalf("wake after the pause = %v, want %v", got, want)
			}
		})
	}
}

// A task paused inside the window: the wake given at the end of the run may fall into
// the pause, the resume wakes again and the finding is still queued. The seed claimed
// again after it gets a new window.
func TestSeedGraceTaskPauseLosesNothing(t *testing.T) {
	g := newGateServer(t)
	task := graceTask(t, g, 600)
	addTestIntent(t, task, "seed")
	r := startSteppedRun(t, g, task, 0, findingStep)
	r.executed()
	g.s.engine.Pause(task.ID, agent.AbortPausedByUser)
	r.wait()
	takeWake(task) // a paused planner loop drops it
	g.s.engine.Resume(task)
	if !takeWake(task) {
		t.Fatal("the resume did not wake the planner")
	}
	if kinds := triggerKinds(task); len(kinds) != 1 || kinds[0] != "finding" {
		t.Fatalf("triggers after the resume = %v, want the finding", kinds)
	}
	again := startSteppedRun(t, g, task, 0, assetStep)
	if again.intentID != r.intentID {
		t.Fatalf("claimed intent %d, want the seed %d", again.intentID, r.intentID)
	}
	again.executed()
	if takeWake(task) {
		t.Fatal("the resumed seed has no window")
	}
	again.proceed()
	again.wait()
	if !takeWake(task) {
		t.Fatal("the end of the resumed seed did not wake the planner")
	}
}

func TestSeedGraceWindow(t *testing.T) {
	t.Parallel()
	var wakes atomic.Int64
	wake := func() { wakes.Add(1) }
	expect := func(what string, want int64) {
		t.Helper()
		if got := wakes.Swap(0); got != want {
			t.Fatalf("%s: %d wakes, want %d", what, got, want)
		}
	}

	g := newSeedGrace(0, wake)
	g.notify()
	g.notify()
	expect("no window", 2)
	g.close()
	expect("end without a window", 0)

	g = newSeedGrace(time.Hour, wake)
	g.notify()
	g.notify()
	expect("inside the window", 0)
	g.close()
	g.close()
	expect("end of the run", 1)
	g.notify()
	expect("after the window", 1)

	g = newSeedGrace(time.Hour, wake)
	g.close()
	expect("nothing held", 0)

	g = newSeedGrace(20*time.Millisecond, wake)
	g.notify()
	waitUntil(t, "the expiry", func() bool { return wakes.Load() > 0 })
	g.close()
	expect("expiry, then the end", 1)

	// The timer, the end of the run and a write race: a write made before the end is
	// never lost, and the held one is delivered once.
	for range 200 {
		g = newSeedGrace(50*time.Microsecond, wake)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); g.notify() }()
		go func() { defer wg.Done(); g.close() }()
		wg.Wait()
		expect("concurrent write and end", 1)
	}
}

// POST /api/tasks stores the grace with the task. Omitted means 0, in ctf mode too.
func TestCreateTaskBootstrapGrace(t *testing.T) {
	g := newGateServer(t)
	for _, tc := range []struct {
		fields string
		want   int
	}{
		{``, 0},
		{`,"task_mode":"ctf"`, 0},
		{`,"bootstrap_grace_seconds":0`, 0},
		{`,"bootstrap_grace_seconds":120`, 120},
		{`,"bootstrap_grace_seconds":600`, 600},
	} {
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"grace create","goal":"`+gateTestGoal+`"`+tc.fields+`}`)
		id, _ := body["id"].(string)
		if code != 201 || id == "" {
			t.Fatalf("create %q: %d %v", tc.fields, code, body)
		}
		g.cleanupTask(t, id)
		task, _ := g.m.Task(id)
		opts, err := task.Store.LaunchOptions(t.Context())
		if err != nil || opts.BootstrapGraceSeconds != tc.want {
			t.Fatalf("create %q: stored grace %d, %v; want %d", tc.fields, opts.BootstrapGraceSeconds, err, tc.want)
		}
	}
	for _, bad := range []string{"-1", "601"} {
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"grace create","goal":"`+gateTestGoal+`","bootstrap_grace_seconds":`+bad+`}`)
		if code != 400 {
			t.Fatalf("grace %s: %d %v, want 400", bad, code, body)
		}
	}
}
