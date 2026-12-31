package server

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// idleWorkers runs n worker loops of f's task, which look again after poll when no
// signal comes. stop ends the task and returns once every loop has ended.
func (f *banFixture) idleWorkers(n int, poll time.Duration) (stop func()) {
	f.t.Helper()
	if f.e.idlePoll != workerIdlePoll {
		f.t.Fatalf("a new engine polls every %v", f.e.idlePoll)
	}
	f.e.idlePoll = poll
	f.e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, &agent.Worker{} })
	ctx, cancel := context.WithCancel(context.Background())
	var loops sync.WaitGroup
	for i := range n {
		loops.Go(func() { f.e.workerLoop(ctx, f.task, fmt.Sprint("work#", i+1)) })
	}
	stop = func() {
		f.t.Helper()
		cancel()
		ended := make(chan struct{})
		go func() { loops.Wait(); close(ended) }()
		select {
		case <-ended:
		case <-time.After(20 * time.Second):
			f.t.Fatal("an idle worker outlives its task")
		}
	}
	f.t.Cleanup(cancel)
	return stop
}

func (f *banFixture) looks() (attempts, waits int) {
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	return f.d.attempts, f.d.waits
}

func (f *banFixture) waitForWaits(n int) {
	f.t.Helper()
	waitPlanning(f.t, 20*time.Second, func() bool { _, waits := f.looks(); return waits >= n })
}

// A signal makes every idle worker look once, and then all of them wait again.
func TestSignalWakesEveryIdleWorkerOnce(t *testing.T) {
	t.Parallel()
	const workers = 16
	f := newBanFixture(t, "Test "+banApp)
	stop := f.idleWorkers(workers, time.Hour)
	f.waitForWaits(workers)
	for round := 2; round <= 3; round++ {
		f.task.Notify()
		f.waitForWaits(round * workers)
	}
	stop()
	if attempts, waits := f.looks(); attempts != 3*workers || waits != 3*workers {
		t.Fatalf("%d attempts and %d waits of %d workers for 2 signals, want %d", attempts, waits, workers, 3*workers)
	}
}

// What happens while the worker looks, before it waits, is not lost: a signal ends that
// wait, and the search for a due intent goes back to the start of the look.
func TestSignalBetweenClaimAndWaitIsNotLost(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp)
	const look = 20 * time.Millisecond
	f.d.onAttempt = func() {
		time.Sleep(look)
		f.task.Store.WakeWorkers()
	}
	stop := f.idleWorkers(1, time.Hour)
	f.waitForWaits(2)
	stop()
	if f.d.since < look.Seconds() {
		t.Fatalf("a look of %v or more counted as %vs", look, f.d.since)
	}
}

// Work that comes without a signal is found by the poll.
func TestIdleWorkerPolls(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp)
	stop := f.idleWorkers(1, time.Millisecond)
	f.waitForWaits(3)
	stop()
}

// The claim in one statement knows neither bans nor the pressure on a host.
func TestClaimInOneStatementOnlyWithoutHostState(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp+" and "+banAPI)
	f.intent(1, 5, "Check "+banAPI)
	// The lease counts from before the statement: the database stamps it no earlier.
	before, sent := time.Now(), time.Time{}
	f.d.onAttempt = func() { sent = time.Now() }
	in, token, claimedAt := f.e.claimNext(f.task, "work#1")
	if in == nil || in.ID != 1 || token == "" || claimedAt.Before(before) || claimedAt.After(sent) {
		t.Fatalf("claimed %+v at %v, statement at %v", in, claimedAt, sent)
	}
	if attempts, _ := f.looks(); attempts != 1 {
		t.Fatalf("%d attempts in one statement, want 1", attempts)
	}

	f.intent(2, 9, "Check "+banApp)
	f.intent(3, 5, "Check "+banAPI)
	f.ban(banApp, 2400)
	for _, want := range []int64{3, 0} {
		if got := f.claim(); got != want {
			t.Fatalf("claimed %d in a ban, want %d", got, want)
		}
	}
	if attempts, _ := f.looks(); attempts != 1 {
		t.Fatal("the claim in one statement ran in a ban")
	}
}

// With PostgreSQL: the only ready intent is claimed although its row is locked when
// the worker looks.
func TestClaimNextWaitsForALockedIntent(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	id, err := task.Store.AddIntent(map[string]any{"summary": "held for a moment"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	hold, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback() //nolint:errcheck // a no-op after the rollback below
	if _, err := hold.Exec(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE`, id); err != nil {
		t.Fatal(err)
	}
	claimed := make(chan *db.Node, 1)
	go func() {
		in, _, _ := e.claimNext(task, "work#1")
		claimed <- in
	}()
	waitPlanning(t, 20*time.Second, func() bool {
		var blocked bool
		err := m.pg.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
 AND wait_event_type='Lock' AND query LIKE 'UPDATE exploration_nodes SET state=''running''%')`).Scan(&blocked)
		return err == nil && blocked
	})
	hold.Rollback()
	select {
	case in := <-claimed:
		if in == nil || in.ID != id {
			t.Fatalf("claimed %+v, want intent %d", in, id)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the claim did not return")
	}
}

// The real loops, with a poll that never comes: each intent starts through its signal
// or at its time.
func TestIdleWorkerStartsNewWork(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	e.idlePoll = time.Hour
	planner := agent.NewPlanner(&planningLoopProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return planningTool("add_intent", map[string]any{"summary": "Compare the first pair of fixtures"}), "tool_use", nil
		}
		return planningText("queued"), "end_turn", nil
	}}, "fixture", t.TempDir(), nil, 100000, 4)
	planner.SetNonStreaming(func() bool { return true })
	worker := agent.NewWorker(&planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return planningText("compared"), "end_turn", nil
	}}, "fixture-worker", t.TempDir(), nil, 100000, 4)
	worker.SetNonStreaming(func() bool { return true })
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, worker })
	started := func(what string, count int) {
		t.Helper()
		var n int
		waitPlanning(t, 30*time.Second, func() bool {
			err := m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state NOT IN ('open','running')`, task.Store.ID()).Scan(&n)
			return err == nil && n >= count
		})
		t.Logf("%s: %d intents ended", what, n)
	}
	e.Run(t.Context(), task)
	started("add_intent of the planner", 1)

	due := time.Now().Add(3 * time.Second)
	id, err := task.Store.AddIntent(map[string]any{"summary": "Compare them again later", "not_before": due.Format(time.RFC3339Nano)}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	task.Store.WakeWorkers()
	started("a scheduled intent", 2)
	var early bool
	if err := m.pg.QueryRow(`SELECT min(a.created_at) < to_timestamp((n.payload->>'not_before_unix')::float8) FROM exploration_nodes n
 JOIN activity a ON a.node_id=n.id WHERE n.id=$1 GROUP BY n.payload`, id).Scan(&early); err != nil || early {
		t.Fatalf("started before its time: %v, %v", early, err)
	}

	if err := task.Store.SetIntentBlockedReason(id, "fixture"); err != nil {
		t.Fatal(err)
	}
	if reopened, err := task.Store.ReopenIntent(id); err != nil || !reopened {
		t.Fatalf("reopen: %v, %v", reopened, err)
	}
	task.Notify()
	started("a reopened intent after Notify", 2)
	e.StopTask(task.ID)
}
