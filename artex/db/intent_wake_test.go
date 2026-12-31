package db

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

func woken(wake <-chan struct{}) bool {
	select {
	case <-wake:
		return true
	default:
		return false
	}
}

func TestWakeWorkers(t *testing.T) {
	t.Parallel()
	var none *ExplorationStore
	none.WakeWorkers() // a task without a store

	s := &ExplorationStore{}
	s.WakeWorkers() // nobody waits
	first := s.IntentWake()
	if woken(first) {
		t.Fatal("a signal from before the wait ended it")
	}
	var waiting sync.WaitGroup
	for range 5 {
		wake := s.IntentWake()
		waiting.Go(func() { <-wake })
	}
	s.WakeWorkers()
	waiting.Wait()
	if !woken(first) {
		t.Fatal("the signal was lost: it came after the channel was taken")
	}
	if woken(s.IntentWake()) {
		t.Fatal("one signal ended two waits")
	}

	// Workers and signals at the same time: every wait ends.
	for range 8 {
		waiting.Go(func() {
			for range 20000 {
				wake := s.IntentWake()
				s.WakeWorkers()
				<-wake
			}
		})
	}
	waiting.Wait()
}

func addReadyIntent(t *testing.T, s *ExplorationStore, priority int, payload map[string]any) int64 {
	t.Helper()
	id, err := s.AddIntent(payload, priority, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestClaimNextReadyIntentConcurrently(t *testing.T) {
	d, a, b := openClaimInstances(t)
	const intents = 50
	for i := range intents {
		addReadyIntent(t, a, i%3, map[string]any{"summary": fmt.Sprint("probe ", i)})
	}
	var (
		mu     sync.Mutex
		tokens = map[int64]string{}
		seen   = map[string]bool{}
		wg     sync.WaitGroup
	)
	start := make(chan struct{})
	for i := range 8 {
		store := []*ExplorationStore{a, b}[i%2]
		wg.Go(func() {
			<-start
			for {
				n, token, err := store.ClaimNextReadyIntent(fmt.Sprint("work#", i))
				if err != nil {
					t.Error(err)
					return
				}
				if n == nil {
					// The others may hold the last ones at this moment.
					if left, err := store.CountReadyIntents(); err != nil || left == 0 {
						return
					}
					continue
				}
				mu.Lock()
				if tokens[n.ID] != "" || seen[token] || token == "" {
					t.Errorf("intent %d claimed twice or with a used token", n.ID)
				}
				tokens[n.ID], seen[token] = token, true
				mu.Unlock()
			}
		})
	}
	close(start)
	wg.Wait()
	if len(tokens) != intents {
		t.Fatalf("%d intents claimed, want %d", len(tokens), intents)
	}
	for id, token := range tokens {
		if row := readClaimRow(t, d, id); row.state != "running" || row.token.String != token || !row.heartbeatAge.Valid {
			t.Fatalf("intent %d: the stored claim is not the returned one: %+v", id, row)
		}
	}
}

func setIntentUnix(t *testing.T, d *DB, id int64, sql string) {
	t.Helper()
	if _, err := d.Exec(`UPDATE exploration_nodes SET payload=payload || jsonb_build_object('not_before','x','not_before_unix',`+sql+`) WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
}

// ClaimNextReadyIntent hands out exactly the intents of ReadyFrontier, in its order.
func TestClaimNextReadyIntentFollowsReadyFrontier(t *testing.T) {
	d, s, _ := openClaimInstances(t)
	otherExp, err := d.CreateExploration("another task", "")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, otherExp)
	addReadyIntent(t, d.Exploration(otherExp), 10, map[string]any{"summary": "of another task"})
	if _, err := s.AddNode(KindGoal, map[string]any{"text": "a goal"}, 10, "open", "system", nil); err != nil {
		t.Fatal(err)
	}
	low := addReadyIntent(t, s, 1, map[string]any{"summary": "low"})
	first := addReadyIntent(t, s, 5, map[string]any{"summary": "first"})
	due := addReadyIntent(t, s, 5, map[string]any{"summary": "due"})
	setIntentUnix(t, d, due, `extract(epoch FROM now())-1`)
	top := addReadyIntent(t, s, 9, map[string]any{"summary": "top"})
	addReadyIntent(t, s, 10, map[string]any{"summary": "later", "not_before": time.Now().Add(time.Hour).Format(time.RFC3339)})
	for _, bad := range []string{`'soon'::text`, `NULL::int`, `true`, `'{}'::jsonb`, `'[1]'::jsonb`, `1e300::numeric`} {
		setIntentUnix(t, d, addReadyIntent(t, s, 10, map[string]any{"summary": "malformed"}), bad)
	}
	done := addReadyIntent(t, s, 10, map[string]any{"summary": "done"})
	if err := s.SetIntentState(done, "done"); err != nil {
		t.Fatal(err)
	}

	want := []int64{top, first, due, low}
	ready, err := s.ReadyFrontier(0)
	if err != nil {
		t.Fatal(err)
	}
	var frontier, claimed []int64
	for _, n := range ready {
		frontier = append(frontier, n.ID)
	}
	for {
		n, _, err := s.ClaimNextReadyIntent("work#1")
		if err != nil {
			t.Fatal(err)
		}
		if n == nil {
			break
		}
		if n.State != "running" || n.Owner != "work#1" || n.Kind != KindIntent || len(n.Payload) == 0 {
			t.Fatalf("returned intent %+v", n)
		}
		claimed = append(claimed, n.ID)
	}
	if !slices.Equal(frontier, want) || !slices.Equal(claimed, want) {
		t.Fatalf("frontier %v, claimed %v, want %v", frontier, claimed, want)
	}
}

func TestClaimNextReadyIntentAndRowLocks(t *testing.T) {
	d, s, _ := openClaimInstances(t)
	fact, err := s.AddNode(KindFact, map[string]any{"summary": "upstream"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	claim := func() int64 {
		t.Helper()
		n, _, err := s.ClaimNextReadyIntent("work#1")
		if err != nil {
			t.Fatal(err)
		}
		if n == nil {
			return 0
		}
		return n.ID
	}

	// An edge that is being inserted holds a key share lock on the intent.
	linked := addReadyIntent(t, s, 9, map[string]any{"summary": "being linked"})
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after the rollback below
	if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES ($1,$2,$3,$4)`, s.ID(), fact, RelDerivedFrom, linked); err != nil {
		t.Fatal(err)
	}
	if got := claim(); got != linked {
		t.Fatalf("claimed %d while intent %d was being linked", got, linked)
	}
	tx.Rollback()

	// A held row is passed over and stays claimable.
	held := addReadyIntent(t, s, 9, map[string]any{"summary": "held"})
	next := addReadyIntent(t, s, 1, map[string]any{"summary": "next"})
	hold, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback() //nolint:errcheck // a no-op after the rollback below
	if _, err := hold.Exec(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE`, held); err != nil {
		t.Fatal(err)
	}
	if got := claim(); got != next {
		t.Fatalf("claimed %d, want %d, the next one after the held row", got, next)
	}
	if got := claim(); got != 0 {
		t.Fatalf("claimed %d, want none while the only row is held", got)
	}
	hold.Rollback()
	if got := claim(); got != held {
		t.Fatalf("claimed %d after the lock was gone, want %d", got, held)
	}
}

func TestNextIntentDue(t *testing.T) {
	d, s, _ := openClaimInstances(t)
	due := func(since, within time.Duration) time.Duration {
		t.Helper()
		wait, err := s.NextIntentDue(since, within)
		if err != nil {
			t.Fatal(err)
		}
		return wait
	}
	const hour = time.Hour
	addReadyIntent(t, s, 1, map[string]any{"summary": "not scheduled"})
	for _, bad := range []string{`'soon'::text`, `NULL::int`, `true`, `'{}'::jsonb`, `'[]'::jsonb`, `'[1]'::jsonb`, `1e300::numeric`, `-1e300::numeric`} {
		setIntentUnix(t, d, addReadyIntent(t, s, 1, map[string]any{"summary": "malformed"}), bad)
	}
	past := addReadyIntent(t, s, 1, map[string]any{"summary": "left alone since it was due"})
	setIntentUnix(t, d, past, `extract(epoch FROM now())-600`)
	if got := due(time.Minute, hour); got != hour {
		t.Fatalf("wait = %v without a coming intent, want all of %v", got, hour)
	}
	// It became due during the claim attempt, which may have looked too early.
	if got := due(20*time.Minute, hour); got > 0 {
		t.Fatalf("wait = %v, want none: the intent became due since the attempt began", got)
	}

	// Rows that no worker of this exploration will claim do not shorten the wait.
	soon := addReadyIntent(t, s, 1, map[string]any{"summary": "soon"})
	setIntentUnix(t, d, soon, `extract(epoch FROM now())+600`)
	otherExp, err := d.CreateExploration("another task", "")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, otherExp)
	if got, err := d.Exploration(otherExp).NextIntentDue(0, hour); err != nil || got != hour {
		t.Fatalf("another exploration waits %v, %v", got, err)
	}
	later := addReadyIntent(t, s, 9, map[string]any{"summary": "later"})
	setIntentUnix(t, d, later, `extract(epoch FROM now())+1800`)
	if got := due(0, hour); got > 10*time.Minute || got < 5*time.Minute {
		t.Fatalf("wait = %v, want about 10m for the earliest one", got)
	}
	if got := due(0, time.Minute); got != time.Minute {
		t.Fatalf("wait = %v, want no more than %v", got, time.Minute)
	}
	if err := s.SetIntentState(soon, "paused"); err != nil {
		t.Fatal(err)
	}
	if got := due(0, hour); got > 30*time.Minute || got < 25*time.Minute {
		t.Fatalf("wait = %v, want about 30m: the earlier one is paused", got)
	}

	// A failed query leaves the worker with its longest wait.
	d.Close()
	if got, err := s.NextIntentDue(0, hour); err == nil || got != hour {
		t.Fatalf("wait = %v, %v on a closed database", got, err)
	}
}
