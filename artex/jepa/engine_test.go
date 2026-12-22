package jepa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	bodyA = jsonBody("id", "name")
	bodyB = jsonBody("id", "name", "is_admin", "roles")
)

// A signal is an answer that changed where the model was sure of the answer
// it knew: not a first answer, not the wrong guess of a model that did not
// know, not a near miss.
func TestSignalNeedsAConfidentWrongPrediction(t *testing.T) {
	svc := newFakeService(t)
	rec := newRecorder(7)
	clock := newClock()
	e := testEngine(t, ModeShadow, svc.URL, clock, rec.hooks())

	svc.set(Score{Uncertainty: 0.1}, 5)
	e.process([]Exchange{exchange("100-0001", 1, "/api/me", 200, bodyA)})
	if n := rec.count(); n != 0 {
		t.Fatalf("the first answer of a route raised %d signals", n)
	}
	e.process([]Exchange{exchange("100-0002", 1, "/api/me", 200, bodyB)})
	want := Signal{
		Task: 1, Asset: 7, Actor: ActorAnon, Endpoint: endpointKey("GET", "app.example.test", "/api/me"),
		Exchange: "100-0002", Code: CodeStructuralShift, Surprise: 5, Uncertainty: 0.1,
	}
	if got := rec.all(); len(got) != 1 || got[0] != want {
		t.Fatalf("signals = %+v, want only %+v", got, want)
	}

	clock.Add(5 * time.Minute)
	svc.set(Score{Uncertainty: 0.9}, 5) // the wrong guess of a model that did not know
	e.process([]Exchange{exchange("100-0003", 1, "/api/me", 200, bodyA)})
	svc.set(Score{Uncertainty: 0.1}, 0.5) // a sure model that was nearly right
	e.process([]Exchange{exchange("100-0004", 1, "/api/me", 200, bodyB)})
	if n := rec.count(); n != 1 {
		t.Fatalf("an unsure model or a near miss raised a signal: %d signals", n)
	}
	svc.set(Score{Uncertainty: 0.1}, 5)
	e.process([]Exchange{exchange("100-0005", 1, "/api/me", 200, bodyA)})
	if n := rec.count(); n != 2 {
		t.Fatalf("signals after the quiet time = %d, want 2", n)
	}

	got := rec.stored(e, 1)
	if got.Counters.Observed != 5 || got.Counters.Surprises != 2 || got.Counters.Suppressed != 1 || got.Calibration.Compared != 5 {
		t.Fatalf("stored counts = %+v", got)
	}
}

// A route that keeps flipping between two structures raises one signal per
// quiet time and three in all.
func TestRepeatedSurprisesAreDeduplicated(t *testing.T) {
	svc := newFakeService(t)
	rec := newRecorder(7)
	clock := newClock()
	e := testEngine(t, ModeActive, svc.URL, clock, rec.hooks())
	svc.set(Score{Uncertainty: 0.1}, 5)
	flip := func(i int) {
		body := bodyA
		if i%2 == 1 {
			body = bodyB
		}
		e.process([]Exchange{exchange(fmt.Sprintf("200-%04d", i), 1, "/api/me", 200, body)})
	}
	for i := range 10 {
		flip(i)
	}
	if n := rec.count(); n != 1 {
		t.Fatalf("ten flips inside the quiet time raised %d signals, want 1", n)
	}
	for i := 10; i < 16; i++ {
		clock.Add(cellCooldown + time.Second)
		flip(i)
	}
	if n := rec.count(); n != maxSignalsPerCell {
		t.Fatalf("one route raised %d signals, want %d", n, maxSignalsPerCell)
	}
	// Every answer was over the threshold: the ones that raised nothing,
	// the first answer of the route included, are counted as held back.
	if got := rec.stored(e, 1).Counters; got.Suppressed != 16-maxSignalsPerCell {
		t.Fatalf("suppressed = %d, want %d", got.Suppressed, 16-maxSignalsPerCell)
	}
}

// A target that answers with a new route and a new structure forever does
// not raise signals forever: each actor on an asset has a budget, and so has
// the task.
func TestEndlessNoveltyHitsTheCaps(t *testing.T) {
	svc := newFakeService(t)
	rec := newRecorder(7)
	clock := newClock()
	e := testEngine(t, ModeActive, svc.URL, clock, rec.hooks())
	svc.set(Score{Uncertainty: 0.1}, 5)
	rng := rand.New(rand.NewPCG(7, 7))
	novel := func() []byte {
		keys := make([]string, 40)
		for i := range keys {
			keys[i] = fmt.Sprintf("k%x", rng.Uint64())
		}
		return jsonBody(keys...)
	}
	n := 0
	trap := func(headers ...string) {
		n++
		clock.Add(30 * time.Second)
		e.process([]Exchange{exchange(fmt.Sprintf("300-%04d", n), 1, fmt.Sprintf("/trap/%x", rng.Uint64()), 200, novel(), headers...)})
	}
	for range 300 {
		trap()
	}
	if got := rec.count(); got != maxSignalsPerScope {
		t.Fatalf("one actor on one asset raised %d signals, want %d", got, maxSignalsPerScope)
	}
	for _, token := range []string{"Bearer token-of-bob", "Bearer token-of-carol", "Bearer token-of-dave", "Bearer token-of-erin"} {
		for range 100 {
			trap("Authorization", token)
		}
	}
	if got := rec.count(); got != maxSignalsPerTask {
		t.Fatalf("one task raised %d signals, want %d", got, maxSignalsPerTask)
	}
	if got := rec.stored(e, 1).Counters; got.Suppressed < 600 || got.Surprises != maxSignalsPerTask {
		t.Fatalf("stored counts = %+v", got)
	}
}

// Bytes without a structure to compare, and a route that changes structure
// at every answer, are noise. The route is left with its whole budget and
// its quiet times over, so that only the churn guard can hold it back.
func TestNoiseRaisesNoSignal(t *testing.T) {
	svc := newFakeService(t)
	rec := newRecorder(7)
	clock := newClock()
	e := testEngine(t, ModeActive, svc.URL, clock, rec.hooks())
	svc.set(Score{Uncertainty: 0.1}, 5)

	rng := rand.New(rand.NewPCG(3, 4))
	blob := func(id string, status int) Exchange {
		raw := make([]byte, 2048)
		for i := range raw {
			raw[i] = byte(rng.UintN(256))
		}
		x := exchange(id, 1, "/download", status, raw)
		x.MIME, x.Headers = "application/octet-stream", hdr("Content-Type", "application/octet-stream")
		return x
	}
	e.process([]Exchange{blob("400-0001", 200)})
	e.process([]Exchange{blob("400-0002", 500)})
	if n := rec.count(); n != 0 {
		t.Fatalf("random bytes raised %d signals", n)
	}

	svc.set(Score{Uncertainty: 0.9}, 5) // the model does not know the route yet
	for i := range 12 {
		if i == churnDistinct {
			svc.set(Score{Uncertainty: 0.1}, 5)
		}
		clock.Add(cellCooldown + time.Second)
		keys := make([]string, 20)
		for k := range keys {
			keys[k] = fmt.Sprintf("k%x", rng.Uint64())
		}
		e.process([]Exchange{exchange(fmt.Sprintf("400-1%03d", i), 1, "/feed", 200, jsonBody(keys...))})
	}
	if n := rec.count(); n != 0 {
		t.Fatalf("a route that changes at every answer raised %d signals", n)
	}
	if got := rec.stored(e, 1).Counters; got.Suppressed != 2+12-churnDistinct {
		t.Fatalf("suppressed = %d, want %d", got.Suppressed, 2+12-churnDistinct)
	}
}

// Without a trained checkpoint the service is asked and nothing is kept of
// its answer; without an asset a surprise has nothing to be attached to.
func TestUntrainedModelAndUnknownAssetRaiseNothing(t *testing.T) {
	svc := newFakeService(t)
	svc.trained.Store(false)
	svc.set(Score{Uncertainty: 0.1}, 5)
	rec := newRecorder(7)
	e := testEngine(t, ModeActive, svc.URL, newClock(), rec.hooks())
	e.process([]Exchange{exchange("500-0001", 1, "/api/me", 200, bodyA)})
	e.process([]Exchange{exchange("500-0002", 1, "/api/me", 200, bodyB)})
	if got := rec.stored(e, 1); rec.count() != 0 || got.Calibration.Compared != 0 || got.Counters.Observed != 2 || svc.hits.Load() != 2 {
		t.Fatalf("untrained: signals=%d stored=%+v calls=%d", rec.count(), got, svc.hits.Load())
	}
	if _, ok := e.Advise(context.Background(), Call{Task: 1, Asset: 7, Host: "app.example.test", Template: "/api/me", Request: Request{Method: "GET"}}); ok {
		t.Fatal("an untrained model gave advice")
	}

	svc.trained.Store(true)
	lost := newRecorder(0)
	e2 := testEngine(t, ModeActive, svc.URL, newClock(), lost.hooks())
	e2.process([]Exchange{exchange("500-0003", 2, "/api/me", 200, bodyA)})
	e2.process([]Exchange{exchange("500-0004", 2, "/api/me", 200, bodyB)})
	if got := lost.stored(e2, 2); lost.count() != 0 || got.Counters.Suppressed != 2 {
		t.Fatalf("unknown asset: signals=%d stored=%+v", lost.count(), got)
	}
}

// Two actors never share a cell, and the name of an actor says nothing of
// the credentials behind it.
func TestActorsAreScopedAndOpaque(t *testing.T) {
	clock := newClock()
	e := testEngine(t, ModeOff, "", clock, Hooks{})
	alice := e.actorOf(hdr("Authorization", "Bearer alice-token-AAAA"))
	bob := e.actorOf(hdr("Authorization", "Bearer bob-token-BBBB"))
	if alice == bob || alice == ActorAnon || len(alice) != 14 || strings.Contains(alice, "alice") {
		t.Fatalf("actors: %q %q", alice, bob)
	}
	if again := e.actorOf(hdr("authorization", "Bearer alice-token-AAAA", "Cookie", "tracking=42")); again != alice {
		t.Fatalf("a cookie changed the actor of a bearer token: %q, want %q", again, alice)
	}
	if e.actorOf(nil) != ActorAnon || e.actorOf(hdr("Accept", "*/*")) != ActorAnon {
		t.Fatal("a request without credentials is not anonymous")
	}
	one := e.actorOf(hdr("Cookie", "sid=one; theme=dark"))
	if one == ActorAnon || one != e.actorOf(hdr("Cookie", "theme=dark; sid=one")) || one == e.actorOf(hdr("Cookie", "sid=two; theme=dark")) {
		t.Fatal("cookie actors do not follow the session cookie")
	}
	if other := testEngine(t, ModeOff, "", clock, Hooks{}); other.actorOf(hdr("Authorization", "Bearer alice-token-AAAA")) == alice {
		t.Fatal("two engines gave the same name to the same credentials: the key is not drawn at start")
	}

	st := newTaskState()
	ep := endpointKey("GET", "app.example.test", "/api/me")
	shA := ShapeOf(200, "application/json", nil, bodyA, nil)
	shB := ShapeOf(200, "application/json", nil, bodyB, nil)
	ka, kb := cellKey{7, alice, ep}, cellKey{7, bob, ep}
	st.step(ka, shA, 200, 2, BlockNone)
	prev, next, noop, _, _ := st.step(kb, shB, 200, 2, BlockNone)
	if prev.Visits != 0 || prev.Skeleton != "" || prev.Actor != bob || next.Visits != 1 || noop {
		t.Fatalf("bob's first answer was read against alice's: prev=%+v next=%+v", prev, next)
	}
	_, _, noop, in, _ := st.step(ka, shA, 200, 2, BlockNone)
	if !noop || in.code != "" {
		t.Fatalf("alice's route moved when bob's answered: noop=%v code=%q", noop, in.code)
	}
}

// Observe hands an exchange over and returns: a service that does not
// answer costs dropped exchanges, never time on the capture path.
func TestObserveNeverWaits(t *testing.T) {
	stall := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stall }))
	defer srv.Close()
	defer close(stall)
	cfg := Config{Mode: ModeShadow, URL: srv.URL, Token: testToken, Timeout: 300 * time.Millisecond, TauSurprise: 1, TauUncertain: 0.5}
	e, err := newEngine(cfg, nil, Hooks{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	start := time.Now()
	for i := range 2000 {
		e.Observe(exchange(fmt.Sprintf("600-%04d", i), 1, "/x", 200, bodyA))
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("2000 exchanges took %v to hand over", took)
	}
	if e.unread.Load() == 0 {
		t.Fatal("no exchange was dropped while the service did not answer")
	}
	e.Observe(Exchange{ID: "600-9999", Task: 0}) // an exchange of no task is not read
}

func TestObserveReadsInOrderAndCloseSaves(t *testing.T) {
	svc := newFakeService(t)
	svc.set(Score{Uncertainty: 0.1}, 5)
	rec := newRecorder(7)
	cfg := Config{Mode: ModeShadow, URL: svc.URL, Token: testToken, Timeout: 5 * time.Second, TauSurprise: 1, TauUncertain: 0.5}
	e, err := newEngine(cfg, nil, rec.hooks(), newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	e.Observe(exchange("700-0001", 1, "/api/me", 200, bodyA))
	e.Observe(exchange("700-0002", 1, "/api/me", 200, bodyB))
	e.Close()
	e.Close()
	e.Observe(exchange("700-0003", 1, "/api/me", 200, bodyA)) // after Close: dropped, no panic
	rec.mu.Lock()
	saved := rec.saved[1]
	rec.mu.Unlock()
	if rec.count() != 1 || saved.Counters.Observed != 2 || saved.Counters.Surprises != 1 {
		t.Fatalf("signals=%d saved=%+v", rec.count(), saved)
	}
}

// The engine follows a bounded number of tasks; the counts of a task that
// leaves are saved, not lost.
func TestTasksAreBounded(t *testing.T) {
	rec := newRecorder(7)
	clock := newClock()
	e := testEngine(t, ModeOff, "", clock, rec.hooks())
	for task := int64(1); task <= maxTasks+5; task++ {
		clock.Add(time.Second)
		e.process([]Exchange{exchange("800-0001", task, "/api/me", 200, bodyA)})
	}
	e.save(false)
	e.mu.Lock()
	followed := len(e.tasks)
	e.mu.Unlock()
	rec.mu.Lock()
	first := rec.saved[1]
	rec.mu.Unlock()
	if followed != maxTasks || first.Counters.Observed != 1 {
		t.Fatalf("followed=%d, counts of the first task=%+v", followed, first)
	}
}

// In active mode too, a service that says it is untrained decides nothing,
// whatever numbers it returns: no call is held and no signal is raised. The
// same numbers do both once it says it is trained.
func TestUntrainedModelActsOnNothingInActiveMode(t *testing.T) {
	svc := newFakeService(t)
	svc.trained.Store(false)
	svc.set(Score{Shift: 0.02, Uncertainty: 0.1, PNoop: 0.95}, 5)
	rec := newRecorder(7)
	e := testEngine(t, ModeActive, svc.URL, newClock(), rec.hooks())
	ctx := context.Background()
	e.process([]Exchange{exchange("510-0001", 1, "/api/me", 200, bodyA)})
	e.process([]Exchange{exchange("510-0002", 1, "/api/me", 200, bodyB)})
	adv, ok := e.Advise(ctx, testCall("/api/me"))
	if got := rec.stored(e, 1).Counters; ok || adv.Hold || rec.count() != 0 || got.Advised != 0 || got.PrunedNoop != 0 || got.Surprises != 0 {
		t.Fatalf("untrained: advice ok=%v %+v, signals=%d, counts=%+v", ok, adv, rec.count(), got)
	}

	svc.trained.Store(true)
	e.process([]Exchange{exchange("510-0003", 2, "/api/me", 200, bodyA)})
	e.process([]Exchange{exchange("510-0004", 2, "/api/me", 200, bodyB)})
	if adv, ok := e.Advise(ctx, testCall("/api/me")); !ok || !adv.Hold || rec.count() != 1 {
		t.Fatalf("trained, the same numbers: advice ok=%v %+v, signals=%d, want a held call and one signal", ok, adv, rec.count())
	}
}

// A save the store refuses loses nothing: the counts go back to the engine,
// join what was read while the store was failing, and the next save stores
// all of it once.
func TestCountsOfAFailedSaveAreStoredOnce(t *testing.T) {
	rec := newRecorder(7)
	hooks := rec.hooks()
	store := hooks.Save
	var (
		e     *Engine
		calls atomic.Int64
	)
	hooks.Save = func(task int64, d Delta) error {
		if calls.Add(1) == 1 {
			// An exchange read while the save is failing.
			e.process([]Exchange{exchange("810-0003", 1, "/api/me", 200, bodyA)})
			return errors.New("the store is down")
		}
		return store(task, d)
	}
	e = testEngine(t, ModeOff, "", newClock(), hooks)
	stored := func() Delta {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		return rec.saved[1]
	}
	e.process([]Exchange{exchange("810-0001", 1, "/api/me", 200, bodyA), exchange("810-0002", 1, "/api/me", 200, bodyB)})
	e.Flush(1)
	if got := stored(); got != (Delta{}) || calls.Load() != 1 {
		t.Fatalf("after the failed save: stored=%+v after %d calls, want nothing stored", got, calls.Load())
	}
	e.Flush(1)
	if got := stored(); got.Counters.Observed != 3 || calls.Load() != 2 {
		t.Fatalf("after the next save: stored=%+v after %d calls, want the 3 exchanges once", got, calls.Load())
	}
	e.Flush(1)
	e.save(true)
	if got := stored(); got.Counters.Observed != 3 || calls.Load() != 2 {
		t.Fatalf("nothing was left to save: stored=%+v after %d calls", got, calls.Load())
	}
}

// After a save that failed the engine does not ask the store again after
// every batch: it waits saveRetry. The counts of a task it no longer follows
// wait with the others and are stored once too.
func TestFailedSaveIsTriedAgainAfterAPause(t *testing.T) {
	rec := newRecorder(7)
	clock := newClock()
	hooks := rec.hooks()
	store := hooks.Save
	var (
		calls atomic.Int64
		down  atomic.Bool
	)
	hooks.Save = func(task int64, d Delta) error {
		calls.Add(1)
		if down.Load() {
			return errors.New("the store is down")
		}
		return store(task, d)
	}
	e := testEngine(t, ModeOff, "", clock, hooks)
	// Task 1 leaves the engine with one exchange unsaved, and task 2 gathers
	// enough of them for a save.
	for task := int64(1); task <= maxTasks+1; task++ {
		e.process([]Exchange{exchange("820-0001", task, "/api/me", 200, bodyA)})
		clock.Add(time.Second)
	}
	for range saveEvery - 1 {
		e.process([]Exchange{exchange("820-0002", 2, "/api/me", 200, bodyA)})
	}
	stored := func(task int64) int64 {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		return rec.saved[task].Counters.Observed
	}

	down.Store(true)
	e.save(false) // the first save fails: the store is not asked for the second
	down.Store(false)
	e.save(false) // too early
	if calls.Load() != 1 || stored(1) != 0 || stored(2) != 0 {
		t.Fatalf("within the pause: %d calls, stored %d and %d, want 1 call and nothing stored", calls.Load(), stored(1), stored(2))
	}
	clock.Add(saveRetry)
	e.save(false)
	if calls.Load() != 3 || stored(1) != 1 || stored(2) != saveEvery {
		t.Fatalf("after the pause: %d calls, stored %d and %d, want 3 calls, 1 and %d", calls.Load(), stored(1), stored(2), saveEvery)
	}
	e.save(true)
	if n := calls.Load() - int64(maxTasks-1); n != 3 || stored(1) != 1 || stored(2) != saveEvery {
		t.Fatalf("at the end: %d calls beyond the other tasks, stored %d and %d", n, stored(1), stored(2))
	}
}

func testCall(template string) Call {
	return Call{
		Task: 1, Asset: 7, Host: "app.example.test", Template: template,
		Request: Request{Method: "GET", URL: "http://app.example.test" + template},
	}
}

// In active mode a call the model is sure is useless is held back once: its
// repeat runs, without asking the model again.
func TestAdviseHoldsAConfidentUselessCallOnce(t *testing.T) {
	svc := newFakeService(t)
	rec := newRecorder(7)
	e := testEngine(t, ModeActive, svc.URL, newClock(), rec.hooks())
	ctx := context.Background()

	svc.set(Score{Shift: 0.02, Uncertainty: 0.1, PNoop: 0.95}, 0)
	adv, ok := e.Advise(ctx, testCall("/api/me"))
	if !ok || !adv.Hold || adv.Code != CodePredictedNoop || adv.Asset != 7 || adv.Actor != ActorAnon {
		t.Fatalf("a sure no-op was not held: ok=%v %+v", ok, adv)
	}
	if _, ok := e.Advise(ctx, testCall("/api/me")); ok || svc.hits.Load() != 1 {
		t.Fatalf("the repeat of a held call: ok=%v, calls to the service=%d", ok, svc.hits.Load())
	}

	svc.set(Score{Shift: 0.1, Uncertainty: 0.2, PBlock: 0.9, PNoop: 0.3}, 0)
	if adv, ok := e.Advise(ctx, testCall("/api/admin")); !ok || !adv.Hold || adv.Code != CodePredictedBlock {
		t.Fatalf("a sure refusal was not held: ok=%v %+v", ok, adv)
	}
	svc.set(Score{Shift: 0.02, Uncertainty: 0.6, PBlock: 0.5, PNoop: 0.95}, 0)
	if adv, ok := e.Advise(ctx, testCall("/api/unsure")); !ok || adv.Hold {
		t.Fatalf("an unsure model held a call: ok=%v %+v", ok, adv)
	}
	svc.set(Score{Shift: 1.5, Uncertainty: 0.3, PNoop: 0.1}, 0)
	if adv, ok := e.Advise(ctx, testCall("/api/promising")); !ok || adv.Hold || adv.Utility <= 0 {
		t.Fatalf("a promising call: ok=%v %+v", ok, adv)
	}
	got := rec.stored(e, 1).Counters
	if got.Advised != 4 || got.PrunedNoop != 1 || got.PrunedBlock != 1 {
		t.Fatalf("stored counts = %+v", got)
	}
}

// Concurrent workers asking about the same call at the same time must still
// hold it at most once and consume only one hold from the task budget.
func TestAdviseConcurrentIdenticalCallsHoldOnce(t *testing.T) {
	const workers = 4
	arrived := make(chan struct{}, workers)
	release := make(chan struct{})
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		arrived <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(scoreResponse{
			V:         WireVersion,
			ModelInfo: ModelInfo{Model: "test-model", Trained: true},
			Scores:    []Score{{Shift: 0.02, Uncertainty: 0.1, PNoop: 0.95}},
		})
	}))
	defer srv.Close()

	rec := newRecorder(7)
	e := testEngine(t, ModeActive, srv.URL, newClock(), rec.hooks())
	ctx := context.Background()

	type res struct {
		adv Advice
		ok  bool
	}
	results := make([]res, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			adv, ok := e.Advise(ctx, testCall("/api/me"))
			results[i] = res{adv: adv, ok: ok}
		}(i)
	}
	for range workers {
		<-arrived
	}
	close(release)
	wg.Wait()

	held := 0
	for i, r := range results {
		if !r.ok {
			t.Fatalf("worker %d: ok=false, want true", i)
		}
		if r.adv.Hold {
			held++
			if r.adv.Code != CodePredictedNoop {
				t.Fatalf("worker %d: held code = %q, want %q", i, r.adv.Code, CodePredictedNoop)
			}
		} else if r.adv.Code != "" {
			t.Fatalf("worker %d: unheld call carried code %q", i, r.adv.Code)
		}
	}
	if held != 1 {
		t.Fatalf("concurrent identical calls held = %d, want 1", held)
	}

	e.mu.Lock()
	taskHolds := e.tasks[1].holds
	e.mu.Unlock()
	if taskHolds != 1 {
		t.Fatalf("task holds = %d, want 1", taskHolds)
	}
	if got := rec.stored(e, 1).Counters; got.Advised != workers || got.PrunedNoop != 1 || got.PrunedBlock != 0 {
		t.Fatalf("stored counts = %+v, want Advised=%d PrunedNoop=1 PrunedBlock=0", got, workers)
	}
	if _, ok := e.Advise(ctx, testCall("/api/me")); ok || hits.Load() != workers {
		t.Fatalf("subsequent repeat: ok=%v hits=%d, want ok=false hits=%d", ok, hits.Load(), workers)
	}
}

// A model that would hold every call costs a task a bounded number of them:
// past that, the task's calls are no longer put to the service.
func TestAdviseHoldsABoundedNumberOfCallsOfATask(t *testing.T) {
	svc := newFakeService(t)
	svc.set(Score{Shift: 0.02, Uncertainty: 0.1, PNoop: 0.95}, 0)
	e := testEngine(t, ModeActive, svc.URL, newClock(), Hooks{})
	ctx := context.Background()
	held := 0
	for i := range maxHoldsPerTask + 5 {
		if adv, ok := e.Advise(ctx, testCall(fmt.Sprintf("/api/items/%d", i))); ok && adv.Hold {
			held++
		}
	}
	if held != maxHoldsPerTask || svc.hits.Load() != maxHoldsPerTask {
		t.Fatalf("%d calls held with %d calls to the service, want %d of each", held, svc.hits.Load(), maxHoldsPerTask)
	}
	other := testCall("/api/items/0")
	other.Task = 2
	if adv, ok := e.Advise(ctx, other); !ok || !adv.Hold {
		t.Fatalf("the holds of one task were taken from another: ok=%v %+v", ok, adv)
	}
}

// The model only speaks of an asset of the task: a call that names none is
// never put to the service.
func TestAdviseNeedsAnAsset(t *testing.T) {
	svc := newFakeService(t)
	svc.set(Score{Uncertainty: 0.1, PNoop: 0.99}, 0)
	e := testEngine(t, ModeActive, svc.URL, newClock(), Hooks{})
	c := testCall("/api/me")
	c.Asset = 0
	if _, ok := e.Advise(context.Background(), c); ok || svc.hits.Load() != 0 {
		t.Fatalf("a call without an asset was advised: ok=%v calls=%d", ok, svc.hits.Load())
	}
}

// Shadow mode never asks before a call, and off mode has no client at all.
func TestAdviseStaysSilentOutsideActiveMode(t *testing.T) {
	svc := newFakeService(t)
	svc.set(Score{Uncertainty: 0.1, PNoop: 0.99}, 0)
	shadow := testEngine(t, ModeShadow, svc.URL, newClock(), Hooks{})
	if _, ok := shadow.Advise(context.Background(), testCall("/api/me")); ok || svc.hits.Load() != 0 {
		t.Fatalf("shadow mode advised: ok=%v calls=%d", ok, svc.hits.Load())
	}
	off := testEngine(t, ModeOff, "", newClock(), Hooks{})
	if _, ok := off.Advise(context.Background(), testCall("/api/me")); ok || off.cl != nil {
		t.Fatal("off mode advised or built a client")
	}
	off.process([]Exchange{exchange("900-0001", 1, "/api/me", 200, bodyA)})
	if s := off.Status(context.Background()); s.Service != "off" || s.Totals.Observed != 1 || svc.hits.Load() != 0 {
		t.Fatalf("off mode status = %+v, calls=%d", s, svc.hits.Load())
	}
}

func TestStatusNeverHoldsTheToken(t *testing.T) {
	svc := newFakeService(t)
	e := testEngine(t, ModeShadow, svc.URL, newClock(), Hooks{})
	s := e.Status(context.Background())
	if s.Mode != ModeShadow || s.Service != "closed" || s.Model != "test-model" || !s.Trained || s.Recording {
		t.Fatalf("status = %+v", s)
	}
	if got := svc.lastAuth(); got != "Bearer "+testToken {
		t.Fatalf("Authorization sent = %q", got)
	}
	raw, err := json.Marshal(s)
	if err != nil || bytes.Contains(raw, []byte(testToken)) {
		t.Fatalf("status JSON: %s (%v)", raw, err)
	}
	calls := svc.hits.Load()
	e.Status(context.Background())
	if svc.hits.Load() != calls {
		t.Fatal("a second status in a row asked the service again")
	}
}

// A first answer of a new route is notable only when its status or its
// headers carry a state signal: a plain 400 or 404 page is noise.
func TestNewRouteNoiseIsFilteredAndCounted(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		headers    []Header
		wantSignal bool
	}{
		{"generic 400", 400, nil, false},
		{"generic 404", 404, nil, false},
		{"404 with set-cookie", 404, hdr("Set-Cookie", "sid=1; Path=/"), true},
		{"404 with location", 404, hdr("Location", "/login"), true},
		{"404 with www-authenticate", 404, hdr("WWW-Authenticate", `Basic realm="admin"`), true},
		{"200", 200, nil, true},
		{"301", 301, nil, true},
		{"401", 401, nil, true},
		{"403", 403, nil, true},
		{"500", 500, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := newFakeService(t)
			rec := newRecorder(7)
			e := testEngine(t, ModeShadow, svc.URL, newClock(), rec.hooks())
			svc.set(Score{Uncertainty: 0.1}, 5)

			e.process([]Exchange{exchange("700-0001", 1, "/home", 200, bodyA)})
			x := exchange("700-0002", 1, "/new", tc.status, []byte("not found"))
			x.MIME, x.Headers = "text/plain", append(hdr("Content-Type", "text/plain"), tc.headers...)
			e.process([]Exchange{x})

			want := 0
			if tc.wantSignal {
				want = 1
			}
			if got := rec.count(); got != want {
				t.Fatalf("signals = %d, want %d", got, want)
			}
			s := e.Status(t.Context())
			if s.Totals.Suppressed != rec.stored(e, 1).Counters.Suppressed {
				t.Fatalf("status suppressed = %d, stored = %d", s.Totals.Suppressed, rec.stored(e, 1).Counters.Suppressed)
			}
			if tc.wantSignal {
				if s.SuppressedReasons[suppressNewRouteNoise] != 0 || s.SuppressedReasons[suppressNoShift] != 1 {
					t.Fatalf("suppressed reasons = %v", s.SuppressedReasons)
				}
			} else if s.SuppressedReasons[suppressNewRouteNoise] != 1 || s.SuppressedReasons[suppressNoShift] != 1 {
				t.Fatalf("suppressed reasons = %v", s.SuppressedReasons)
			}
		})
	}
}

// Status exposes every suppression reason in memory, including those not
// hit yet, and the JSON payload carries the breakdown without a database.
func TestStatusExposesSuppressedReasonBreakdown(t *testing.T) {
	svc := newFakeService(t)
	rec := newRecorder(7)
	e := testEngine(t, ModeShadow, svc.URL, newClock(), rec.hooks())
	svc.set(Score{Uncertainty: 0.1}, 5)
	e.process([]Exchange{exchange("710-0001", 1, "/home", 200, bodyA)})

	s := e.Status(t.Context())
	if s.Totals.Suppressed != 1 || s.SuppressedReasons[suppressNoShift] != 1 || len(s.SuppressedReasons) != len(suppressReasons) {
		t.Fatalf("status = %+v", s)
	}
	for _, reason := range suppressReasons {
		if _, ok := s.SuppressedReasons[reason]; !ok {
			t.Fatalf("reason %q missing from status: %v", reason, s.SuppressedReasons)
		}
	}
	raw, err := json.Marshal(s)
	if err != nil || !bytes.Contains(raw, []byte(`"suppressed_reasons"`)) || !bytes.Contains(raw, []byte(`"no_shift":1`)) {
		t.Fatalf("status JSON = %s (%v)", raw, err)
	}
}
