package brain

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	planTestKey  = "sk-openscale-" + "plan-one"
	planTestKey2 = "sk-openscale-" + "plan-two"
	planBusyBody = `{"error":{"message":"Every agent your plan runs at once is busy. Top up or wait.","type":"rate_limit_error","code":"plan_slots_busy"}}`
	pongBody     = `{"choices":[{"message":{"content":"pong"}}]}`
)

// planServer makes OpenScale the active provider with these keys and Command Code its fallback.
// answer gets the key and how many calls came before.
func planServer(t *testing.T, keys string, answer func(w http.ResponseWriter, r *http.Request, key string, n int)) (asked func() string, fallback *int32) {
	t.Helper()
	var mu sync.Mutex
	var list []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // else the server does not see a client that hangs up
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		n := len(list)
		list = append(list, key[strings.LastIndex(key, "-")+1:])
		mu.Unlock()
		answer(w, r, key, n)
	}))
	fallback = new(int32)
	paid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(fallback, 1)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"paid"}}]}`)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(paid.Close)
	withProvider(t, "openscale", func(p *Provider) { p.endpoint = srv.URL })
	for i := range providers {
		if providers[i].ID == "commandcode" {
			providers[i].endpoint = paid.URL
		}
	}
	t.Setenv(ProviderEnv, "openscale")
	t.Setenv(FallbackEnv, "commandcode")
	t.Setenv("OPENSCALE_API_KEY", keys)
	t.Setenv("OPENSCALE_MODEL", "")
	t.Setenv("COMMANDCODE_API_KEY", "cc")
	t.Setenv(MOATEnv, "")
	wait, again, slots := planWait, planAgain, planSlots
	planWait, planAgain, planSlots = 5*time.Second, 5*time.Millisecond, make(chan struct{}, 4)
	forget := func() {
		rotation.Lock()
		defer rotation.Unlock()
		clear(rotation.inUse)
		clear(rotation.rests)
	}
	forget()
	t.Cleanup(func() { planWait, planAgain, planSlots = wait, again, slots; forget() })
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		s := strings.Join(list, ",")
		list = nil
		return s
	}, fallback
}

func busyFor(n int) func(w http.ResponseWriter, r *http.Request, key string, i int) {
	return func(w http.ResponseWriter, _ *http.Request, _ string, i int) {
		if i < n {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, planBusyBody)
			return
		}
		_, _ = io.WriteString(w, pongBody)
	}
}

func TestBusyPlanIsWaitedOut(t *testing.T) {
	var mu sync.Mutex
	var used []Usage
	SetUsageSink(func(u Usage) { mu.Lock(); defer mu.Unlock(); used = append(used, u) })
	t.Cleanup(func() { SetUsageSink(func(Usage) {}) })
	asked, paid := planServer(t, planTestKey, busyFor(5))
	out, err := Complete(context.Background(), "", "x", Options{})
	if err != nil || out != "pong" || *paid != 0 || asked() != "one,one,one,one,one,one" {
		t.Fatalf("%q, %v, %d calls to the fallback", out, err, *paid)
	}
	p, _ := ProviderByID("openscale")
	if _, rests := p.Resting(planTestKey); rests {
		t.Error("the plan's key rests, so other calls go elsewhere")
	}
	for range 100 { // the sink may run on its own
		mu.Lock()
		n := len(used)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(used) != 1 || !used[0].OK {
		t.Errorf("a call that waited is one in the usage log: %+v", used)
	}
}

func TestBusyPlanAtLastGoesToTheNextProvider(t *testing.T) {
	_, paid := planServer(t, planTestKey, busyFor(1<<30))
	planWait = 60 * time.Millisecond
	start := time.Now()
	out, err := Complete(context.Background(), "", "x", Options{})
	if err != nil || out != "paid" || *paid != 1 {
		t.Fatalf("%q, %v", out, err)
	}
	if took := time.Since(start); took < 20*time.Millisecond || took > 3*time.Second {
		t.Errorf("it waited %s", took)
	}
	// A caller with little time has half of it left for the next provider.
	planWait = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if out, err = Complete(ctx, "", "x", Options{}); err != nil || out != "paid" {
		t.Fatalf("%q, %v", out, err)
	}
}

func TestRefusedPlanKeyIsNotWaitedFor(t *testing.T) {
	for _, status := range []int{401, 402, 403} {
		asked, paid := planServer(t, planTestKey, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"error":{"message":"Your plan has ended."}}`)
		})
		if out, err := Complete(context.Background(), "", "x", Options{}); err != nil || out != "paid" || *paid != 1 || asked() != "one" {
			t.Errorf("%d: %q, %v", status, out, err)
		}
	}
}

// The time of a caller is for the answer, and OpenScale's own is longer than the others'.
func TestWaitForASlotIsNotTheAnswersTime(t *testing.T) {
	_, paid := planServer(t, planTestKey, func(w http.ResponseWriter, r *http.Request, _ string, n int) {
		if n < 8 {
			time.Sleep(50 * time.Millisecond)
			busyFor(8)(w, r, "", n)
			return
		}
		time.Sleep(150 * time.Millisecond)
		_, _ = io.WriteString(w, pongBody)
	})
	out, err := Complete(context.Background(), "", "x", Options{Timeout: 350 * time.Millisecond})
	if err != nil || out != "pong" || *paid != 0 {
		t.Fatalf("%q, %v", out, err)
	}
	p, _ := ProviderByID("openscale")
	other, _ := ProviderByID("deepseek")
	if p.answerTime(Options{}) < 3*time.Minute || other.answerTime(Options{}) != DefaultTimeout {
		t.Errorf("default times %s and %s", p.answerTime(Options{}), other.answerTime(Options{}))
	}
	for _, asked := range []time.Duration{time.Minute, time.Hour} {
		if got := p.answerTime(Options{Timeout: asked}); got != asked {
			t.Errorf("a caller's %s became %s", asked, got)
		}
	}
}

func TestSlowAnswerOfThePlanEndsInTime(t *testing.T) {
	_, paid := planServer(t, planTestKey, func(_ http.ResponseWriter, r *http.Request, _ string, _ int) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	start := time.Now()
	out, err := Complete(context.Background(), "", "x", Options{Timeout: 100 * time.Millisecond})
	if err != nil || out != "paid" || *paid != 1 || time.Since(start) > 3*time.Second {
		t.Fatalf("%q, %v after %s", out, err, time.Since(start))
	}
}

func TestOwnCallsLeaveSlotsForTheHunts(t *testing.T) {
	var now, most atomic.Int32
	_, paid := planServer(t, planTestKey, func(w http.ResponseWriter, _ *http.Request, _ string, _ int) {
		n := now.Add(1)
		defer now.Add(-1)
		for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
		}
		time.Sleep(30 * time.Millisecond)
		_, _ = io.WriteString(w, pongBody)
	})
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if out, err := Complete(context.Background(), "", "x", Options{}); err != nil || out != "pong" {
				t.Errorf("%q, %v", out, err)
			}
		})
	}
	wg.Wait()
	if most.Load() > 4 || *paid != 0 || len(planSlots) != 0 {
		t.Fatalf("%d calls at once, %d to the fallback, %d places not given back", most.Load(), *paid, len(planSlots))
	}
	// No place in time: the next provider, and nothing is asked of the plan.
	for range 4 {
		planSlots <- struct{}{}
	}
	planWait = 30 * time.Millisecond
	if out, err := Complete(context.Background(), "", "x", Options{}); err != nil || out != "paid" {
		t.Fatalf("%q, %v", out, err)
	}
	t.Setenv(FallbackEnv, "")
	if _, err := Complete(context.Background(), "", "x", Options{}); err == nil || !strings.Contains(err.Error(), "busy with AutoAR's other calls") {
		t.Fatalf("error %v", err)
	}
}

// Another plan is asked at once. A key that pays from the balance comes last, and the calls
// after it are asked of the plan again.
func TestBusyPlanWithOtherKeys(t *testing.T) {
	oneBusy := func(w http.ResponseWriter, r *http.Request, key string, _ int) {
		if key == planTestKey {
			busyFor(1)(w, r, key, 0)
			return
		}
		_, _ = io.WriteString(w, pongBody)
	}
	asked, _ := planServer(t, planTestKey+",sk-pays,"+planTestKey2, oneBusy)
	planAgain = time.Hour // so a wait would end the test
	planWait = 2 * time.Hour
	if out, err := Complete(context.Background(), "", "x", Options{}); err != nil || out != "pong" || asked() != "one,two" {
		t.Fatalf("%q, %v", out, err)
	}
	asked, paid := planServer(t, planTestKey+",sk-pays", oneBusy)
	planWait = 0
	for range 2 {
		if out, err := Complete(context.Background(), "", "x", Options{}); err != nil || out != "pong" || *paid != 0 {
			t.Fatalf("%q, %v", out, err)
		}
	}
	if got := asked(); got != "one,pays,one,pays" {
		t.Fatalf("keys asked: %s", got)
	}
}

func TestCallerEndsTheWait(t *testing.T) {
	_, paid := planServer(t, planTestKey, busyFor(1<<30))
	planAgain = time.Hour
	planWait = 3 * time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := Complete(ctx, "", "x", Options{}); err == nil || *paid != 0 {
		t.Fatalf("%v, %d calls to the fallback", err, *paid)
	}
}

func TestAskAgainIn(t *testing.T) {
	const s = time.Second
	for _, c := range []struct {
		n           int
		said        time.Duration
		least, most time.Duration
	}{
		{0, 0, 3 * s, 4 * s}, {3, 0, 6 * s, 8 * s}, {1000, 0, 9 * s, 12 * s},
		{0, s, 3 * s, 4 * s}, {0, 20 * s, 20 * s, 26 * s}, {0, time.Hour, 30 * s, 38 * s},
	} {
		if got := AskAgainIn(3*s, c.n, c.said); got < c.least || got > c.most {
			t.Errorf("try %d, Retry-After %s: %s", c.n, c.said, got)
		}
	}
	for v, want := range map[string]time.Duration{"": 0, "x": 0, "-3": 0, "2.5": 2500 * time.Millisecond, "Mon, 02 Jan 2006 15:04:05 GMT": 0} {
		if got := RetryAfter(http.Header{"Retry-After": {v}}); got != want {
			t.Errorf("%q: %s", v, got)
		}
	}
}
