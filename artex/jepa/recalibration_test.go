package jepa

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestAdviseUsesCalibratedHoldThresholds(t *testing.T) {
	svc := newFakeService(t)
	rec := newRecorder(7)
	e := testEngine(t, ModeActive, svc.URL, newClock(), rec.hooks())
	ctx := context.Background()
	cases := []struct {
		name  string
		score Score
		hold  bool
		code  string
	}{
		// Utility > -0.5 but PNoop >= 0.95: the calibrated gate holds it.
		{"high utility high p_noop", Score{Shift: 5, Uncertainty: 0.1, PNoop: 0.96}, true, CodePredictedNoop},
		// Utility <= -0.5 but PNoop < 0.95: the old rule held it, the new one does not.
		{"low utility below p_noop threshold", Score{Shift: 0.01, Uncertainty: 0.2, PNoop: 0.94}, false, ""},
		{"block threshold", Score{Shift: 5, Uncertainty: 0.1, PBlock: 0.92, PNoop: 0.1}, true, CodePredictedBlock},
		{"block below threshold", Score{Shift: 5, Uncertainty: 0.1, PBlock: 0.89, PNoop: 0.1}, false, ""},
		{"uncertainty cap still applies", Score{Shift: 5, Uncertainty: 0.6, PNoop: 0.99}, false, ""},
	}
	for i, tc := range cases {
		svc.set(tc.score, 0)
		adv, ok := e.Advise(ctx, testCall("/calibrated/"+string(rune('a'+i))))
		if !ok || adv.Hold != tc.hold || adv.Code != tc.code {
			t.Fatalf("%s: ok=%v adv=%+v, want hold=%v code=%q", tc.name, ok, adv, tc.hold, tc.code)
		}
	}
}

func TestClientCountsFailuresAndTimeouts(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(200 * time.Millisecond):
		}
	}))
	defer srv.Close()
	defer close(release)
	c, err := newClient(srv.URL, testToken, 25*time.Millisecond, breakerPause)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	for range breakerFailureThreshold {
		if _, _, err := c.observe(context.Background(), []observeItem{{}}); err == nil {
			t.Fatal("stalled observe succeeded")
		}
	}
	failures, timeouts := c.stats()
	if failures != breakerFailureThreshold || timeouts != breakerFailureThreshold {
		t.Fatalf("after timeouts: failures=%d timeouts=%d, want %d each", failures, timeouts, breakerFailureThreshold)
	}
	if c.br.state(time.Now()) != "open" {
		t.Fatalf("breaker after %d timeouts = %s, want open", breakerFailureThreshold, c.br.state(time.Now()))
	}
	// The open breaker rejects without contacting the service; that is not a
	// further actual client failure.
	if _, _, err := c.observe(context.Background(), []observeItem{{}}); !errors.Is(err, errUnavailable) {
		t.Fatalf("open breaker error = %v, want errUnavailable", err)
	}
	failures2, timeouts2 := c.stats()
	if failures2 != failures || timeouts2 != timeouts {
		t.Fatalf("breaker rejection changed counters: %d,%d -> %d,%d", failures, timeouts, failures2, timeouts2)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer bad.Close()
	c2, err := newClient(bad.URL, testToken, time.Second, breakerPause)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.close()
	if _, _, err := c2.scoreBatch(context.Background(), []scoreItem{{}}); err == nil {
		t.Fatal("malformed answer was accepted")
	}
	if f, to := c2.stats(); f != 1 || to != 0 {
		t.Fatalf("decode failure counters = %d,%d, want 1,0", f, to)
	}
}

func TestEngineCountsObserveFailuresAndDroppedExchanges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	cfg := Config{Mode: ModeActive, URL: srv.URL, Token: testToken, Timeout: time.Second, TauSurprise: 1, TauUncertain: 0.5}
	e, err := newEngine(cfg, nil, Hooks{}, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	e.process([]Exchange{
		exchange("900-0001", 1, "/a", 200, bodyA),
		exchange("900-0002", 1, "/b", 200, bodyB),
	})
	s := e.Status(context.Background())
	if s.ObserveFailures != 1 || s.ObserveDropped != 2 {
		t.Fatalf("status observe counters = failures %d dropped %d, want 1 and 2", s.ObserveFailures, s.ObserveDropped)
	}
	if s.ClientFailures == 0 {
		t.Fatalf("client failures not reported: %+v", s)
	}
}

func TestEngineSeparatesBreakerSkipsFromObserveFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	cfg := Config{Mode: ModeActive, URL: srv.URL, Token: testToken, Timeout: time.Second, TauSurprise: 1, TauUncertain: 0.5}
	e, err := newEngine(cfg, nil, Hooks{}, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	ids := []string{"901-0001", "901-0002", "901-0003", "901-0004", "901-0005"}
	for _, id := range ids[:breakerFailureThreshold] {
		e.process([]Exchange{exchange(id, 1, "/fail/"+id, 200, bodyA)})
	}
	s := e.Status(context.Background())
	if s.ObserveFailures != breakerFailureThreshold || s.ObserveDropped != breakerFailureThreshold ||
		s.ObserveBreakerSkips != 0 || s.ObserveBreakerDropped != 0 || s.Service != "open" {
		t.Fatalf("after real failures: %+v", s)
	}
	if s.ClientFailures != breakerFailureThreshold {
		t.Fatalf("client failures = %d, want %d", s.ClientFailures, breakerFailureThreshold)
	}
	e.process([]Exchange{
		exchange(ids[3], 1, "/skipped/a", 200, bodyA),
		exchange(ids[4], 1, "/skipped/b", 200, bodyB),
	})
	s = e.Status(context.Background())
	if s.ObserveFailures != breakerFailureThreshold || s.ObserveDropped != breakerFailureThreshold ||
		s.ObserveBreakerSkips != 1 || s.ObserveBreakerDropped != 2 {
		t.Fatalf("after breaker skip: %+v", s)
	}
	if s.ClientFailures != breakerFailureThreshold {
		t.Fatalf("breaker skip changed client failures: %+v", s)
	}
}

func TestCancelledCallerNotCountedAsServiceFailure(t *testing.T) {
	started := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(started) })
		<-r.Context().Done()
	}))
	defer srv.Close()
	c, err := newClient(srv.URL, testToken, time.Second, breakerPause)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		cancel()
	}()
	if err := c.health(ctx); err == nil {
		t.Fatal("cancelled health call succeeded")
	}
	if failures, timeouts := c.stats(); failures != 0 || timeouts != 0 {
		t.Fatalf("cancelled caller counted as service failure: failures=%d timeouts=%d", failures, timeouts)
	}
	if state := c.br.state(time.Now()); state != "closed" {
		t.Fatalf("cancelled caller changed breaker state: %s", state)
	}
}
