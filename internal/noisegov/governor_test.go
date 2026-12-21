package noisegov

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- test harness ---

// fakeClock is a manually-advanced clock shared between a governor's now() and
// its sleep() so that time only moves when the code under test "sleeps".
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(0, 0)} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// sleepLog records every requested delay and advances the fake clock by it, so
// the token bucket observes elapsed time without real waiting.
type sleepLog struct {
	clock *fakeClock
	mu    sync.Mutex
	durs  []time.Duration
}

func (s *sleepLog) sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.durs = append(s.durs, d)
	s.mu.Unlock()
	if d > 0 {
		s.clock.advance(d)
	}
	return nil
}

func (s *sleepLog) nonZero() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []time.Duration
	for _, d := range s.durs {
		if d > 0 {
			out = append(out, d)
		}
	}
	return out
}

// stubRT is a scripted base RoundTripper.
type stubRT struct {
	mu    sync.Mutex
	calls int
	fn    func(req *http.Request, call int) (*http.Response, error)
}

func (s *stubRT) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.calls++
	n := s.calls
	s.mu.Unlock()
	return s.fn(req, n)
}

func (s *stubRT) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func mkResp(status int, body string, headers ...string) *http.Response {
	h := http.Header{}
	for i := 0; i+1 < len(headers); i += 2 {
		h.Set(headers[i], headers[i+1])
	}
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func getReq(t *testing.T, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	return req
}

// doClose runs one request through the transport and fully drains+closes the
// body (which releases the in-flight slot).
func doClose(t *testing.T, rt http.RoundTripper, url string) *http.Response {
	t.Helper()
	resp, err := rt.RoundTrip(getReq(t, url))
	if err != nil {
		t.Fatalf("RoundTrip(%s): %v", url, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp
}

// --- tests ---

// TestRateLimitEnforcedAndBurst: the burst allowance is spent with zero wait,
// then the per-host RPS ceiling applies exactly.
func TestRateLimitEnforcedAndBurst(t *testing.T) {
	clock := newFakeClock()
	sl := &sleepLog{clock: clock}
	g := NewGovernor(Profile{
		Name: "t", RPS: 5, Burst: 5, MaxInFlight: 100, Jitter: 0,
	}, WithClock(clock.now), WithSleep(sl.sleep), WithJitterSource(func() float64 { return 0 }))
	rt := g.Wrap(&stubRT{fn: func(*http.Request, int) (*http.Response, error) {
		return mkResp(200, "ok"), nil
	}})

	for i := 0; i < 10; i++ {
		doClose(t, rt, "http://api.example.com/path")
	}

	// Each request issues exactly one throttle sleep (no retries). First five
	// are the burst (0ms); the rest pay 1/rps = 200ms each.
	sl.mu.Lock()
	durs := append([]time.Duration(nil), sl.durs...)
	sl.mu.Unlock()
	if len(durs) != 10 {
		t.Fatalf("want 10 throttle sleeps, got %d (%v)", len(durs), durs)
	}
	for i := 0; i < 5; i++ {
		if durs[i] != 0 {
			t.Errorf("burst request %d should not wait, waited %v", i, durs[i])
		}
	}
	for i := 5; i < 10; i++ {
		if durs[i] != 200*time.Millisecond {
			t.Errorf("throttled request %d: want 200ms, got %v", i, durs[i])
		}
	}
}

// TestPerHostIsolation: throttling on one host does not delay another.
func TestPerHostIsolation(t *testing.T) {
	clock := newFakeClock()
	sl := &sleepLog{clock: clock}
	g := NewGovernor(Profile{Name: "t", RPS: 2, Burst: 2, MaxInFlight: 10},
		WithClock(clock.now), WithSleep(sl.sleep), WithJitterSource(func() float64 { return 0 }))
	rt := g.Wrap(&stubRT{fn: func(*http.Request, int) (*http.Response, error) { return mkResp(200, "ok"), nil }})

	// Two different hosts, two requests each: all within each host's burst, so
	// nothing waits.
	for _, h := range []string{"http://a.example/", "http://b.example/"} {
		doClose(t, rt, h)
		doClose(t, rt, h)
	}
	if nz := sl.nonZero(); len(nz) != 0 {
		t.Fatalf("expected no throttling across two hosts within burst, got %v", nz)
	}
	g.mu.Lock()
	n := len(g.hosts)
	g.mu.Unlock()
	if n != 2 {
		t.Fatalf("want 2 per-host limiters, got %d", n)
	}
}

// TestInFlightCap: no more than MaxInFlight requests to one host run at once.
func TestInFlightCap(t *testing.T) {
	const limit = 2
	var cur, peak int64
	gate := make(chan struct{})

	g := NewGovernor(Profile{Name: "t", RPS: 1000, Burst: 1000, MaxInFlight: limit, Jitter: 0},
		WithJitterSource(func() float64 { return 0 })) // real clock/sleep; RPS huge → ~0 wait
	rt := g.Wrap(&stubRT{fn: func(*http.Request, int) (*http.Response, error) {
		n := atomic.AddInt64(&cur, 1)
		for {
			m := atomic.LoadInt64(&peak)
			if n <= m || atomic.CompareAndSwapInt64(&peak, m, n) {
				break
			}
		}
		<-gate // hold the slot until the test releases
		atomic.AddInt64(&cur, -1)
		return mkResp(200, "ok"), nil
	}})

	const workers = 6
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			doClose(t, rt, "http://target.example/")
		}()
	}

	// Let goroutines settle: cap of them should be parked in the RT, the rest
	// blocked acquiring an in-flight slot.
	time.Sleep(100 * time.Millisecond)
	if got := atomic.LoadInt64(&cur); got != limit {
		t.Errorf("concurrent in-flight = %d, want %d", got, limit)
	}
	close(gate)
	wg.Wait()

	if got := atomic.LoadInt64(&peak); got != limit {
		t.Errorf("max observed concurrency = %d, want %d", got, limit)
	}
}

// TestBackoffHonorsRetryAfter: a 429 with Retry-After is retried after at least
// that delay, and the eventual success is returned.
func TestBackoffHonorsRetryAfter(t *testing.T) {
	clock := newFakeClock()
	sl := &sleepLog{clock: clock}
	g := NewGovernor(Profile{
		Name: "t", RPS: 1000, Burst: 1000, Jitter: 0,
		MaxRetries: 3, BaseBackoff: time.Second, MaxBackoff: 30 * time.Second,
	}, WithClock(clock.now), WithSleep(sl.sleep), WithJitterSource(func() float64 { return 0 }))
	rt := g.Wrap(&stubRT{fn: func(_ *http.Request, call int) (*http.Response, error) {
		if call == 1 {
			return mkResp(429, "slow down", "Retry-After", "2"), nil
		}
		return mkResp(200, "ok"), nil
	}})

	resp := doClose(t, rt, "http://target.example/")
	if resp.StatusCode != 200 {
		t.Fatalf("want final 200, got %d", resp.StatusCode)
	}
	if nz := sl.nonZero(); len(nz) != 1 || nz[0] != 2*time.Second {
		t.Fatalf("want a single 2s Retry-After backoff, got %v", nz)
	}
}

// TestBackoffExponentialOn503: absent Retry-After, backoff grows exponentially.
func TestBackoffExponentialOn503(t *testing.T) {
	clock := newFakeClock()
	sl := &sleepLog{clock: clock}
	g := NewGovernor(Profile{
		Name: "t", RPS: 1000, Burst: 1000, Jitter: 0,
		MaxRetries: 5, BaseBackoff: time.Second, MaxBackoff: 30 * time.Second,
	}, WithClock(clock.now), WithSleep(sl.sleep), WithJitterSource(func() float64 { return 0 }))
	rt := g.Wrap(&stubRT{fn: func(_ *http.Request, call int) (*http.Response, error) {
		if call <= 2 {
			return mkResp(503, "unavailable"), nil
		}
		return mkResp(200, "ok"), nil
	}})

	resp := doClose(t, rt, "http://target.example/")
	if resp.StatusCode != 200 {
		t.Fatalf("want final 200, got %d", resp.StatusCode)
	}
	nz := sl.nonZero()
	if len(nz) != 2 || nz[0] != time.Second || nz[1] != 2*time.Second {
		t.Fatalf("want exponential backoff [1s 2s], got %v", nz)
	}
}

// TestRetriesExhaustedReturnsLastResponse: after MaxRetries, the final 429 is
// handed back rather than looping forever.
func TestRetriesExhaustedReturnsLastResponse(t *testing.T) {
	clock := newFakeClock()
	sl := &sleepLog{clock: clock}
	g := NewGovernor(Profile{
		Name: "t", RPS: 1000, Burst: 1000, Jitter: 0,
		MaxRetries: 2, BaseBackoff: time.Second, MaxBackoff: 30 * time.Second,
	}, WithClock(clock.now), WithSleep(sl.sleep), WithJitterSource(func() float64 { return 0 }))
	base := &stubRT{fn: func(*http.Request, int) (*http.Response, error) { return mkResp(429, "no"), nil }}
	rt := g.Wrap(base)

	resp := doClose(t, rt, "http://target.example/")
	if resp.StatusCode != 429 {
		t.Fatalf("want 429 after exhausting retries, got %d", resp.StatusCode)
	}
	if base.count() != 3 { // 1 initial + 2 retries
		t.Fatalf("want 3 attempts, got %d", base.count())
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Unix(1000, 0)
	cases := []struct {
		in   string
		want time.Duration
	}{
		{"", 0},
		{"0", 0},
		{"5", 5 * time.Second},
		{"-3", 0},
		{"not-a-number", 0},
		{"99999", maxRetryAfter}, // capped
	}
	for _, c := range cases {
		if got := parseRetryAfter(c.in, now); got != c.want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", c.in, got, c.want)
		}
	}
	// HTTP-date form, 10s in the future.
	future := now.Add(10 * time.Second).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(future, now); got < 9*time.Second || got > 10*time.Second {
		t.Errorf("parseRetryAfter(date) = %v, want ~10s", got)
	}
}

// TestCacheHitAndExpiry: within TTL an identical GET is served from cache; after
// TTL it is refetched.
func TestCacheHitAndExpiry(t *testing.T) {
	clock := newFakeClock()
	sl := &sleepLog{clock: clock}
	g := NewGovernor(Profile{
		Name: "t", RPS: 1000, Burst: 1000, Jitter: 0, CacheTTL: time.Second,
	}, WithClock(clock.now), WithSleep(sl.sleep), WithJitterSource(func() float64 { return 0 }))
	base := &stubRT{fn: func(*http.Request, int) (*http.Response, error) { return mkResp(200, "payload"), nil }}
	rt := g.Wrap(base)

	for i := 0; i < 3; i++ {
		resp := doClose(t, rt, "http://target.example/data")
		if resp.StatusCode != 200 {
			t.Fatalf("want 200, got %d", resp.StatusCode)
		}
	}
	if base.count() != 1 {
		t.Fatalf("within TTL: want 1 upstream call, got %d", base.count())
	}

	// Move past the TTL → the next GET must hit upstream again.
	clock.advance(2 * time.Second)
	doClose(t, rt, "http://target.example/data")
	if base.count() != 2 {
		t.Fatalf("after TTL: want 2 upstream calls, got %d", base.count())
	}

	// A different URL is a separate cache key.
	doClose(t, rt, "http://target.example/other")
	if base.count() != 3 {
		t.Fatalf("distinct URL: want 3 upstream calls, got %d", base.count())
	}
}

// TestCacheDedupConcurrent: many identical concurrent GETs collapse into one
// upstream request.
func TestCacheDedupConcurrent(t *testing.T) {
	g := NewGovernor(Profile{
		Name: "t", RPS: 1000, Burst: 1000, Jitter: 0, CacheTTL: time.Minute,
	}, WithJitterSource(func() float64 { return 0 })) // real clock/sleep
	base := &stubRT{fn: func(*http.Request, int) (*http.Response, error) {
		time.Sleep(20 * time.Millisecond) // widen the in-flight window
		return mkResp(200, "shared"), nil
	}}
	rt := g.Wrap(base)

	const n = 8
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := doClose(t, rt, "http://target.example/dedup")
			if resp.StatusCode != 200 {
				t.Errorf("want 200, got %d", resp.StatusCode)
			}
		}()
	}
	wg.Wait()
	if base.count() != 1 {
		t.Fatalf("dedup: want 1 upstream call for %d identical GETs, got %d", n, base.count())
	}
}

// TestCacheNotStoredFor5xx: server errors are never cached (we want to retry,
// not memoise them).
func TestCacheNotStoredFor5xx(t *testing.T) {
	g := NewGovernor(Profile{
		Name: "t", RPS: 1000, Burst: 1000, Jitter: 0, CacheTTL: time.Minute,
		MaxRetries: 0,
	}, WithJitterSource(func() float64 { return 0 }))
	base := &stubRT{fn: func(*http.Request, int) (*http.Response, error) { return mkResp(500, "boom"), nil }}
	rt := g.Wrap(base)

	doClose(t, rt, "http://target.example/err")
	doClose(t, rt, "http://target.example/err")
	if base.count() != 2 {
		t.Fatalf("5xx must not be cached: want 2 calls, got %d", base.count())
	}
}

// TestLoopbackSkippedByDefault: local hosts bypass the governor entirely, so
// local dev and tests are never throttled and no per-host state is created.
func TestLoopbackSkippedByDefault(t *testing.T) {
	g := NewGovernor(ProfileBalanced)
	rt := g.Wrap(&stubRT{fn: func(*http.Request, int) (*http.Response, error) { return mkResp(200, "ok"), nil }})

	for _, u := range []string{
		"http://127.0.0.1:8080/x",
		"http://localhost/x",
		"http://app.localhost/x",
		"http://10.0.0.5/x",
		"http://[::1]/x",
	} {
		doClose(t, rt, u)
	}
	g.mu.Lock()
	n := len(g.hosts)
	g.mu.Unlock()
	if n != 0 {
		t.Fatalf("loopback/private hosts must not be governed, but %d limiters were created", n)
	}

	// A public host IS governed.
	doClose(t, rt, "http://public.example/x")
	g.mu.Lock()
	n = len(g.hosts)
	g.mu.Unlock()
	if n != 1 {
		t.Fatalf("public host should create one limiter, got %d", n)
	}
}

// TestDisabledIsPassthrough: a disabled governor throttles nothing.
func TestDisabledIsPassthrough(t *testing.T) {
	g := NewGovernor(ProfileQuiet, Disabled())
	base := &stubRT{fn: func(*http.Request, int) (*http.Response, error) { return mkResp(200, "ok"), nil }}
	rt := g.Wrap(base)

	for i := 0; i < 20; i++ {
		doClose(t, rt, "http://target.example/x")
	}
	g.mu.Lock()
	n := len(g.hosts)
	g.mu.Unlock()
	if n != 0 {
		t.Fatalf("disabled governor must not create limiters, got %d", n)
	}
	if base.count() != 20 {
		t.Fatalf("want 20 passthrough calls, got %d", base.count())
	}
}

// TestInFlightSlotReleasedOnBodyClose: the slot is freed once the body is
// closed, so a second sequential request reuses it (no deadlock at cap 1).
func TestInFlightSlotReleasedOnBodyClose(t *testing.T) {
	g := NewGovernor(Profile{Name: "t", RPS: 1000, Burst: 1000, MaxInFlight: 1, Jitter: 0},
		WithJitterSource(func() float64 { return 0 }))
	rt := g.Wrap(&stubRT{fn: func(*http.Request, int) (*http.Response, error) { return mkResp(200, "ok"), nil }})

	done := make(chan struct{})
	go func() {
		for i := 0; i < 5; i++ {
			doClose(t, rt, "http://target.example/x") // each closes its body
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sequential requests deadlocked at in-flight cap 1 (slot not released on body close)")
	}
}

// TestContextCancelDuringThrottle: a cancelled request does not block forever.
func TestContextCancelDuringThrottle(t *testing.T) {
	g := NewGovernor(Profile{Name: "t", RPS: 0.0001, Burst: 1, MaxInFlight: 1, Jitter: 0}) // real sleep
	rt := g.Wrap(&stubRT{fn: func(*http.Request, int) (*http.Response, error) { return mkResp(200, "ok"), nil }})

	// Burn the single burst token so the next request must wait a long time.
	doClose(t, rt, "http://slow.example/x")

	ctx, cancel := context.WithCancel(context.Background())
	req := getReq(t, "http://slow.example/x").WithContext(ctx)
	errCh := make(chan error, 1)
	go func() {
		_, err := rt.RoundTrip(req)
		errCh <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("want context cancellation error, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RoundTrip did not honour context cancellation")
	}
}
