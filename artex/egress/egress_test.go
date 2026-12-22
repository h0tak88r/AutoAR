package egress

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/intercept"
)

// open is a profile that does not limit, for the tests of one lever.
var open = Profile{Name: "test", RPS: 1000, Burst: 1000, MaxPerHost: 100, MaxGlobal: 100, CacheTTL: time.Minute, MaxRetries: 2, BaseDelay: 10 * time.Millisecond, MaxDelay: 2 * time.Second}

func task(id string) context.Context {
	return intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: id})
}

// server counts its hits and the peak of requests in flight; h, if set, answers.
type server struct {
	*httptest.Server
	hits, inflight, peak atomic.Int64
}

func newServer(t *testing.T, delay time.Duration, h func(n int64, w http.ResponseWriter, r *http.Request)) *server {
	s := &server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, cur := s.hits.Add(1), s.inflight.Add(1)
		for p := s.peak.Load(); cur > p && !s.peak.CompareAndSwap(p, cur); p = s.peak.Load() {
		}
		time.Sleep(delay)
		s.inflight.Add(-1)
		if h != nil {
			h(n, w, r)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(s.Close)
	return s
}

func do(t *testing.T, g *Governor, ctx context.Context, method, u string) (int, string) {
	req, _ := http.NewRequestWithContext(ctx, method, u, nil)
	resp, err := (&http.Client{Transport: g.Transport("test", nil)}).Do(req)
	if err != nil {
		t.Errorf("%s %s: %v", method, u, err)
		return 0, ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func parallel(n int, f func(i int)) {
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { f(i) })
	}
	wg.Wait()
}

func TestOffIsStrictPassthrough(t *testing.T) {
	g := New(Profile{Name: "off"})
	if g.Transport("test", http.DefaultTransport) != http.DefaultTransport {
		t.Fatal("off: Transport must return the base transport itself")
	}
	s := newServer(t, 50*time.Millisecond, nil)
	start := time.Now()
	parallel(20, func(int) { do(t, g, task("t1"), "GET", s.URL) })
	if d := time.Since(start); s.hits.Load() != 20 || s.peak.Load() < 10 || d > time.Second {
		t.Fatalf("off: hits %d, peak %d, %s; want 20 parallel hits, no delay", s.hits.Load(), s.peak.Load(), d)
	}
	var calls atomic.Int64
	u, _ := url.Parse(s.URL)
	for range 2 {
		_, _ = Do(g, task("t1"), u, func() (int, error) { calls.Add(1); return 0, nil })
	}
	if calls.Load() != 2 || len(g.report()) != 0 {
		t.Fatalf("off: Do calls = %d, report %v; want 2 calls, no counter", calls.Load(), g.report())
	}
}

// TestProfilesRespectRateBurstConcurrency sends burst+extra requests at once:
// the burst leaves at once, the rest at RPS, never more than MaxPerHost at a time.
func TestProfilesRespectRateBurstConcurrency(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra int
	}{{"quiet", 2}, {"balanced", 5}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := Profiles[tc.name]
			g := New(p)
			s := newServer(t, 20*time.Millisecond, nil)
			n := p.Burst + tc.extra
			start := time.Now()
			parallel(n, func(int) { do(t, g, context.Background(), "GET", s.URL) })
			d := time.Since(start)
			if rate := float64(tc.extra) / d.Seconds(); rate > p.RPS*1.1 || d > 5*time.Second {
				t.Errorf("%d requests in %s: %.1f req/s after the burst, want <= %.0f", n, d, rate, p.RPS)
			}
			if s.hits.Load() != int64(n) || s.peak.Load() > int64(p.MaxPerHost) {
				t.Errorf("hits %d, peak in flight %d; want %d, <= %d", s.hits.Load(), s.peak.Load(), n, p.MaxPerHost)
			}
		})
	}
}

func TestBackoff(t *testing.T) {
	g := New(open)
	s := newServer(t, 0, func(n int64, w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/once" && n == 1:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		case r.URL.Path == "/far":
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusTooManyRequests)
		case r.URL.Path == "/always":
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	start := time.Now()
	if code, _ := do(t, g, context.Background(), "GET", s.URL+"/once"); code != 200 || s.hits.Load() != 2 || time.Since(start) < 950*time.Millisecond {
		t.Fatalf("Retry-After 1: status %d, hits %d, %s", code, s.hits.Load(), time.Since(start))
	}
	if code, _ := do(t, g, context.Background(), "GET", s.URL+"/always"); code != 503 || s.hits.Load() != 5 {
		t.Fatalf("bounded: status %d, hits %d; want 503 after 1+2 more hits", code, s.hits.Load())
	}
	if code, _ := do(t, g, context.Background(), "POST", s.URL+"/always"); code != 503 || s.hits.Load() != 6 {
		t.Fatalf("POST: status %d, hits %d; want no retry", code, s.hits.Load())
	}
	if code, _ := do(t, g, context.Background(), "GET", s.URL+"/far"); code != 429 || s.hits.Load() != 7 {
		t.Fatalf("Retry-After beyond MaxDelay: status %d, hits %d; want no retry", code, s.hits.Load())
	}
	h := http.Header{"Retry-After": {time.Now().Add(2 * time.Second).UTC().Format(http.TimeFormat)}}
	if d, ok := g.backoff(h, 0); !ok || d <= 0 || d > 2*time.Second {
		t.Fatalf("HTTP-date Retry-After: %s, %v", d, ok)
	}
	// Digits that overflow before an invalid character are not a number.
	if d, ok := g.backoff(http.Header{"Retry-After": {"99999999999999999999abc"}}, 0); !ok || d != open.BaseDelay {
		t.Fatalf("malformed Retry-After: %s %v, want the base delay", d, ok)
	}
	// A huge second count used to wrap Duration and look like an immediate retry.
	if d, ok := g.backoff(http.Header{"Retry-After": {"9223372036854775807"}}, 0); ok || d != 0 {
		t.Fatalf("overflow Retry-After: %s %v, want refuse", d, ok)
	}
}

// A 429 whose Retry-After (in seconds) exceeds MaxDelay is not retried, but the
// host must still be paused, as it is for the HTTP-date form of the same value.
func TestRetryAfterBeyondMaxDelayStillPausesHost(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value func() string
	}{
		{"seconds", func() string { return "3600" }},
		{"seconds beyond int64", func() string { return "99999999999999999999" }},
		{"http-date", func() string { return time.Now().Add(time.Hour).UTC().Format(http.TimeFormat) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := New(open)
			s := newServer(t, 0, func(n int64, w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Retry-After", tc.value())
				w.WriteHeader(http.StatusTooManyRequests)
			})
			if code, _ := do(t, g, context.Background(), "GET", s.URL); code != 429 {
				t.Fatalf("status %d, want 429", code)
			}
			u, _ := url.Parse(s.URL)
			pause := time.Until(g.host(HostKey(u)).notBefore)
			if pause < open.MaxDelay/2 {
				t.Fatalf("Retry-After %s: host paused for %s, want about MaxDelay (%s)", tc.name, pause, open.MaxDelay)
			}
		})
	}
}

func TestRetryAfterPauseControls(t *testing.T) {
	t.Run("503 beyond MaxDelay pauses without retry", func(t *testing.T) {
		g := New(open)
		s := newServer(t, 0, func(n int64, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusServiceUnavailable)
		})
		if code, _ := do(t, g, context.Background(), "GET", s.URL); code != 503 || s.hits.Load() != 1 {
			t.Fatalf("status %d, hits %d; want 503 after one hit", code, s.hits.Load())
		}
		u, _ := url.Parse(s.URL)
		if pause := time.Until(g.host(HostKey(u)).notBefore); pause < open.MaxDelay/2 {
			t.Fatalf("host paused for %s, want about MaxDelay (%s)", pause, open.MaxDelay)
		}
	})

	t.Run("POST within MaxDelay pauses without retry", func(t *testing.T) {
		g := New(open)
		s := newServer(t, 0, func(n int64, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		})
		if code, _ := do(t, g, context.Background(), "POST", s.URL); code != 429 || s.hits.Load() != 1 {
			t.Fatalf("status %d, hits %d; want 429 after one hit", code, s.hits.Load())
		}
		u, _ := url.Parse(s.URL)
		if pause := time.Until(g.host(HostKey(u)).notBefore); pause < time.Second/2 || pause > 3*time.Second/2 {
			t.Fatalf("host paused for %s, want about 1s", pause)
		}
	})

	t.Run("GET Retry-After zero retries without pause", func(t *testing.T) {
		g := New(open)
		s := newServer(t, 0, func(n int64, w http.ResponseWriter, r *http.Request) {
			if n == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
			}
		})
		if code, _ := do(t, g, context.Background(), "GET", s.URL); code != 200 || s.hits.Load() != 2 {
			t.Fatalf("status %d, hits %d; want 200 after retry", code, s.hits.Load())
		}
		u, _ := url.Parse(s.URL)
		if pause := time.Until(g.host(HostKey(u)).notBefore); pause > 100*time.Millisecond {
			t.Fatalf("host paused for %s, want no pause", pause)
		}
	})
}

// A request that already waits for a global slot must respect a pause that
// another response records for its host in the meantime.
func TestAcquireRechecksPauseAfterGlobalSlot(t *testing.T) {
	setup := func(t *testing.T, ctx context.Context) (g *Governor, h *hostState, done chan error) {
		p := open
		p.MaxGlobal, p.RPS, p.Burst = 1, 0.001, 5
		g = New(p)
		releaseOther, err := g.acquire(context.Background(), "other")
		if err != nil {
			t.Fatal(err)
		}
		done = make(chan error, 1)
		go func() {
			release, err := g.acquire(ctx, "paused")
			if err == nil {
				release()
			}
			done <- err
		}()
		synctest.Wait() // the request now waits for the global slot
		h = g.host("paused")
		g.mu.Lock()
		h.notBefore = time.Now().Add(2 * time.Second)
		g.mu.Unlock()
		releaseOther()
		synctest.Wait()
		return g, h, done
	}

	t.Run("waits without the global slot", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			g, h, done := setup(t, context.Background())
			if n := len(g.global); n != 0 {
				t.Errorf("%d global slots held during the pause, want 0", n)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if d := time.Since(start); d < 2*time.Second {
				t.Errorf("sent after %s, want the 2s pause", d)
			}
			if h.tokens < 3.9 || h.tokens > 4.1 || h.sent != 1 {
				t.Errorf("tokens %.2f, sent %d; want one of 5 tokens used and one request", h.tokens, h.sent)
			}
		})
	})

	t.Run("honors cancellation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			g, h, done := setup(t, ctx)
			if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err = %v, want deadline exceeded", err)
			}
			if h.tokens < 4.9 {
				t.Errorf("tokens %.2f after the cancellation, want the token back", h.tokens)
			}
			if len(g.global) != 0 || len(h.slots) != 0 || h.sent != 0 {
				t.Errorf("global %d, host slots %d, sent %d; want all free and nothing sent", len(g.global), len(h.slots), h.sent)
			}
		})
	})
}

// A canceled request must not free capacity that a later request already
// counts on: with one token per second, B, C and D may not share a second.
func TestCanceledRequestKeepsLaterReservations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := open
		p.RPS, p.Burst = 1, 1
		g := New(p)
		start := time.Now()
		sent := make(chan time.Duration, 3)
		request := func(ctx context.Context) {
			go func() {
				if release, err := g.acquire(ctx, "h"); err == nil {
					sent <- time.Since(start)
					release()
				}
			}()
			synctest.Wait()
		}
		request(context.Background()) // A, at once
		ctxB, cancelB := context.WithCancel(context.Background())
		request(ctxB)                 // B, for 1s
		request(context.Background()) // C, for 2s
		time.Sleep(500 * time.Millisecond)
		cancelB()
		synctest.Wait()
		request(context.Background()) // D, for 3s
		for i, want := range []time.Duration{0, 2 * time.Second, 3 * time.Second} {
			if got := (<-sent).Round(time.Millisecond); got != want {
				t.Errorf("request %d sent at %s, want %s", i+1, got, want)
			}
		}
	})
}

// A pause moves the turns of the waiting requests, so they keep their pace after
// it instead of all being sent when it ends.
func TestPauseKeepsPaceOfWaitingRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := open
		p.RPS, p.Burst = 1, 1
		g := New(p)
		start := time.Now()
		sent := make(chan time.Duration, 4)
		request := func() {
			go func() {
				release, err := g.acquire(context.Background(), "h")
				if err != nil {
					t.Error(err)
					return
				}
				sent <- time.Since(start)
				release()
			}()
			synctest.Wait()
		}
		request() // A, at once
		request() // B, for 1s
		request() // C, for 2s
		time.Sleep(500 * time.Millisecond)
		g.pause(g.host("h"), 2*time.Second) // until 2.5s
		request()                           // D, during the pause, for 3s
		for i, want := range []time.Duration{0, 3 * time.Second, 4 * time.Second, 5 * time.Second} {
			if got := (<-sent).Round(time.Millisecond); got != want {
				t.Errorf("request %d sent at %s, want %s", i+1, got, want)
			}
		}
	})
}

// Requests that hold burst tokens still go together when the pause ends.
func TestPauseKeepsBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := open
		p.RPS, p.Burst = 1, 2
		g := New(p)
		start := time.Now()
		g.pause(g.host("h"), 2*time.Second)
		for range 2 {
			release, err := g.acquire(context.Background(), "h")
			if err != nil {
				t.Fatal(err)
			}
			release()
			if d := time.Since(start).Round(time.Millisecond); d != 2*time.Second {
				t.Errorf("sent at %s, want 2s", d)
			}
		}
	})
}

// endsAtGlobalSlot is a context that ends just before acquire waits for the
// global slot: the host slot and the pace wait before it still see it alive.
type endsAtGlobalSlot struct {
	context.Context
	dones, errs int
}

func (c *endsAtGlobalSlot) Done() <-chan struct{} {
	if c.dones++; c.dones == 1 {
		return nil
	}
	return c.Context.Done()
}

func (c *endsAtGlobalSlot) Err() error {
	if c.errs++; c.errs == 1 {
		return nil
	}
	return c.Context.Err()
}

// With the context ended and the global slot free, select picks at random:
// acquire must refuse either way and hold nothing.
func TestAcquireRefusesEndedContext(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for range 200 {
		g := New(open)
		_, err := g.acquire(&endsAtGlobalSlot{Context: ended}, "h")
		if h := g.host("h"); !errors.Is(err, context.Canceled) || len(g.global) != 0 || len(h.slots) != 0 {
			t.Fatalf("err = %v, %d global and %d host slots held; want canceled and none", err, len(g.global), len(h.slots))
		}
	}
}

func TestBotCheckpointStopsRetries(t *testing.T) {
	for _, code := range []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			for _, tc := range []struct {
				name, header, value, body, provider string
			}{
				{"vercel", "X-Vercel-Mitigated", "challenge", "checkpoint body", "vercel"},
				{"vercel deny", "X-Vercel-Mitigated", "deny", "checkpoint body", "vercel"},
				{"cloudflare", "Cf-Mitigated", "ChAlLeNgE", "checkpoint body", "cloudflare"},
				{"aws waf", "X-Amzn-Waf-Action", "CHALLENGE", "checkpoint body", "aws-waf"},
				{"vercel title", "", "", "<title>Vercel Security Checkpoint</title>", "vercel"},
				{"vercel script", "", "", `<script src="/.well-known/vercel/security/request-challenge"></script>`, "vercel"},
				{"ordinary error", "", "", "ordinary error body", ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, shared := range []bool{false, true} {
						name := "unshared"
						ctx := t.Context()
						if shared {
							name, ctx = "task", task("checkpoint")
						}
						t.Run(name, func(t *testing.T) {
							g := New(open)
							s := newServer(t, 0, func(_ int64, w http.ResponseWriter, _ *http.Request) {
								w.Header().Set("Retry-After", "0")
								if tc.header != "" {
									w.Header().Set(tc.header, tc.value)
								}
								w.WriteHeader(code)
								_, _ = io.WriteString(w, tc.body)
							})
							req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
							resp, err := (&http.Client{Transport: g.Transport("test", nil)}).Do(req)
							wantAttempts := int64(1)
							if tc.provider != "" {
								var checkpoint BotCheckpoint
								if resp != nil || !errors.As(err, &checkpoint) || checkpoint.Provider != tc.provider {
									t.Fatalf("response=%v error=%v; want %s checkpoint error", resp, err, tc.provider)
								}
								for _, hint := range []string{"non-retryable", "stop raw HTTP retries", "playwright-cli", "Playwright MCP"} {
									if !strings.Contains(err.Error(), hint) {
										t.Errorf("error %q missing guidance %q", err, hint)
									}
								}
							} else {
								if err != nil {
									t.Fatal(err)
								}
								got, readErr := io.ReadAll(resp.Body)
								resp.Body.Close()
								if resp.StatusCode != code || string(got) != tc.body || readErr != nil {
									t.Fatalf("ordinary response changed: status=%d body=%q error=%v", resp.StatusCode, got, readErr)
								}
								if code != http.StatusForbidden {
									wantAttempts += int64(open.MaxRetries)
								}
							}
							if s.hits.Load() != wantAttempts {
								t.Errorf("attempts=%d; want %d", s.hits.Load(), wantAttempts)
							}
							if snapshot := g.Snapshot(); len(snapshot) != 1 || snapshot[0].RPM != int(wantAttempts) || snapshot[0].Inflight != 0 {
								t.Errorf("snapshot=%+v; want %d sends and no occupied slots", snapshot, wantAttempts)
							}
							if h := g.host(HostKey(req.URL)); (tc.provider != "" || code == http.StatusForbidden) && !h.notBefore.IsZero() {
								t.Errorf("unexpected host backoff: %v", h.notBefore)
							}
						})
					}
				})
			}
		})
	}
}

func TestDedupeAndCache(t *testing.T) {
	p := open
	p.CacheTTL = 200 * time.Millisecond
	g := New(p)
	s := newServer(t, 50*time.Millisecond, nil)
	parallel(5, func(int) {
		if _, body := do(t, g, task("t1"), "GET", s.URL); body != "ok" {
			t.Errorf("body = %q", body)
		}
	})
	do(t, g, task("t1"), "GET", s.URL) // cached
	if s.hits.Load() != 1 {
		t.Fatalf("coalesced and cached GETs: hits %d, want 1", s.hits.Load())
	}
	do(t, g, task("t2"), "GET", s.URL)           // another task
	do(t, g, context.Background(), "GET", s.URL) // no task
	time.Sleep(250 * time.Millisecond)
	do(t, g, task("t1"), "GET", s.URL) // expired
	if s.hits.Load() != 4 {
		t.Fatalf("other task, no task, expired: hits %d, want 4", s.hits.Load())
	}
	methods := []string{"POST", "PUT", "PATCH", "DELETE"}
	parallel(8, func(i int) { do(t, g, task("t1"), methods[i/2], s.URL) })
	if s.hits.Load() != 12 {
		t.Fatalf("mutating methods: hits %d, want 12", s.hits.Load())
	}
	if r := g.report(); len(r) != 1 || !strings.Contains(r[0], "rpm=12 ") || !strings.Contains(r[0], "duplicates_avoided=5") {
		t.Fatalf("noise counter: %v", r)
	}
	// WebFetch path: Do paces, and neither coalesces nor caches.
	var calls atomic.Int64
	u, _ := url.Parse(s.URL)
	fn := func() (string, error) { calls.Add(1); time.Sleep(50 * time.Millisecond); return "r", nil }
	parallel(3, func(int) {
		if v, _ := Do(g, task("t1"), u, fn); v != "r" {
			t.Errorf("value = %q", v)
		}
	})
	_, _ = Do(g, task("t1"), u, fn)
	if calls.Load() != 4 {
		t.Fatalf("Do calls = %d, want 4", calls.Load())
	}
	// Two clients (namespaces) with the same task, URL and headers never share
	// a response; the same namespace again is a cache hit.
	for _, ns := range []string{"tool-a", "tool-b", "tool-a"} {
		req, _ := http.NewRequestWithContext(task("t9"), "GET", s.URL+"/ns", nil)
		if resp, err := (&http.Client{Transport: g.Transport(ns, nil)}).Do(req); err == nil {
			resp.Body.Close()
		}
	}
	if s.hits.Load() != 14 {
		t.Fatalf("namespaces: hits %d, want 14 (one per namespace, then a cache hit)", s.hits.Load())
	}
}

// A response too large to share reaches its caller in full and frees its
// slots: with one slot per host, three GETs in a row each complete.
func TestLargeResponseNotSharedReleasesSlots(t *testing.T) {
	p := open
	p.MaxPerHost = 1
	g := New(p)
	big := strings.Repeat("x", 3<<20)
	s := newServer(t, 0, func(_ int64, w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, big) })
	for i := range 3 {
		ctx, cancel := context.WithTimeout(task("t1"), 5*time.Second)
		if _, body := do(t, g, ctx, "GET", s.URL); len(body) != len(big) {
			t.Fatalf("GET %d: body %d bytes, want %d", i+1, len(body), len(big))
		}
		cancel()
	}
	if s.hits.Load() != 3 {
		t.Fatalf("hits %d, want 3", s.hits.Load())
	}
}

func TestJitterBounded(t *testing.T) {
	for name, want := range map[string]time.Duration{"quiet": 250 * time.Millisecond, "balanced": 40 * time.Millisecond, "aggressive": 5 * time.Millisecond} {
		g := New(Profiles[name])
		if b := g.jitterBound(); b != want {
			t.Fatalf("%s: bound %s, want %s", name, b, want)
		}
		var nonzero bool
		for range 1000 {
			d := g.jitter()
			if d < 0 || d > want {
				t.Fatalf("%s: jitter %s outside [0, %s]", name, d, want)
			}
			nonzero = nonzero || d > 0
		}
		if !nonzero {
			t.Fatalf("%s: jitter always 0", name)
		}
	}
}

func TestUserAgentAndEnv(t *testing.T) {
	var got atomic.Value
	s := newServer(t, 0, func(_ int64, _ http.ResponseWriter, r *http.Request) { got.Store(r.UserAgent()) })
	p := open
	do(t, New(p), context.Background(), "GET", s.URL)
	if ua := got.Load().(string); !strings.HasPrefix(ua, "Go-http-client/") {
		t.Fatalf("unset: User-Agent = %q, want the Go default", ua)
	}
	p.UserAgent = "engagement-ua"
	do(t, New(p), context.Background(), "GET", s.URL)
	if ua := got.Load().(string); ua != "engagement-ua" {
		t.Fatalf("set: User-Agent = %q", ua)
	}
	if p := ProfileFromEnv(); p.RPS != 0 || p.Name != "off" {
		t.Fatalf("default profile: %+v, want off", p)
	}
	t.Setenv("ARTEX_NOISE_PROFILE", "Balanced")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "x/1")
	if p := ProfileFromEnv(); p.Name != "balanced" || p.RPS != 5 || p.UserAgent != "x/1" {
		t.Fatalf("balanced from env: %+v", p)
	}
	t.Setenv("ARTEX_NOISE_PROFILE", "loud")
	if p := ProfileFromEnv(); p.RPS != 0 {
		t.Fatalf("unknown profile: %+v, want off", p)
	}
	for in, want := range map[string]string{"http://Example.COM:80/x": "example.com", "https://a.test:8443/": "a.test:8443"} {
		if u, _ := url.Parse(in); HostKey(u) != want {
			t.Errorf("HostKey(%s) = %q, want %q", in, HostKey(u), want)
		}
	}
}
