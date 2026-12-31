package llmpool

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type stubRetryAfterErr struct {
	msg string
	d   time.Duration
}

func (e stubRetryAfterErr) Error() string             { return e.msg }
func (e stubRetryAfterErr) RetryAfter() time.Duration { return e.d }

func TestRateLimitClassification(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantRL   bool
		wantHard bool
	}{
		{"nil", nil, false, false},
		{"429 concurrent requests", errors.New("openai: status 429: Too many concurrent requests"), true, false},
		{"429 rate limit exceeded", errors.New("openai: status 429: rate_limit_exceeded"), true, false},
		{"HTTP/1.1 429", errors.New("gateway: HTTP/1.1 429 Too Many Requests"), true, false},
		{"429 rpm quota metric", errors.New("HTTP status 429: quota exceeded for quota metric GenerateRequestsPerMinute"), true, false},
		{"429 slash requests/minute quota", errors.New("HTTP status 429: quota exceeded: 60 requests/minute"), true, false},
		{"429 slash tokens/second quota", errors.New("HTTP status 429: quota exceeded: 40000 tokens/second"), true, false},
		{"529 overloaded", errors.New("anthropic: status 529: overloaded_error"), true, false},
		{"in-stream overloaded_error", errors.New("anthropic: overloaded_error"), true, false},
		{"in-stream concurrent requests", errors.New("provider: too many concurrent requests"), true, false},
		{"503 concurrent requests", errors.New("gateway: status 503: too many concurrent requests"), true, false},
		{"429 insufficient_quota is hard", errors.New(`openai: status 429: {"error":{"code":"insufficient_quota","message":"You exceeded your current quota"}}`), false, true},
		{"429 insufficient_quota with rate_limit_error type is hard", errors.New(`openai: status 429: {"error":{"code":"insufficient_quota","type":"rate_limit_error"}}`), false, true},
		{"429 credit balance is hard", errors.New("openai: status 429: credit balance is too low"), false, true},
		{"429 out of credit is hard", errors.New("openai: status 429: out of credit"), false, true},
		{"402 payment required is hard", errors.New("openai: status 402: Payment Required"), false, true},
		{"401 bad key is hard", errors.New("openai: status 401: invalid api key"), false, true},
		{"400 credit balance is hard", errors.New("gateway: status 400: credit balance is too low"), false, true},
		{"500 outage", errors.New("openai: status 500: internal server error"), false, false},
		{"500 quoting rate limit text", errors.New("openai: status 500: failed to handle rate limit check"), false, false},
		{"503 outage", errors.New("openai: status 503: service unavailable"), false, false},
		{"408 timeout", errors.New("openai: status 408: request timeout"), false, false},
		{"network reset", errors.New("dial tcp: connection reset by peer"), false, false},
		{"plain Overloaded preserves soft fail", errors.New("anthropic: Overloaded"), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRateLimitFailure(tc.err); got != tc.wantRL {
				t.Errorf("isRateLimitFailure(%v) = %v, want %v", tc.err, got, tc.wantRL)
			}
			if got := isHardFailure(tc.err); got != tc.wantHard {
				t.Errorf("isHardFailure(%v) = %v, want %v", tc.err, got, tc.wantHard)
			}
		})
	}
}

func TestParseRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		future := time.Now().UTC().Add(42 * time.Second).Format(http.TimeFormat)
		cases := []struct {
			name string
			err  error
			want time.Duration
		}{
			{"nil", nil, 0},
			{"absent", errors.New("openai: status 429: Too many concurrent requests"), 0},
			{"typed error", stubRetryAfterErr{msg: "status 429", d: 25 * time.Second}, 25 * time.Second},
			{"typed error clamped", stubRetryAfterErr{msg: "status 429", d: 10 * time.Minute}, maxRateLimitCooldown},
			{"typed error negative", stubRetryAfterErr{msg: "status 429", d: -5 * time.Second}, 0},
			{"header seconds", errors.New("openai: status 429: Retry-After: 30"), 30 * time.Second},
			{"json seconds", errors.New(`openai: status 429: {"retry_after": 12.5}`), 12500 * time.Millisecond},
			{"json ms", errors.New(`openai: status 429: {"retry_after_ms": 1500}`), 1500 * time.Millisecond},
			{"prose try again seconds", errors.New("openai: status 429: Please try again in 20s."), 20 * time.Second},
			{"prose try again ms", errors.New("openai: status 429: Please try again in 500ms."), 500 * time.Millisecond},
			{"http date", fmt.Errorf("openai: status 429: Retry-After: %s", future), 42 * time.Second},
			{"clamped huge value", errors.New("openai: status 429: Retry-After: 999999999999999"), maxRateLimitCooldown},
			{"zero value", errors.New("openai: status 429: Retry-After: 0"), 0},
		}
		for _, tc := range cases {
			got := parseRetryAfter(tc.err)
			if tc.name == "http date" {
				if got < 41*time.Second || got > 42*time.Second {
					t.Errorf("%s: parseRetryAfter(%v) = %v, want ~42s", tc.name, tc.err, got)
				}
				continue
			}
			if got != tc.want {
				t.Errorf("%s: parseRetryAfter(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
			}
		}
	})
}

func TestRateLimitBurstDoesNotTripBreakerAndUsesShortLadder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		reg := NewRegistry(nil, nil)
		rlErr := errors.New("openai: status 429: Too many concurrent requests")

		// A burst of 9 concurrent 429s must not trip the breaker or touch Fails.
		var wg sync.WaitGroup
		for range rateLimitTripAfter - 1 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if tripped, _ := reg.RecordCall(ctx, 1, false, false, rlErr); tripped {
					t.Error("burst of <10 429s tripped the breaker")
				}
			}()
		}
		wg.Wait()

		st := reg.Get(1)
		if st.Open() || st.Trips != 0 || st.Fails != 0 || st.RateLimitFails != rateLimitTripAfter-1 {
			t.Fatalf("after %d 429s: state = %+v, want closed with Fails=0 RateLimitFails=%d",
				rateLimitTripAfter-1, st, rateLimitTripAfter-1)
		}

		// One success clears the rate-limit burst cleanly.
		reg.RecordCall(ctx, 1, false, false, nil)
		if st := reg.Get(1); st.RateLimitFails != 0 || st.Fails != 0 || st.Trips != 0 {
			t.Fatalf("after Pass: state = %+v, want clean", st)
		}

		// Sustained 429 bursts (10 consecutive without a single success) open the
		// short bounded ladder: 15s -> 30s -> 60s -> 60s (never 30m).
		for rung, wantCooldown := range []time.Duration{
			15 * time.Second,
			30 * time.Second,
			60 * time.Second,
			60 * time.Second,
		} {
			for i := 1; i < rateLimitTripAfter; i++ {
				if tripped, _ := reg.RecordCall(ctx, 1, true, false, rlErr); tripped {
					t.Fatalf("rung %d: tripped early on hit #%d", rung+1, i)
				}
			}
			tripped, _ := reg.RecordCall(ctx, 1, true, false, rlErr)
			if !tripped {
				t.Fatalf("rung %d: expected trip on hit #%d", rung+1, rateLimitTripAfter)
			}
			if got := reg.Get(1); got.Trips != rung+1 || got.RateLimitFails != 0 || got.Fails != 0 {
				t.Fatalf("rung %d: state = %+v, want Trips=%d and zeroed counters", rung+1, got, rung+1)
			}
			// Late in-flight 429s while already open must not climb the ladder.
			for range rateLimitTripAfter {
				if late, _ := reg.RecordCall(ctx, 1, true, false, rlErr); late {
					t.Fatalf("rung %d: late 429 while open reported a new trip", rung+1)
				}
			}
			checkCooldown(t, reg, wantCooldown)
		}

		// A single success resets Trips back to 0.
		reg.RecordCall(ctx, 1, false, false, nil)
		if st := reg.Get(1); st.Trips != 0 || st.RateLimitFails != 0 || st.Fails != 0 || st.Open() {
			t.Fatalf("after recovery Pass: state = %+v, want clean", st)
		}
	})
}

func TestRateLimitRetryAfterAndPolicyOverrides(t *testing.T) {
	t.Run("retry-after raises cooldown and clamps at 2m", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := context.Background()
			reg := NewRegistry(nil, nil)
			err45 := errors.New("openai: status 429: Too many concurrent requests; Retry-After: 45")
			for range rateLimitTripAfter {
				reg.RecordCall(ctx, 1, false, false, err45)
			}
			checkCooldown(t, reg, 45*time.Second)

			errHuge := errors.New("openai: status 429: Too many concurrent requests; Retry-After: 900")
			for range rateLimitTripAfter {
				reg.RecordCall(ctx, 1, false, false, errHuge)
			}
			checkCooldown(t, reg, maxRateLimitCooldown)
		})
	})

	t.Run("SetPolicy negative disables rate-limit tripping while hard still trips", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := context.Background()
			reg := NewRegistry(nil, nil)
			reg.SetPolicy(-1, 0)
			rlErr := errors.New("openai: status 429: Too many concurrent requests")
			for range rateLimitTripAfter * 2 {
				if tripped, _ := reg.RecordCall(ctx, 1, false, false, rlErr); tripped {
					t.Fatal("negative softTrip policy must disable rate-limit tripping")
				}
			}
			if reg.IsOpen(1) {
				t.Fatal("breaker must remain closed when soft tripping is disabled")
			}
			if tripped, _ := reg.RecordCall(ctx, 1, false, false, errors.New("openai: status 402: no credit")); !tripped {
				t.Fatal("hard failure must still trip immediately")
			}
		})
	})

	t.Run("SetPolicy positive threshold is honored for rate limits", func(t *testing.T) {
		for _, threshold := range []int{4, 15} {
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				reg := NewRegistry(nil, nil)
				reg.SetPolicy(threshold, 0)
				rlErr := errors.New("openai: status 429: Too many concurrent requests")
				for i := 1; i < threshold; i++ {
					if tripped, _ := reg.RecordCall(ctx, 1, false, false, rlErr); tripped {
						t.Fatalf("threshold %d: tripped early on hit #%d", threshold, i)
					}
				}
				if tripped, _ := reg.RecordCall(ctx, 1, false, false, rlErr); !tripped {
					t.Fatalf("threshold %d: expected trip on hit #%d", threshold, threshold)
				}
				checkCooldown(t, reg, 15*time.Second)
			})
		}
	})

	t.Run("SetPolicy explicit cooldown overrides rate-limit ladder", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := context.Background()
			reg := NewRegistry(nil, nil)
			reg.SetPolicy(0, 90*time.Second)
			rlErr := errors.New("openai: status 429: Too many concurrent requests")
			for range rateLimitTripAfter {
				reg.RecordCall(ctx, 1, false, false, rlErr)
			}
			checkCooldown(t, reg, 90*time.Second)
		})
	})
}

func TestHardFailuresAnd5xxKeepExistingThresholds(t *testing.T) {
	ctx := context.Background()

	for _, hardErr := range []error{
		errors.New("openai: status 402: Payment Required"),
		errors.New("openai: status 401: invalid api key"),
		errors.New(`openai: status 429: {"error":{"code":"insufficient_quota"}}`),
		errors.New(`openai: status 429: {"error":{"code":"insufficient_quota","type":"rate_limit_error"}}`),
		errors.New("openai: status 429: out of credit"),
	} {
		reg := NewRegistry(nil, nil)
		tripped, _ := reg.RecordCall(ctx, 1, false, false, hardErr)
		if !tripped || !reg.IsOpen(1) {
			t.Fatalf("hard error %v did not trip immediately: state=%+v", hardErr, reg.Get(1))
		}
	}

	synctest.Test(t, func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		outage := errors.New("openai: status 500: down")
		for i := 1; i < softTripAfter; i++ {
			if tripped, _ := reg.RecordCall(ctx, 1, false, false, outage); tripped {
				t.Fatalf("500 tripped early on hit #%d", i)
			}
		}
		if tripped, _ := reg.RecordCall(ctx, 1, false, false, outage); !tripped {
			t.Fatalf("500 did not trip on hit #%d", softTripAfter)
		}
		checkCooldown(t, reg, time.Minute)
	})
}

func TestPoolSingleMemberRateLimitRetry(t *testing.T) {
	rlErr := errors.New("openai: status 429: Too many concurrent requests")

	for _, mode := range []string{"stream", "complete"} {
		t.Run(mode+" succeeds on retry", func(t *testing.T) {
			a := &fakeProv{
				name: "a",
				events: [][]llm.StreamEvent{
					nil,
					{{Type: llm.SETextDelta, Text: "recovered"}},
				},
				errs: []error{rlErr, nil},
			}
			reg := NewRegistry(nil, nil)
			p := New([]*Member{member(1, "a", RankActive, a)}, reg)
			var sleeps []time.Duration
			p.sleep = func(_ context.Context, d time.Duration) error {
				sleeps = append(sleeps, d)
				return nil
			}

			var got string
			var err error
			if mode == "stream" {
				got, err = drain(p.Stream(context.Background(), llm.CompletionRequest{}))
			} else {
				var msg llm.Message
				msg, _, _, err = p.Complete(context.Background(), llm.CompletionRequest{})
				got = msg.Text()
			}
			if err != nil || got != "recovered" {
				t.Fatalf("got %q, %v; want recovered, nil", got, err)
			}
			if a.calls != 2 || len(sleeps) != 1 {
				t.Fatalf("calls=%d sleeps=%v, want 2 calls and 1 backoff sleep", a.calls, sleeps)
			}
			if sleeps[0] < rateLimitRetryBaseDelay || sleeps[0] >= rateLimitRetryBaseDelay+rateLimitRetryJitterSpan {
				t.Fatalf("sleep=%v, want within [%v, %v)", sleeps[0], rateLimitRetryBaseDelay, rateLimitRetryBaseDelay+rateLimitRetryJitterSpan)
			}
			if st := reg.Get(1); st.RateLimitFails != 0 || st.Fails != 0 || st.Open() {
				t.Fatalf("state=%+v after recovery, want clean", st)
			}
		})

		t.Run(mode+" respects ctx cancellation during backoff", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := &fakeProv{name: "a", errs: []error{rlErr}}
				reg := NewRegistry(nil, nil)
				p := New([]*Member{member(1, "a", RankActive, a)}, reg)

				ctx, cancel := context.WithCancel(t.Context())
				inSleep := make(chan struct{})
				p.sleep = func(c context.Context, d time.Duration) error {
					close(inSleep)
					return defaultSleepCtx(c, d)
				}

				done := make(chan error, 1)
				go func() {
					if mode == "stream" {
						_, err := drain(p.Stream(ctx, llm.CompletionRequest{}))
						done <- err
					} else {
						_, _, _, err := p.Complete(ctx, llm.CompletionRequest{})
						done <- err
					}
				}()
				<-inSleep
				cancel()
				synctest.Wait()
				err := <-done
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("err = %v, want context.Canceled", err)
				}
				if a.calls != 1 {
					t.Fatalf("calls = %d, want 1 (must not retry after cancel)", a.calls)
				}
				if st := reg.Get(1); st.RateLimitFails != 0 || st.Fails != 0 || st.Trips != 0 {
					t.Fatalf("state = %+v after cancel, want untouched", st)
				}
			})
		})

		t.Run(mode+" does not retry hard 429 quota exhaustion", func(t *testing.T) {
			quotaErr := errors.New(`openai: status 429: {"error":{"code":"insufficient_quota"}}`)
			a := &fakeProv{name: "a", errs: []error{quotaErr}}
			reg := NewRegistry(nil, nil)
			p := New([]*Member{member(1, "a", RankActive, a)}, reg)
			sleeps := 0
			p.sleep = func(_ context.Context, _ time.Duration) error {
				sleeps++
				return nil
			}
			var err error
			if mode == "stream" {
				_, err = drain(p.Stream(context.Background(), llm.CompletionRequest{}))
			} else {
				_, _, _, err = p.Complete(context.Background(), llm.CompletionRequest{})
			}
			if !errors.Is(err, ErrExhausted) {
				t.Fatalf("err = %v, want ErrExhausted", err)
			}
			if a.calls != 1 || sleeps != 0 || !reg.IsOpen(1) {
				t.Fatalf("calls=%d sleeps=%d open=%v, want 1 call, 0 sleeps, open breaker", a.calls, sleeps, reg.IsOpen(1))
			}
		})

		t.Run(mode+" bounds retries when 429 persists", func(t *testing.T) {
			a := &fakeProv{name: "a", errs: []error{rlErr}}
			reg := NewRegistry(nil, nil)
			p := New([]*Member{member(1, "a", RankActive, a)}, reg)
			sleeps := 0
			p.sleep = func(_ context.Context, _ time.Duration) error {
				sleeps++
				return nil
			}
			var err error
			if mode == "stream" {
				_, err = drain(p.Stream(context.Background(), llm.CompletionRequest{}))
			} else {
				_, _, _, err = p.Complete(context.Background(), llm.CompletionRequest{})
			}
			if !errors.Is(err, ErrExhausted) {
				t.Fatalf("err = %v, want ErrExhausted", err)
			}
			if a.calls != 2 || sleeps != 1 {
				t.Fatalf("calls=%d sleeps=%d, want 2 calls and 1 sleep", a.calls, sleeps)
			}
			if st := reg.Get(1); st.RateLimitFails != 1 || st.Fails != 0 || st.Open() {
				t.Fatalf("state=%+v, want RateLimitFails=1 Fails=0 closed", st)
			}
		})
	}

	t.Run("stream does not retry 429 after output was emitted", func(t *testing.T) {
		a := &fakeProv{
			name:   "a",
			events: [][]llm.StreamEvent{{{Type: llm.SETextDelta, Text: "partial"}}},
			errs:   []error{rlErr},
		}
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", RankActive, a)}, reg)
		sleeps := 0
		p.sleep = func(_ context.Context, _ time.Duration) error {
			sleeps++
			return nil
		}
		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err == nil || got != "partial" {
			t.Fatalf("got %q, %v; want partial and error", got, err)
		}
		if a.calls != 1 || sleeps != 0 {
			t.Fatalf("calls=%d sleeps=%d, want 1 call and 0 sleeps after emit", a.calls, sleeps)
		}
	})

	t.Run("retry delay respects bounded Retry-After", func(t *testing.T) {
		a := &fakeProv{
			name:   "a",
			events: [][]llm.StreamEvent{nil, {{Type: llm.SETextDelta, Text: "ok"}}},
			errs:   []error{errors.New("openai: status 429: Too many concurrent requests; Retry-After: 30"), nil},
		}
		p := New([]*Member{member(1, "a", RankActive, a)}, NewRegistry(nil, nil))
		var slept time.Duration
		p.sleep = func(_ context.Context, d time.Duration) error {
			slept = d
			return nil
		}
		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil || got != "ok" {
			t.Fatalf("got %q, %v; want ok, nil", got, err)
		}
		if slept != maxSingleMemberRetryAfterDelay {
			t.Fatalf("sleep = %v, want capped %v", slept, maxSingleMemberRetryAfterDelay)
		}
	})
}

func TestPoolMultiProfileRateLimitFailsOverImmediately(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rlErr := errors.New("openai: status 429: Too many concurrent requests")
		a := &fakeProv{name: "a", errs: []error{rlErr}}
		b := okProv("b", "backup")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", RankActive, a), member(2, "b", 5, b)}, reg)
		sleeps := 0
		p.sleep = func(_ context.Context, _ time.Duration) error {
			sleeps++
			return nil
		}

		for i := 1; i < rateLimitTripAfter; i++ {
			got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
			if err != nil || got != "backup" {
				t.Fatalf("call %d: got %q, %v; want backup, nil", i, got, err)
			}
			if reg.IsOpen(1) {
				t.Fatalf("call %d: primary tripped too early on 429", i)
			}
		}
		if sleeps != 0 {
			t.Fatalf("multi-profile failover slept %d times, want 0", sleeps)
		}
		if st := reg.Get(1); st.RateLimitFails != rateLimitTripAfter-1 || st.Fails != 0 {
			t.Fatalf("primary state = %+v, want RateLimitFails=%d Fails=0", st, rateLimitTripAfter-1)
		}

		// The 10th consecutive 429 opens the primary for the short 15s cooldown.
		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil || got != "backup" {
			t.Fatalf("call 10: got %q, %v; want backup, nil", got, err)
		}
		if !reg.IsOpen(1) {
			t.Fatal("primary should open after 10 consecutive 429s")
		}
		callsBeforeSkip := a.calls
		got, err = drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil || got != "backup" || a.calls != callsBeforeSkip {
			t.Fatalf("call 11 while open: got %q, %v, a.calls=%d (want %d)", got, err, a.calls, callsBeforeSkip)
		}
		checkCooldown(t, reg, 15*time.Second)
	})
}
