package egress

import (
	"context"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

type backoffClock struct{ t time.Time }

func (c *backoffClock) add(d time.Duration) { c.t = c.t.Add(d) }

func newTestBackoff(t *testing.T) (*Backoff, *backoffClock) {
	t.Helper()
	t.Setenv(TargetBackoffEnv, "")
	b := NewBackoff()
	if b == nil {
		t.Fatal("the backoff is off by default")
	}
	c := &backoffClock{t: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	b.now = func() time.Time { return c.t }
	return b, c
}

// turn reserves a turn on a context that already ended, so nothing sleeps, and
// returns how long the request had to wait.
func (c *backoffClock) turn(t *testing.T, b *Backoff, key string) time.Duration {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.Wait(ctx, key); err == nil {
		return -1 // not held at all
	}
	h := b.hosts[key]
	return h.next.Add(-backoffGap << (h.level - 1)).Sub(c.t)
}

func wantLevel(t *testing.T, b *Backoff, key string, want int) {
	t.Helper()
	got := 0
	if h := b.hosts[key]; h != nil {
		got = h.level
	}
	if got != want {
		t.Fatalf("level of %s = %d, want %d", key, got, want)
	}
}

func retry(v string) http.Header { return http.Header{"Retry-After": {v}} }

func TestBackoffHoldsOnlyTheLimitedHost(t *testing.T) {
	b, c := newTestBackoff(t)
	if d := c.turn(t, b, "a"); d != -1 {
		t.Fatalf("a host without a limit is held %v", d)
	}
	b.Limited("a", nil)
	for n, want := range []time.Duration{time.Second, 1100 * time.Millisecond, 1200 * time.Millisecond} {
		if d := c.turn(t, b, "a"); d != want {
			t.Fatalf("request %d is held %v, want %v", n+1, d, want)
		}
	}
	if d := c.turn(t, b, "b"); d != -1 {
		t.Fatalf("another host is held %v", d)
	}
	c.add(1200*time.Millisecond + backoffGap)
	if d := c.turn(t, b, "a"); d != 0 {
		t.Fatalf("a request after its turn is held %v", d)
	}
}

func TestBackoffLevels(t *testing.T) {
	b, c := newTestBackoff(t)
	for range 40 { // answers to the requests already under way
		b.Limited("a", nil)
	}
	wantLevel(t, b, "a", 1)
	for _, want := range []int{2, 3, 4, 4} {
		c.t = b.hosts["a"].until.Add(time.Millisecond)
		b.Limited("a", nil)
		wantLevel(t, b, "a", want)
	}
	if hold := b.hosts["a"].until.Sub(c.t); hold != 8*time.Second {
		t.Fatalf("pause at the last level = %v, want 8s", hold)
	}

	// Answers during the pause say nothing about the pace after it.
	for range 100 {
		b.Answered("a")
	}
	wantLevel(t, b, "a", 4)
	c.t = b.hosts["a"].until.Add(time.Millisecond)
	for range backoffRecover - 1 {
		b.Answered("a")
	}
	wantLevel(t, b, "a", 4)
	b.Answered("a")
	wantLevel(t, b, "a", 3)

	// Time alone brings it back too, one level per step.
	c.add(backoffDecay)
	c.turn(t, b, "a")
	wantLevel(t, b, "a", 2)
	c.add(backoffDecay - time.Second)
	c.turn(t, b, "a")
	wantLevel(t, b, "a", 2)
	c.add(time.Second)
	c.turn(t, b, "a")
	wantLevel(t, b, "a", 1)
	for range backoffRecover {
		b.Answered("a")
	}
	if len(b.hosts) != 0 {
		t.Fatalf("a recovered host is still known: %v", b.hosts)
	}

	b.Limited("old", nil)
	c.add(time.Hour)
	b.Limited("new", nil)
	if len(b.hosts) != 1 {
		t.Fatalf("%d hosts known, want the recovered one forgotten", len(b.hosts))
	}
}

func TestBackoffRetryAfter(t *testing.T) {
	_, c := newTestBackoff(t)
	for v, want := range map[string]time.Duration{
		"":                        time.Second,
		"soon":                    time.Second,
		"-5":                      time.Second,
		"0":                       time.Second,
		"7":                       7 * time.Second,
		"30":                      30 * time.Second,
		"3600":                    30 * time.Second,
		"99999999999999999999999": 30 * time.Second,
		c.t.Add(12 * time.Second).Format(http.TimeFormat): 12 * time.Second,
		c.t.Add(-time.Hour).Format(http.TimeFormat):       time.Second,
		c.t.Add(time.Hour).Format(http.TimeFormat):        30 * time.Second,
	} {
		b, _ := newTestBackoff(t)
		b.Limited("a", retry(v))
		if got := b.hosts["a"].until.Sub(c.t); got != want {
			t.Errorf("Retry-After %q pauses %v, want %v", v, got, want)
		}
	}
	// A shorter one does not cut a pause that runs.
	b, _ := newTestBackoff(t)
	b.Limited("a", retry("20"))
	b.Limited("a", retry("2"))
	if got := b.hosts["a"].until.Sub(c.t); got != 20*time.Second {
		t.Fatalf("pause = %v, want 20s", got)
	}
}

// A request never waits longer than the bound, whatever the queue before it, and
// then takes no turn from the others.
func TestBackoffWaitIsBounded(t *testing.T) {
	b, c := newTestBackoff(t)
	b.Limited("a", retry("30"))
	far := c.t.Add(10 * time.Minute)
	b.hosts["a"].next = far
	begin := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if err := b.Wait(ctx, "a"); err == nil || time.Since(begin) < 80*time.Millisecond {
		t.Fatal("the request was not held")
	}
	if got := b.hosts["a"].next; !got.Equal(far) {
		t.Fatalf("a request past the bound took a turn: %v", got)
	}
}

func TestBackoffWait(t *testing.T) {
	t.Setenv(TargetBackoffEnv, "on")
	b := NewBackoff()
	if err := b.Wait(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	b.Limited("a", nil)
	start := time.Now()
	time.AfterFunc(400*time.Millisecond, func() { b.Limited("a", nil) })
	if err := b.Wait(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 1400*time.Millisecond || d > 5*time.Second {
		t.Fatalf("held %v, want the pause that a second limit extended to 1.4s", d)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	b.Limited("a", nil)
	if err := b.Wait(ctx, "a"); err == nil {
		t.Fatal("a wait whose client left ends without an error")
	}
}

func TestBackoffOff(t *testing.T) {
	for _, v := range []string{"0", "off", " OFF ", "false", "no"} {
		t.Setenv(TargetBackoffEnv, v)
		b := NewBackoff()
		if b != nil {
			t.Fatalf("%s=%q leaves the backoff on", TargetBackoffEnv, v)
		}
		b.Limited("a", nil)
		b.Answered("a")
		if err := b.Wait(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRateLimited(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		header http.Header
		body   string
		want   bool
	}{
		{"429", 429, nil, "", true},
		{"503 with Retry-After", 503, retry("5"), "", true},
		{"503", 503, nil, "maintenance", false},
		{"403 with Retry-After", 403, retry("5"), "", false},
		{"403 of a WAF rule", 403, nil, "<h1>Forbidden</h1> ModSecurity", false},
		{"403 with a bot check", 403, http.Header{"Cf-Mitigated": {"challenge"}}, "", true},
		{"403 that says so", 403, nil, "You are being Rate-Limited.", true},
		{"503 that says so", 503, nil, "Too many requests", true},
		{"403 that says so late", 403, nil, strings.Repeat("x ", maxCheckpointBodyPrefix) + "rate limit", false},
		{"200 about rate limits", 200, retry("5"), "rate limit", false},
		{"404", 404, nil, "rate limit", false},
	} {
		if got := RateLimited(c.status, c.header, []byte(c.body)); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRetryAfterIsNotBounded(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"":                        -1,
		"soon":                    -1,
		"-5":                      -1,
		"1.5":                     -1,
		"0":                       0,
		" 2400 ":                  40 * time.Minute,
		"9223372036":              9223372036 * time.Second,
		"9223372037":              math.MaxInt64,
		"99999999999999999999999": math.MaxInt64,
		now.Add(time.Hour).Format(http.TimeFormat):  time.Hour,
		now.Add(-time.Hour).Format(http.TimeFormat): 0,
	} {
		got, ok := RetryAfter(http.Header{"Retry-After": {v}}, now)
		if !ok {
			got = -1
		}
		if got != want {
			t.Errorf("Retry-After %q = %v, want %v", v, got, want)
		}
	}
}
