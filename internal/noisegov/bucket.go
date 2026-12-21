package noisegov

import "time"

// tokenBucket is a classic lazily-refilled token bucket used to enforce a
// steady-state request rate with a burst allowance. It is not safe for
// concurrent use; the governor guards it with a per-host mutex.
//
// Refill is computed from elapsed wall time rather than a background goroutine,
// so a bucket costs nothing while idle and the clock is fully injectable for
// tests. Reservations may drive the token count negative — a request that finds
// the bucket empty still "takes" its token and is told how long to wait before
// that token has actually accrued. This is the same reservation model used by
// golang.org/x/time/rate, implemented from scratch here (no ARTEX source).
type tokenBucket struct {
	rps    float64   // tokens added per second
	burst  float64   // maximum tokens (bucket capacity)
	tokens float64   // current tokens; may go negative while reservations are pending
	last   time.Time // last time tokens were refilled
}

// newTokenBucket starts a full bucket (burst tokens available) as of now.
func newTokenBucket(rps float64, burst int, now time.Time) *tokenBucket {
	b := float64(burst)
	if b < 1 {
		b = 1
	}
	return &tokenBucket{rps: rps, burst: b, tokens: b, last: now}
}

// reserve accounts for one request and returns how long the caller must wait
// before sending it. A return of 0 means a token was available immediately
// (within the burst allowance). A positive duration means the bucket is empty
// and the caller should sleep that long to respect the configured rate.
func (b *tokenBucket) reserve(now time.Time) time.Duration {
	if b.rps <= 0 {
		return 0 // rate limiting disabled
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * b.rps
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	b.tokens-- // consume (reserve) a token, possibly going negative
	if b.tokens >= 0 {
		return 0
	}
	// -b.tokens is the token deficit; at rps tokens/sec that is the wait.
	return time.Duration(-b.tokens / b.rps * float64(time.Second))
}
