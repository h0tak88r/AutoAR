// Package llmpool implements LLM failover ("round-robin"): a Provider decorator that
// walks an ordered chain of LLM profiles and moves to the next one when the
// current one can't serve the request — out of credit, revoked key, rate-limited
// past the SDK's own retries, or down.
//
// The chain is built by the server from llm_profiles (active profile first, then
// by priority), so the whole process shares ONE chain and ONE circuit-breaker
// registry: when a task discovers a profile is out of credit, every other task
// skips it immediately.
package llmpool

import (
	"context"
	"sync"
	"time"
)

// backoff is the cooling-off ladder, indexed by trip count: the 1st trip cools
// for a minute, the 2nd for five, everything after that for half an hour. A
// profile that is merely rate-limited recovers quickly; one that keeps failing
// stops being probed every round.
var backoff = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute}

// rateLimitBackoff is the shorter, bounded cooling-off ladder used when a
// profile trips on sustained rate-limit or concurrency-overload errors.
var rateLimitBackoff = []time.Duration{15 * time.Second, 30 * time.Second, 60 * time.Second}

// State is one profile's circuit-breaker state.
type State struct {
	Fails          int       // consecutive non-rate-limit transient failures; reset by a success
	RateLimitFails int       // consecutive transient rate-limit failures; reset by a success
	Trips          int       // cooldowns started since the last success, indexes the backoff ladder
	OpenUntil      time.Time // zero / past = closed (usable)
	LastError      string
	LastAt         time.Time
}

// Open reports whether the breaker is currently open (profile should be skipped).
func (s State) Open() bool { return time.Now().Before(s.OpenUntil) }

// softTripAfter is the DEFAULT number of consecutive TRANSIENT failures (5xx /
// network) that trip the breaker. Deterministic failures (no credit, bad
// key) trip on the first regardless. Overridable via Registry.SetPolicy.
const softTripAfter = 3

// rateLimitTripAfter is the default number of consecutive transient rate-limit
// or overload failures (429 / 529) required to open the shared breaker. Higher
// than softTripAfter so brief concurrency bursts across parallel agents do not
// bench a healthy profile.
const rateLimitTripAfter = 10

// Registry holds the circuit-breaker state of every profile, keyed by profile id.
// It is process-wide and outlives any single Pool instance, so rebuilding the pool
// (saving an unrelated profile, toggling a setting) never clears what we've learned
// about which backends are broken.
type Registry struct {
	mu sync.Mutex
	m  map[int64]*State

	// persist / forget mirror state to the DB so a cooling-off window survives a
	// restart. Both may be nil (no DB). Both run while r.mu is held, so a later
	// change to the same profile cannot enqueue ahead of this one. They must not
	// call back into the registry or wait on database I/O.
	persist func(id int64, st State)
	forget  func(id int64)

	// softTrip / cooldown are the operator-set overrides (0 = use the built-in
	// default / ladder). They live here rather than being read per failure because
	// Trip runs on the failure path of every request.
	softTrip int
	cooldown time.Duration
}

// SetPolicy overrides the breaker's two knobs. softTrip: how many consecutive
// transient failures trip it (0 = default softTripAfter; negative = transient
// failures never trip it, leaving only the deterministic ones). cooldown: a fixed
// cooling-off window (0 = the 1min/5min/30min ladder). Safe to call at any time.
func (r *Registry) SetPolicy(softTrip int, cooldown time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.softTrip, r.cooldown = softTrip, cooldown
}

// tripAfter is the effective consecutive-transient-failure threshold. Callers
// hold r.mu. A negative override yields 0, which Trip reads as "never soft-trip".
func (r *Registry) tripAfter() int {
	if r.softTrip == 0 {
		return softTripAfter
	}
	return max(r.softTrip, 0)
}

// coolFor is the cooling-off window for the trips-th trip (1-based): the fixed
// override when set, else the ladder (last rung repeats). Callers hold r.mu.
func (r *Registry) coolFor(trips int) time.Duration {
	if r.cooldown > 0 {
		return r.cooldown
	}
	if trips-1 < len(backoff) {
		return backoff[trips-1]
	}
	return backoff[len(backoff)-1]
}

// rateLimitTripThreshold returns the effective consecutive rate-limit failure
// threshold. Callers hold r.mu. Zero uses the built-in rateLimitTripAfter
// default; a negative override disables rate-limit tripping, and a positive
// override is honored directly.
func (r *Registry) rateLimitTripThreshold() int {
	if r.softTrip == 0 {
		return rateLimitTripAfter
	}
	return max(r.softTrip, 0)
}

// coolForRateLimit is the cooling-off window for the trips-th rate-limit trip
// (1-based): the fixed operator override when set, else the bounded
// rateLimitBackoff ladder raised to Retry-After (capped at maxRateLimitCooldown).
// Callers hold r.mu.
func (r *Registry) coolForRateLimit(trips int, retryAfter time.Duration) time.Duration {
	if r.cooldown > 0 {
		return r.cooldown
	}
	idx := max(trips-1, 0)
	if idx >= len(rateLimitBackoff) {
		idx = len(rateLimitBackoff) - 1
	}
	d := rateLimitBackoff[idx]
	if retryAfter = clampRetryAfter(retryAfter); retryAfter > d {
		d = retryAfter
	}
	return d
}

// NewRegistry builds an empty registry. persist/forget may be nil.
func NewRegistry(persist func(id int64, st State), forget func(id int64)) *Registry {
	return &Registry{m: map[int64]*State{}, persist: persist, forget: forget}
}

// Restore seeds state loaded from the DB at startup (bypasses persistence).
func (r *Registry) Restore(id int64, st State) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := st
	r.m[id] = &cp
}

// Get returns a copy of one profile's state.
func (r *Registry) Get(id int64) State {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.m[id]; st != nil {
		return *st
	}
	return State{}
}

// IsOpen reports whether a profile is in its cooling-off window.
func (r *Registry) IsOpen(id int64) bool { return r.Get(id).Open() }

// Pass records a successful call: clears the failure counters so a profile that
// recovers is fully trusted again (and drops the persisted row).
func (r *Registry) Pass(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.m[id]
	if st == nil || (st.Fails == 0 && st.RateLimitFails == 0 && st.Trips == 0 && st.OpenUntil.IsZero()) {
		return // already clean; nothing to write
	}
	delete(r.m, id)
	if r.forget != nil {
		r.forget(id)
	}
}

// Trip records a failed call. hard=true marks a deterministic failure (no credit,
// invalid key, missing model) which opens the breaker immediately; hard=false is a
// transient one (429 / 5xx / network) that needs softTripAfter in a row. Returns
// true when this call is what opened the breaker, so the caller can log it once.
//
// While the breaker is open a failure only updates the error on record. It comes
// from a call that was already running when the breaker opened, or from the probe
// of a chain with no usable profile left. Counting it would let one outage climb
// the ladder: three workers that hit the same 402 at once would bench the profile
// for half an hour instead of a minute.
func (r *Registry) Trip(id int64, errMsg string, hard bool) (tripped bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.m[id]
	if st == nil {
		st = &State{}
		r.m[id] = st
	}
	st.LastError = errMsg
	st.LastAt = time.Now()
	if !st.Open() {
		st.Fails++
		softTrip := r.tripAfter()
		if hard || (softTrip > 0 && st.Fails >= softTrip) {
			st.Trips++
			st.OpenUntil = time.Now().Add(r.coolFor(st.Trips))
			st.Fails = 0          // counted into this trip; start fresh for the half-open probe
			st.RateLimitFails = 0 // clear rate-limit streak alongside general failures
			tripped = true
		}
	}
	if r.persist != nil {
		r.persist(id, *st)
	}
	return tripped
}

// TripRateLimit records a transient rate-limit or concurrency-overload failure
// (e.g. HTTP 429 / 529). Unlike Trip, momentary bursts do not accumulate into
// Fails and require rateLimitTripAfter consecutive hits before opening a
// shorter, bounded cooldown window.
func (r *Registry) TripRateLimit(id int64, errMsg string, retryAfter time.Duration) (tripped bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.m[id]
	if st == nil {
		st = &State{}
		r.m[id] = st
	}
	st.LastError = errMsg
	st.LastAt = time.Now()
	if !st.Open() {
		st.RateLimitFails++
		threshold := r.rateLimitTripThreshold()
		if threshold > 0 && st.RateLimitFails >= threshold {
			st.Trips++
			st.OpenUntil = time.Now().Add(r.coolForRateLimit(st.Trips, retryAfter))
			st.Fails = 0
			st.RateLimitFails = 0
			tripped = true
		}
	}
	if r.persist != nil {
		r.persist(id, *st)
	}
	return tripped
}

// RecordCall applies the failover health policy to one provider call. The Pool
// calls it for every member attempt, and a caller that runs a provider directly
// (a task whose selection bypasses the Pool) calls it too, so a profile's state
// does not depend on which path the request took.
//
// stream tells a streaming call from an atomic one; committed says whether any
// event already reached the caller (streaming only). The rules are the ones the
// Pool applies:
//
//   - a completed call (err == nil) clears the state with Pass;
//   - a failure that does not trigger failover is ignored on a stream; on an
//     atomic call, a provider-returned deterministic 4xx clears the state with
//     Pass, while context cancellation or deadline expiration leaves it alone;
//   - a failover-eligible stream failure trips only before the first event:
//     after that the caller already has output and the state is left alone;
//   - a failover-eligible atomic failure trips.
//
// id 0 is a no-op (no profile to key, e.g. an environment-only configuration).
// It returns whether this call opened the breaker, and the shortened error
// stored with it.
func (r *Registry) RecordCall(ctx context.Context, id int64, stream, committed bool, err error) (tripped bool, errMsg string) {
	if id == 0 {
		return false, ""
	}
	if err == nil {
		r.Pass(id)
		return false, ""
	}
	if !shouldFailover(ctx, err) {
		if !stream && !isContextErr(ctx, err) {
			r.Pass(id)
		}
		return false, ""
	}
	if isContentPolicyRefusal(err) {
		// A content/safety refusal is the model's own policy, not an outage:
		// shouldFailover routes the request to the next profile, but the refusal
		// must not move this profile's health score. Otherwise softTrip refusals
		// of one prompt would bench an otherwise-healthy profile. Neutral: it
		// neither trips nor clears (no Pass), so a real failure already on record
		// stays put.
		return false, ""
	}
	if tooLarge(err) {
		// Neutral for the same reason: this request is too large for the profile,
		// which still serves smaller ones.
		return false, ""
	}
	if stream && committed {
		return false, ""
	}
	msg := trimErr(err)
	if isRateLimitFailure(err) {
		return r.TripRateLimit(id, msg, parseRetryAfter(err)), msg
	}
	return r.Trip(id, msg, isHardFailure(err)), msg
}

// Reset clears one profile's state — the UI's "Recover now" action.
func (r *Registry) Reset(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m, id)
	if r.forget != nil {
		r.forget(id)
	}
}

// Snapshot returns a copy of all tracked state, for the status API.
func (r *Registry) Snapshot() map[int64]State {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[int64]State, len(r.m))
	for id, st := range r.m {
		out[id] = *st
	}
	return out
}
