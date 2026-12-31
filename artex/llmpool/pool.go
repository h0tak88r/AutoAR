package llmpool

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
)

// Member is one LLM profile in the chain, already built into a provider (wrapped
// with the recorder by the caller, so a failed attempt is still recorded under
// its own profile name).
type Member struct {
	ID       int64  // llm_profiles.id
	Name     string // profile name, for logs / UI
	Model    string
	Format   string // "anthropic" | "openai"
	Priority int    // the profile's configured priority (display only)
	Active   bool   // is_default (display only)
	// Rank is the ordering key the caller assigned: higher goes first, and members
	// sharing a Rank take turns leading (load-spreading across duplicate keys).
	// The caller encodes "active profile heads the chain" as a Rank above every
	// user-settable priority, so this type needs no policy of its own.
	Rank int
	// WindowTokens is the profile's context window in tokens. A member whose
	// window can't hold the request is skipped rather than made to fail on it.
	WindowTokens int
	Prov         llm.Provider
}

// RankActive is the Rank the caller gives the chain head (the active profile, or
// an explicitly bound one) so it always outranks any configured priority.
const RankActive = int(^uint(0)>>1) - 1

// ErrExhausted is returned when every member of the chain failed.
var ErrExhausted = errors.New("LLM failover: all profiles unavailable")

const (
	// singleMemberRateLimitRetries caps quick jittered retries when only one
	// usable profile is available and it hits a transient 429/529 before output
	// reaches the caller.
	singleMemberRateLimitRetries   = 1
	rateLimitRetryBaseDelay        = 250 * time.Millisecond
	rateLimitRetryJitterSpan       = 500 * time.Millisecond // total base+jitter in [250ms, 750ms)
	maxSingleMemberRetryAfterDelay = 5 * time.Second
)

// Pool is an llm.Provider that fails over across an ordered chain of members.
// It is safe for concurrent use: members are immutable after construction and
// all mutable state lives in the shared Registry.
type Pool struct {
	members []*Member // in chain order (active first, then priority DESC)
	health  *Registry
	rr      atomic.Uint64 // rotates the starting point within an equal-priority group
	sleep   func(context.Context, time.Duration) error
}

func (p *Pool) sleepCtx(ctx context.Context, d time.Duration) error {
	if p != nil && p.sleep != nil {
		return p.sleep(ctx, d)
	}
	return defaultSleepCtx(ctx, d)
}

func defaultSleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func rateLimitRetryDelay(err error) time.Duration {
	jitter := time.Duration(rand.Int64N(int64(rateLimitRetryJitterSpan)))
	d := rateLimitRetryBaseDelay + jitter
	if ra := parseRetryAfter(err); ra > 0 {
		ra = min(ra, maxSingleMemberRetryAfterDelay)
		if ra > d {
			d = min(ra+jitter/2, maxSingleMemberRetryAfterDelay)
		}
	}
	return d
}

// New builds a Pool over members (already in chain order). Returns nil when the
// chain is empty. A single-member chain is still a valid Pool — it just behaves
// exactly like the bare provider.
func New(members []*Member, health *Registry) *Pool {
	if len(members) == 0 {
		return nil
	}
	if health == nil {
		health = NewRegistry(nil, nil)
	}
	return &Pool{members: members, health: health}
}

// Members returns the chain in order (read-only).
func (p *Pool) Members() []*Member { return p.members }

// Head returns the first member of the chain.
func (p *Pool) Head() *Member { return p.members[0] }

// Stream implements llm.Provider with failover.
//
// The one hard rule: a member may only be abandoned BEFORE any of its events
// has reached the caller. Once text or a tool_use has reached the caller,
// re-sending the same request to another model would duplicate output and
// corrupt the conversation history, so a mid-stream failure is surfaced as-is
// and left to the agent harness's resume logic. Most of the failures this
// exists for (402 no credit, 401 bad key, 429, 5xx) surface during request
// establishment, before the body is read. An Anthropic-format stream can also
// accept the request, send message_start, and then end with an error event
// (overloaded_error). message_start carries no output, so it is held back
// until the first content event, and such an error still lands in the safe
// window.
func (p *Pool) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	order := p.order(req)
	return func(yield func(llm.StreamEvent, error) bool) {
		var lastErr error
		for i, m := range order {
			rateLimitRetries := 0
			for {
				emitted := false
				var held []llm.StreamEvent // message_start events not yet passed on
				var failed error
				var refusedReason string // failover-eligible refusal still being drained
				var refusalSeen bool     // a refusal stop reason arrived on this attempt
				for ev, err := range m.Prov.Stream(ctx, req) {
					if refusedReason != "" {
						// Drain the refused turn so the per-profile recorder still sees
						// message_stop and records the attempt before the chain moves on.
						continue
					}
					if err != nil && !emitted && tryNext(ctx, lastErr, err) {
						failed = err
						break // safe window: nothing reached the caller yet
					}
					if err == nil && !emitted && ev.Type == llm.SEMessageStart {
						held = append(held, ev)
						continue
					}
					if err == nil && ev.Type == llm.SEMessageDelta && llmpolicy.IsRefusalStop(ev.StopReason) {
						refusalSeen = true
						if !emitted && i+1 < len(order) {
							// A provider refusal on HTTP 200 is the same situation as a
							// content-policy 400 error: another model may accept the
							// request. Only fail over before any output reaches the caller.
							refusedReason = ev.StopReason
							continue
						}
					}
					emitted = true
					for _, h := range held {
						if !yield(h, nil) {
							return
						}
					}
					held = nil
					if !yield(ev, err) {
						return // caller stopped consuming (cancel / early exit)
					}
					if err != nil {
						return // terminal error already handed to the caller
					}
				}
				if refusedReason != "" {
					// The provider is healthy and declined the request, so leave its
					// breaker state untouched (neither trip nor clear).
					n := order[i+1]
					slog.Warn("[llmpool] LLM failover", "from_profile", m.Name, "from_model", m.Model,
						"to_profile", n.Name, "to_model", n.Model, "reason", refusalReason(refusedReason))
					break
				}
				if failed == nil {
					for _, h := range held {
						if !yield(h, nil) {
							return
						}
					}
					if !refusalSeen {
						p.health.RecordCall(ctx, m.ID, true, false, nil) // completed: Pass
					}
					return
				}
				if len(order) == 1 && rateLimitRetries < singleMemberRateLimitRetries &&
					isRateLimitFailure(failed) && !isContextErr(ctx, failed) && !p.health.IsOpen(m.ID) {
					rateLimitRetries++
					delay := rateLimitRetryDelay(failed)
					slog.Warn("[llmpool] single-profile rate limit, retrying with jittered backoff",
						"profile", m.Name, "model", m.Model, "delay", delay, "reason", logReason(failed))
					if err := p.sleepCtx(ctx, delay); err != nil {
						yield(llm.StreamEvent{}, err)
						return
					}
					continue
				}
				if !tooLarge(lastErr) {
					lastErr = failed
				}
				if tripped, msg := p.health.RecordCall(ctx, m.ID, true, false, failed); tripped {
					slog.Warn("[llmpool] profile breaker tripped", "profile", m.Name, "model", m.Model, "reason", msg)
				}
				if i+1 < len(order) {
					n := order[i+1]
					slog.Warn("[llmpool] LLM failover", "from_profile", m.Name, "from_model", m.Model,
						"to_profile", n.Name, "to_model", n.Model, "reason", logReason(failed))
				}
				break
			}
		}
		if lastErr == nil {
			lastErr = ErrExhausted
		}
		slog.Error("[llmpool] failover chain exhausted, all profiles failed", "profiles", len(order), "last_err", logReason(lastErr))
		yield(llm.StreamEvent{}, exhausted(lastErr))
	}
}

// Complete implements llm.Provider with failover for non-streaming calls. A
// non-streaming request is atomic (it never delivers partial output), so every
// failover-eligible failure lands in the safe window and the next member can be
// tried without risk of duplicated output. Mirrors Stream's health-tripping and
// chain-exhaustion behavior.
func (p *Pool) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	order := p.order(req)
	var total llm.Usage
	var lastErr error
	for i, m := range order {
		rateLimitRetries := 0
		for {
			// Each member starts from the caller's original request: a between_tools
			// compatibility correction is retried on the same member only and must
			// not leak to the next member on failover.
			memberReq := req
			compatTried := false
			msg, sr, usage, err := m.Prov.Complete(ctx, memberReq)
			total.Add(usage)
			if err != nil && ctx.Err() == nil && memberReq.Thinking != "between_tools" &&
				!llmpolicy.IsThinkingCompatibilityRetried(err) && llmpolicy.IsThinkingBetweenToolsError(err) {
				compatTried = true
				compatReq := memberReq
				compatReq.Thinking = "between_tools"
				msg, sr, usage, err = m.Prov.Complete(ctx, compatReq)
				total.Add(usage)
			}
			if err != nil && (compatTried || memberReq.Thinking == "between_tools") && llmpolicy.IsThinkingBetweenToolsError(err) {
				// The pool already retried this compatibility rejection (or the
				// caller requested between_tools itself): mark it so an outer layer
				// does not retry it again and failover does not treat it as a
				// provider outage.
				err = llmpolicy.MarkThinkingCompatibilityRetried(err)
			}
			if err == nil {
				if llmpolicy.IsRefusalStop(sr) {
					// A provider refusal on HTTP 200 is the provider's policy, not an
					// outage: do not touch breaker health. Retry on the next member
					// when there is one; otherwise surface the refusal unchanged.
					if i+1 < len(order) {
						n := order[i+1]
						slog.Warn("[llmpool] LLM failover", "from_profile", m.Name, "from_model", m.Model,
							"to_profile", n.Name, "to_model", n.Model, "reason", refusalReason(sr))
						break
					}
					return msg, sr, total, nil
				}
				p.health.RecordCall(ctx, m.ID, false, false, nil) // Pass
				return msg, sr, total, nil
			}
			if !tryNext(ctx, lastErr, err) {
				// Non-failover error (e.g. ctx cancel, deterministic 4xx): surface as-is
				// without tripping health. RecordCall clears state on provider 4xx
				// responses while leaving breaker state untouched on ctx cancellation.
				p.health.RecordCall(ctx, m.ID, false, false, err)
				return llm.Message{}, "", total, err
			}
			if len(order) == 1 && rateLimitRetries < singleMemberRateLimitRetries &&
				isRateLimitFailure(err) && !isContextErr(ctx, err) && !p.health.IsOpen(m.ID) {
				rateLimitRetries++
				delay := rateLimitRetryDelay(err)
				slog.Warn("[llmpool] single-profile rate limit, retrying with jittered backoff",
					"profile", m.Name, "model", m.Model, "delay", delay, "reason", logReason(err))
				if sleepErr := p.sleepCtx(ctx, delay); sleepErr != nil {
					return llm.Message{}, "", total, sleepErr
				}
				continue
			}
			if !tooLarge(lastErr) {
				lastErr = err
			}
			if tripped, msg := p.health.RecordCall(ctx, m.ID, false, false, err); tripped {
				slog.Warn("[llmpool] profile breaker tripped", "profile", m.Name, "model", m.Model, "reason", msg)
			}
			if i+1 < len(order) {
				n := order[i+1]
				slog.Warn("[llmpool] LLM failover", "from_profile", m.Name, "from_model", m.Model,
					"to_profile", n.Name, "to_model", n.Model, "reason", logReason(err))
			}
			break
		}
	}
	if lastErr == nil {
		lastErr = ErrExhausted
	}
	slog.Error("[llmpool] failover chain exhausted, all profiles failed", "profiles", len(order), "last_err", logReason(lastErr))
	return llm.Message{}, "", total, exhausted(lastErr)
}

// order picks the members to try, in order: skip those in a cooling-off window
// and those whose context window can't hold this request, then rotate within each
// equal-priority group so same-priority profiles share the load. Never returns an
// empty slice — if everything is filtered out, the head of the chain is tried
// anyway, since stalling the engine is worse than one more failed request.
func (p *Pool) order(req llm.CompletionRequest) []*Member {
	est := estimateTokens(req)
	var open []*Member
	for _, m := range p.members {
		if p.health.IsOpen(m.ID) {
			continue
		}
		if m.WindowTokens > 0 && est > m.WindowTokens {
			continue // would 400 on length — not a useful failover target
		}
		open = append(open, m)
	}
	if len(open) == 0 {
		return p.members[:1] // last resort: probe the head rather than stall
	}
	return rotateGroups(open, p.rr.Add(1)-1)
}

// rotateGroups rotates each run of equal-ranked members by n, so profiles sharing
// a priority take turns going first (free load-spreading across duplicate keys).
// The chain head has its own Rank and always stays at the front.
func rotateGroups(in []*Member, n uint64) []*Member {
	out := make([]*Member, 0, len(in))
	for i := 0; i < len(in); {
		j := i + 1
		for j < len(in) && in[j].Rank == in[i].Rank {
			j++
		}
		g := in[i:j]
		if len(g) > 1 {
			off := int(n % uint64(len(g)))
			for k := range g {
				out = append(out, g[(k+off)%len(g)])
			}
		} else {
			out = append(out, g...)
		}
		i = j
	}
	return out
}

// statusOf returns the explicit HTTP status carried by err, or 0 if it isn't
// one. It shares the parser with quota classification so "status 503",
// "HTTP 400", "status_code=400" and "HTTP/1.1 429" are all recognized.
func statusOf(err error) int {
	return llmpolicy.HTTPStatus(err.Error())
}

// tooLarge reports a 413 from the endpoint or its gateway.
func tooLarge(err error) bool { return err != nil && statusOf(err) == 413 }

// exhausted wraps the error of a chain in which every profile failed. The harness
// recognizes a 413 only as "status 413", so the other spellings that statusOf
// accepts ("HTTP/1.1 413") are reported in that form too.
func exhausted(last error) error {
	if tooLarge(last) {
		return fmt.Errorf("%w: status 413: %w", ErrExhausted, last)
	}
	return fmt.Errorf("%w: %w", ErrExhausted, last)
}

// tryNext reports whether the chain moves on after err. Once a profile has
// answered 413 (last), a later failure of any kind only ends that attempt: the
// caller must still get the 413, because the harness compacts the context on it
// and the smaller request may then fit the profile that sent it. A compatibility
// rejection that was already retried ends the chain with or without a 413 before it.
func tryNext(ctx context.Context, last, err error) bool {
	if llmpolicy.IsThinkingCompatibilityRetried(err) {
		return false
	}
	return shouldFailover(ctx, err) || tooLarge(last) && !isContextErr(ctx, err)
}

// shouldFailover reports whether err justifies trying the next profile.
//
// Never fails over on context cancellation — that's the user stopping a task or a
// task-level timeout, and burning a backup key on it would both waste credit and
// pollute the run's termination diagnosis. A 400 fails over only when it is a
// provider content/safety refusal (isContentPolicyRefusal): a different model may
// accept the same request. A malformed or over-long 400 fails identically
// everywhere and is not retried.
// isContextErr reports whether the caller's context was canceled or reached its
// deadline. Transport or provider timeouts that wrap context.DeadlineExceeded
// while ctx is still live are treated as provider failures so failover runs.
func isContextErr(ctx context.Context, _ error) bool {
	return ctx != nil && ctx.Err() != nil
}

func shouldFailover(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if isContextErr(ctx, err) {
		return false
	}
	// A compatibility rejection already retried with the corrected thinking mode
	// is a deterministic request rejection, not a reason to burn a backup key or
	// count a breaker failure (even when its text says "HTTP 400" rather than
	// "status 400").
	if llmpolicy.IsThinkingCompatibilityRetried(err) {
		return false
	}
	switch code := statusOf(err); {
	case code == 0:
		return true // no status → transport-level failure (reset / DNS / timeout)
	case code == 400:
		// A provider content/safety refusal (e.g. OpenAI cyber_policy) is NOT
		// "identical everywhere": a non-refusing fallback model may well accept
		// the same request, so fail over to it. Some gateways also report
		// exhausted quota/credit as HTTP 400 rather than 402; that must fail
		// over too. A malformed/over-long 400 still fails identically everywhere
		// and does not.
		return isContentPolicyRefusal(err) || llmpolicy.IsQuotaExhaustedMessage(err.Error())
	case code == 401, code == 402, code == 403, code == 404, code == 408, code == 429:
		return true
	case code == 413:
		return true // the body limit belongs to this endpoint or its gateway; another profile may take the request
	case code >= 500:
		return true
	}
	return false
}

// isContentPolicyRefusal reports whether a 400 is a provider content/safety
// refusal (which a different model may not share) rather than a malformed
// request. Such a refusal is worth failing over to a non-refusing fallback.
//
// It matches the specific error codes providers return when they decline a
// prompt on content/safety grounds, not loose words. In particular it does NOT
// match request-shape 400s that merely contain the word "safety" — OpenAI's
// safety_identifier parameter or Gemini's safety_settings — which fail
// identically everywhere and must not trigger failover.
func isContentPolicyRefusal(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, code := range []string{
		"cyber_policy",             // OpenAI offensive-security refusal
		"content_policy_violation", // OpenAI moderation refusal
		"invalid_prompt",           // OpenAI flagged-prompt refusal
		"content_filter",           // Azure OpenAI content filter (ResponsibleAIPolicyViolation)
	} {
		if strings.Contains(s, code) {
			return true
		}
	}
	return false
}

// isHardFailure reports whether the failure is deterministic (the profile will
// keep failing until a human fixes it) rather than transient. Hard failures open
// the breaker on the first occurrence.
func isHardFailure(err error) bool {
	if err == nil {
		return false
	}
	// Gateways sometimes report exhausted credit/quota as HTTP 400 rather than
	// 402; it is still a deterministic failure that opens the breaker at once.
	if llmpolicy.IsQuotaExhaustedMessage(err.Error()) {
		return true
	}
	switch statusOf(err) {
	case 401, 402, 403, 404:
		return true
	}
	return false
}

// refusalReason describes a provider refusal stop reason for failover logs.
// IsRefusalStop only matches fixed provider values, so no request text is quoted.
func refusalReason(stopReason string) string {
	return "provider refused (stop_reason=" + stopReason + ")"
}

// logReason is trimErr for the logs of the chain, without the provider's text when
// the request itself was rejected: that text can quote the request. These errors
// are the 413, a content refusal and, once a 413 moved the chain on, the other
// request errors.
func logReason(err error) string {
	if tooLarge(err) {
		return "status 413: request too large"
	}
	if isContentPolicyRefusal(err) {
		return "content refused by the provider"
	}
	if !shouldFailover(context.Background(), err) {
		return fmt.Sprintf("status %d: request rejected", statusOf(err))
	}
	return trimErr(err)
}

// trimErr shortens an error for logs/UI — provider bodies can be long.
func trimErr(err error) string {
	s := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	if len(s) > 300 {
		cut := 300
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

// estimateTokens roughly sizes a request so members whose context window clearly
// can't hold it are skipped. Deliberately crude (~3.5 chars/token) and biased to
// over-estimate slightly; it only needs to tell "fits" from "nowhere near".
//
// The response budget counts as part of the request: a provider rejects a call
// whose prompt plus max_tokens exceeds the window, and shouldFailover never
// retries a 400, so a member that can hold only the prompt is a member that
// fails the whole call.
func estimateTokens(req llm.CompletionRequest) int {
	n := 0
	for _, s := range req.System {
		n += len(s)
	}
	for _, m := range req.Messages {
		n += blocksLen(m.Content)
	}
	for _, t := range req.Tools {
		// InputSchema is a decoded map, so its serialized size isn't available
		// cheaply — charge a flat ~120 chars per top-level property instead.
		n += len(t.Name) + len(t.Description) + len(t.InputSchema)*120
	}
	if req.MaxTokens > 0 {
		n += req.MaxTokens * 7 / 2 // max_tokens is in tokens; n accumulates chars
	}
	return n * 2 / 7 // ≈ len/3.5
}

func blocksLen(bs []llm.ContentBlock) int {
	n := 0
	for _, b := range bs {
		n += len(b.Text) + len(b.Thinking) + len(b.Input) + len(b.Name)
		if len(b.Content) > 0 {
			n += blocksLen(b.Content)
		}
	}
	return n
}
