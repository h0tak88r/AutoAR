// Package noisegov is AutoAR's per-host politeness / throttle layer. It wraps an
// http.RoundTripper so that AutoAR's outbound hunting traffic never resembles a
// denial-of-service attempt or trips a target's abuse protections — which is
// the whole point: bug-bounty programs ban hunters for aggressive scanning.
//
// Per host (DNS name or literal IP, port-agnostic) the governor applies:
//
//   - a token-bucket rate limit (steady-state RPS) with a burst allowance;
//   - a cap on concurrent in-flight requests;
//   - small random jitter before each request, so traffic is not perfectly
//     periodic;
//   - exponential backoff on HTTP 429 / 503 that honours a Retry-After header;
//   - an optional, off-by-default GET dedup / short cache.
//
// Behaviour is chosen by a named Profile (quiet ~2 rps, balanced ~5 rps default,
// fast ~10 rps opt-in). There is no unthrottled profile. The implementation is
// clean-room; it copies no third-party source.
//
// # Coverage
//
// The governor is wired in at the shared http.Client level in internal/utils,
// so it governs every call path that uses those clients:
//
//   - GOVERNED — utils.NewPublicHTTPClient / NewPublicHTTPClientInsecureTLS (the
//     SSRF-guarded client = the "http" hunt capability's client). This covers
//     the triage PoC replayer (internal/triage), the subdomain/JS/API monitors
//     (internal/scanner/monitor, jsmonitor, jsendpoints), and the API-docs
//     scanner (internal/scanner/apidocs).
//   - GOVERNED — utils.GlobalHTTPClient, the shared pooled client, so any
//     scanner that adopts it is governed automatically.
//   - NOT GOVERNED YET — scanners that construct their own *http.Client with a
//     bespoke transport (e.g. several under internal/scanner/*: dns, s3,
//     firebase, dockerhunt, chaos, subdomains, …). They can be migrated onto
//     noisegov.WrapTransport or the shared utils clients incrementally.
//   - NOT GOVERNED — work done by external binaries AutoAR shells out to
//     (nuclei, ffuf, dalfox, subfinder, katana, naabu, sqlmap, …). Those send
//     their own HTTP from their own process; they honour their own rate flags,
//     not this governor. Intercepting them would require an outbound proxy and
//     is out of scope here.
package noisegov

import (
	"context"
	"errors"
	"io"
	"math"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxRetryAfter is an absolute ceiling on how long a Retry-After header can make
// us wait, so a hostile or buggy server cannot pin a worker indefinitely.
const maxRetryAfter = 5 * time.Minute

// Governor holds the shared per-host throttling state for a set of wrapped
// transports. A single Governor is meant to be shared process-wide so that
// state (token buckets, in-flight counts) is enforced across every client that
// talks to a given host. It is safe for concurrent use.
type Governor struct {
	profile  Profile
	disabled bool

	// Injectable for tests; default to real implementations.
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
	rng   func() float64 // [0,1) for jitter

	skipLoopback bool

	mu    sync.Mutex
	hosts map[string]*hostLimiter
	cache *respCache
}

// hostLimiter is the per-host state: a token bucket (rate) and a buffered
// channel used as a semaphore (in-flight cap).
type hostLimiter struct {
	mu       sync.Mutex
	bucket   *tokenBucket
	inflight chan struct{}
}

// Option customises a Governor. The defaults (real clock, real sleep, real
// jitter, loopback skipped) are what production uses; tests override them.
type Option func(*Governor)

// WithClock sets the time source (default time.Now).
func WithClock(now func() time.Time) Option {
	return func(g *Governor) {
		if now != nil {
			g.now = now
		}
	}
}

// WithSleep sets the delay function (default a context-aware timer). Tests pass
// one that records requested durations and returns immediately.
func WithSleep(fn func(ctx context.Context, d time.Duration) error) Option {
	return func(g *Governor) {
		if fn != nil {
			g.sleep = fn
		}
	}
}

// WithJitterSource sets the jitter randomness source, a func returning [0,1).
// Tests pass func() float64 { return 0 } to make timing deterministic.
func WithJitterSource(fn func() float64) Option {
	return func(g *Governor) {
		if fn != nil {
			g.rng = fn
		}
	}
}

// WithLoopbackGoverned, when on, governs loopback/private hosts too. By default
// they are skipped: they are never the real targets the governor exists to
// protect, and throttling them would only slow local dev and tests.
func WithLoopbackGoverned(on bool) Option {
	return func(g *Governor) { g.skipLoopback = !on }
}

// Disabled makes the governor a pass-through (no throttling).
func Disabled() Option {
	return func(g *Governor) { g.disabled = true }
}

// NewGovernor builds a governor for profile with the given options.
func NewGovernor(profile Profile, opts ...Option) *Governor {
	g := &Governor{
		profile:      profile,
		now:          time.Now,
		rng:          rand.Float64,
		skipLoopback: true,
		hosts:        make(map[string]*hostLimiter),
	}
	g.sleep = realSleep
	for _, opt := range opts {
		opt(g)
	}
	if profile.CacheTTL > 0 {
		g.cache = newRespCache(profile.CacheTTL, g.now)
	}
	return g
}

// Profile returns the governor's active profile.
func (g *Governor) Profile() Profile { return g.profile }

// Wrap returns an http.RoundTripper that applies this governor around base. A
// nil base uses http.DefaultTransport.
func (g *Governor) Wrap(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &Transport{base: base, gov: g}
}

// Transport is the governed http.RoundTripper produced by Governor.Wrap.
type Transport struct {
	base http.RoundTripper
	gov  *Governor
}

var _ http.RoundTripper = (*Transport)(nil)

// RoundTrip applies the governor's per-host throttling, then delegates to the
// wrapped transport. It never mutates the inbound request other than rewinding
// a retryable body between retry attempts.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	g := t.gov
	if g == nil || g.disabled {
		return t.base.RoundTrip(req)
	}
	host := canonicalHost(req.URL.Hostname())
	if host == "" || (g.skipLoopback && isLocalHost(host)) {
		return t.base.RoundTrip(req)
	}

	// Optional GET dedup / short cache.
	if g.cache != nil && req.Method == http.MethodGet && req.Body == nil {
		key := req.URL.String()
		cr, err := g.cache.do(key, func() (*cachedResponse, error) {
			return t.fetchBuffered(req, host)
		})
		if err != nil {
			if errors.Is(err, errBodyTooLarge) {
				// Too big to buffer/cache — serve it directly, streamed.
				return t.fetch(req, host)
			}
			return nil, err
		}
		return cr.toResponse(req), nil
	}
	return t.fetch(req, host)
}

// fetch runs the governed request and returns the live (streamed) response. The
// in-flight slot is held until the response body is closed.
func (t *Transport) fetch(req *http.Request, host string) (*http.Response, error) {
	hl := t.gov.limiterFor(host)
	ctx := req.Context()
	if err := acquire(ctx, hl.inflight); err != nil {
		return nil, err
	}
	resp, err := t.do(req, hl)
	if err != nil {
		release(hl.inflight)
		return nil, err
	}
	resp.Body = &releasingBody{ReadCloser: resp.Body, release: func() { release(hl.inflight) }}
	return resp, nil
}

// fetchBuffered runs the governed request and reads the whole body into memory
// so it can be cached and replayed. The in-flight slot is released before
// returning (the body is already fully consumed).
func (t *Transport) fetchBuffered(req *http.Request, host string) (*cachedResponse, error) {
	hl := t.gov.limiterFor(host)
	ctx := req.Context()
	if err := acquire(ctx, hl.inflight); err != nil {
		return nil, err
	}
	defer release(hl.inflight)

	resp, err := t.do(req, hl)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCachedBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxCachedBody {
		// Too large to hold in memory for caching; the caller falls back to the
		// streamed path. GET is idempotent, so re-issuing it is safe.
		return nil, errBodyTooLarge
	}
	// cacheable() (checked in respCache.do) decides whether this is retained;
	// either way the current caller gets the full buffered response.
	return &cachedResponse{status: resp.StatusCode, header: resp.Header.Clone(), body: body}, nil
}

// do performs the actual request with rate limiting and 429/503 backoff.
func (t *Transport) do(req *http.Request, hl *hostLimiter) (*http.Response, error) {
	g := t.gov
	ctx := req.Context()
	attempts := g.profile.MaxRetries + 1
	// Only retry when the body can be safely re-sent.
	if req.Body != nil && req.GetBody == nil {
		attempts = 1
	}

	var resp *http.Response
	var err error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			if req.GetBody != nil {
				body, gerr := req.GetBody()
				if gerr != nil {
					return resp, nil // can't rewind; hand back the last response
				}
				req.Body = body
			}
		}
		if werr := g.waitToken(ctx, hl); werr != nil {
			return nil, werr
		}
		resp, err = t.base.RoundTrip(req)
		if err != nil {
			return nil, err
		}
		if !retryableStatus(resp.StatusCode) || attempt == attempts-1 {
			return resp, nil
		}
		delay := g.backoff(attempt, resp.Header.Get("Retry-After"))
		drain(resp)
		if serr := g.sleep(ctx, delay); serr != nil {
			return nil, serr
		}
	}
	return resp, err
}

// waitToken reserves a per-host rate token and sleeps the required time plus
// jitter.
func (g *Governor) waitToken(ctx context.Context, hl *hostLimiter) error {
	hl.mu.Lock()
	wait := hl.bucket.reserve(g.now())
	hl.mu.Unlock()
	return g.sleep(ctx, wait+g.jitter())
}

// backoff computes the delay before a retry: the larger of the server-provided
// Retry-After and an exponential backoff, plus jitter.
func (g *Governor) backoff(attempt int, retryAfter string) time.Duration {
	exp := time.Duration(float64(g.profile.BaseBackoff) * math.Pow(2, float64(attempt)))
	if exp > g.profile.MaxBackoff {
		exp = g.profile.MaxBackoff
	}
	if exp < 0 { // overflow guard
		exp = g.profile.MaxBackoff
	}
	delay := exp
	if ra := parseRetryAfter(retryAfter, g.now()); ra > delay {
		delay = ra
	}
	return delay + g.jitter()
}

// jitter returns a random delay in [0, profile.Jitter).
func (g *Governor) jitter() time.Duration {
	if g.profile.Jitter <= 0 {
		return 0
	}
	return time.Duration(g.rng() * float64(g.profile.Jitter))
}

// limiterFor returns (creating if needed) the per-host limiter.
func (g *Governor) limiterFor(host string) *hostLimiter {
	g.mu.Lock()
	defer g.mu.Unlock()
	hl := g.hosts[host]
	if hl == nil {
		inflightCap := g.profile.MaxInFlight
		if inflightCap < 1 {
			inflightCap = 1
		}
		hl = &hostLimiter{
			bucket:   newTokenBucket(g.profile.RPS, g.profile.Burst, g.now()),
			inflight: make(chan struct{}, inflightCap),
		}
		g.hosts[host] = hl
	}
	return hl
}

// --- small helpers ---

// acquire takes an in-flight slot, respecting context cancellation.
func acquire(ctx context.Context, sem chan struct{}) error {
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func release(sem chan struct{}) { <-sem }

// releasingBody frees the in-flight slot once the response body is closed.
type releasingBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *releasingBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}

// errBodyTooLarge signals that a GET response exceeded the cache buffer cap, so
// RoundTrip should serve it via the direct streamed path instead.
var errBodyTooLarge = errors.New("noisegov: response body too large to cache")

// drain reads and closes a response body so the underlying connection can be
// reused on retry.
func drain(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

func retryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable
}

// parseRetryAfter understands both the delta-seconds and the HTTP-date forms of
// the Retry-After header. It never returns more than maxRetryAfter.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0
		}
		d := time.Duration(secs) * time.Second
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	if when, err := http.ParseTime(v); err == nil {
		d := when.Sub(now)
		if d < 0 {
			return 0
		}
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	return 0
}

// canonicalHost lowercases and trims a host for use as a per-host key.
func canonicalHost(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

// isLocalHost reports whether host is loopback, "localhost"/*.localhost, or a
// literal private/link-local IP. These are never governed by default.
func isLocalHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	return false
}

// realSleep waits d, or returns early if the context is cancelled.
func realSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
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

// --- process-wide default governor ---

var (
	defaultOnce sync.Once
	defaultGov  *Governor
)

// Default returns the process-wide governor, built once from the environment
// (AUTOAR_NOISE_PROFILE / AUTOAR_NOISE_DISABLE). It is the governor used by
// WrapTransport.
func Default() *Governor {
	defaultOnce.Do(func() {
		if envDisabled(os.Getenv) {
			defaultGov = NewGovernor(ProfileBalanced, Disabled())
			return
		}
		defaultGov = NewGovernor(SelectProfile(os.Getenv))
	})
	return defaultGov
}

// WrapTransport wraps base with the process-wide default governor. A nil base
// uses http.DefaultTransport. This is the one call AutoAR's HTTP client
// constructors use to opt a client into governance.
func WrapTransport(base http.RoundTripper) http.RoundTripper {
	return Default().Wrap(base)
}
