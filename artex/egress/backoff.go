package egress

import (
	"context"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TargetBackoffEnv turns the per-host backoff off ("0", "off", "false", "no").
const TargetBackoffEnv = "ARTEX_TARGET_BACKOFF"

const (
	backoffMaxLevel = 4
	backoffGap      = 100 * time.Millisecond // between two requests at level 1, doubled per level
	backoffHold     = time.Second            // pause without a Retry-After at level 1, doubled per level
	backoffMaxHold  = 30 * time.Second       // bound of a Retry-After, and of the wait of one request
	backoffRecover  = 20                     // answers without a limit that lower the level
	backoffDecay    = 30 * time.Second       // time without a limit that lowers the level
)

// Backoff slows the requests to a host that said it receives too many. It does
// nothing to a host until that host answers with a rate limit (Limited). The
// host then gets a pause (its Retry-After, bounded) and after it one request per
// gap. A limit that comes back after the pause doubles the gap; answers without
// one, or time, lower it again until the host is forgotten. It is independent
// of the noise profile, which sets a rate before any answer is known.
type Backoff struct {
	mu    sync.Mutex
	hosts map[string]*backoffHost
	now   func() time.Time
}

type backoffHost struct {
	level   int
	until   time.Time // end of the pause
	next    time.Time // earliest send of the next request
	changed time.Time // last limit or change of level
	good    int       // answers without a limit since then
}

// NewBackoff returns a Backoff, nil when ARTEX_TARGET_BACKOFF turns it off. A
// nil Backoff never waits.
func NewBackoff() *Backoff {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(TargetBackoffEnv))) {
	case "0", "off", "false", "no":
		return nil
	}
	return &Backoff{hosts: map[string]*backoffHost{}, now: time.Now}
}

// host returns the state of key after the levels that time took off, nil when
// none is left. b.mu is held.
func (b *Backoff) host(key string, now time.Time) *backoffHost {
	h := b.hosts[key]
	if h == nil {
		return nil
	}
	from := h.changed
	if h.until.After(from) {
		from = h.until
	}
	if steps := int(now.Sub(from) / backoffDecay); steps > 0 {
		h.level -= steps
		h.changed = from.Add(time.Duration(steps) * backoffDecay)
		h.good = 0
	}
	if h.level <= 0 {
		delete(b.hosts, key)
		return nil
	}
	return h
}

// Limited records a rate limit answered by the host. The answers to requests
// that were already under way when the pause began do not raise the level.
func (b *Backoff) Limited(key string, header http.Header) {
	if b == nil || key == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	h := b.host(key, now)
	if h == nil {
		for k := range b.hosts {
			b.host(k, now) // forget the hosts that recovered
		}
		h = &backoffHost{level: 1}
		b.hosts[key] = h
	} else if now.After(h.until) {
		h.level = min(h.level+1, backoffMaxLevel)
	}
	hold := backoffHold << (h.level - 1)
	if d, ok := RetryAfter(header, now); ok {
		hold = min(max(d, backoffHold), backoffMaxHold)
	}
	if until := now.Add(hold); until.After(h.until) {
		h.until = until
	}
	h.changed, h.good = now, 0
}

// Answered records an answer of the host without a rate limit.
func (b *Backoff) Answered(key string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	h := b.host(key, now)
	if h == nil || !now.After(h.until) {
		return
	}
	if h.good++; h.good < backoffRecover {
		return
	}
	h.level--
	h.changed, h.good = now, 0
	if h.level == 0 {
		delete(b.hosts, key)
	}
}

// Wait holds one request to the host for its pause and its turn, at most
// backoffMaxHold: past it the request goes out, so nothing is lost or blocked
// for good. An error means that ctx ended first.
func (b *Backoff) Wait(ctx context.Context, key string) error {
	if b == nil {
		return nil
	}
	var deadline time.Time
	for {
		b.mu.Lock()
		now := b.now()
		h := b.host(key, now)
		first := deadline.IsZero()
		// After the first wait, only a pause that began meanwhile holds it again.
		if h == nil || !first && (!h.until.After(now) || !now.Before(deadline)) {
			b.mu.Unlock()
			return nil
		}
		if first {
			deadline = now.Add(backoffMaxHold)
		}
		turn := now
		for _, t := range []time.Time{h.until, h.next} {
			if t.After(turn) {
				turn = t
			}
		}
		if turn.After(deadline) {
			turn = deadline
		} else {
			h.next = turn.Add(backoffGap << (h.level - 1))
		}
		b.mu.Unlock()
		if err := sleep(ctx, turn.Sub(now)); err != nil {
			return err
		}
	}
}

// RetryAfter reads a Retry-After header: seconds or an HTTP date. The value is as
// the target wrote it, so a caller sets its own bound.
func RetryAfter(h http.Header, now time.Time) (time.Duration, bool) {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0, false
	}
	if strings.Trim(v, "0123456789") == "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n > int64(math.MaxInt64/time.Second) {
			return math.MaxInt64, true
		}
		return time.Duration(n) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0), true
	}
	return 0, false
}

var rateLimitTextRe = regexp.MustCompile(`(?i)\b(?:too many requests|rate[ -]?limit(?:ed|ing)?|request limit exceeded)\b`)

// RateLimited reports whether an answer is a rate limit: a 429, a 503 with a
// Retry-After, a JS bot checkpoint, or a 403/503 whose text says so. A plain 403
// is not one: it is also how a WAF answers one payload and how an application
// answers a missing right.
func RateLimited(status int, header http.Header, body []byte) bool {
	if status == http.StatusTooManyRequests {
		return true
	}
	if status != http.StatusForbidden && status != http.StatusServiceUnavailable {
		return false
	}
	if status == http.StatusServiceUnavailable && strings.TrimSpace(header.Get("Retry-After")) != "" {
		return true
	}
	if len(body) > maxCheckpointBodyPrefix {
		body = body[:maxCheckpointBodyPrefix]
	}
	if _, ok := DetectBotCheckpoint(status, header, string(body)); ok {
		return true
	}
	return rateLimitTextRe.Match(body)
}
