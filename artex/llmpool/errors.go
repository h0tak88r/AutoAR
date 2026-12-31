package llmpool

import (
	"errors"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// maxRateLimitCooldown bounds any Retry-After derived cooldown so a single
// rate-limit response can never bench a profile for an extended period.
const maxRateLimitCooldown = 2 * time.Minute

type retryAfterError interface {
	RetryAfter() time.Duration
}

// isRateLimitFailure reports whether err is a transient rate-limit or
// concurrency-overload error (such as HTTP 429 or 529) that should use the
// dedicated rate-limit circuit-breaker policy rather than tripping on a brief
// concurrency burst. Deterministic billing, quota, or auth failures always
// return false so hard failures still trip immediately.
func isRateLimitFailure(err error) bool {
	if err == nil || isHardFailure(err) {
		return false
	}
	code := statusOf(err)
	if code == 429 || code == 529 {
		return true
	}
	// Only inspect body markers for transport/in-stream errors (code == 0) or
	// gateway overload responses (503) so a 400 or 500 that echoes prompt text
	// is never misclassified as a rate limit.
	if code != 0 && code != 503 {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, marker := range []string{
		"too many concurrent requests",
		"too many requests",
		"rate limit",
		"rate_limit_exceeded",
		"rate_limit_error",
		"ratelimit",
		"overloaded_error",
		"concurrency limit",
		"concurrent requests limit",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

var (
	retryAfterMSRE   = regexp.MustCompile(`(?i)(?:retry[_\s-]*after[_\s-]*ms|retryafterms)["']?\s*[:=]\s*["']?(\d+(?:\.\d+)?)`)
	retryAfterKeyRE  = regexp.MustCompile(`(?i)(?:retry[_\s-]*after|retryafter)["']?\s*[:=]\s*["']?(\d+(?:\.\d+)?)\s*(ms|msec|milliseconds?|s|sec|seconds?|m|min|minutes?)?\b`)
	retryAfterDateRE = regexp.MustCompile(`(?i)retry-after\s*:\s*([A-Za-z]{3},\s*\d{1,2}\s+[A-Za-z]{3}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+GMT)`)
	retryAfterHintRE = regexp.MustCompile(`(?i)(?:try\s+again\s+in|retry\s+(?:again\s+)?(?:in|after)|please\s+wait)\s+(\d+(?:\.\d+)?)\s*(ms|msec|milliseconds?|s|sec|seconds?|m|min|minutes?)\b`)
)

// parseRetryAfter extracts a bounded Retry-After hint from err when surfaced
// via a typed RetryAfter() method or structured error text. Returns 0 when
// absent or non-positive, and caps the result at maxRateLimitCooldown.
func parseRetryAfter(err error) time.Duration {
	if err == nil {
		return 0
	}
	var ra retryAfterError
	if errors.As(err, &ra) {
		return clampRetryAfter(ra.RetryAfter())
	}
	msg := err.Error()
	if m := retryAfterMSRE.FindStringSubmatch(msg); len(m) >= 2 {
		return parseDurationUnit(m[1], "ms", time.Millisecond)
	}
	if m := retryAfterKeyRE.FindStringSubmatch(msg); len(m) >= 2 {
		unit := ""
		if len(m) >= 3 {
			unit = m[2]
		}
		return parseDurationUnit(m[1], unit, time.Second)
	}
	if m := retryAfterDateRE.FindStringSubmatch(msg); len(m) >= 2 {
		if t, parseErr := http.ParseTime(m[1]); parseErr == nil {
			return clampRetryAfter(time.Until(t))
		}
	}
	if m := retryAfterHintRE.FindStringSubmatch(msg); len(m) >= 3 {
		return parseDurationUnit(m[1], m[2], time.Second)
	}
	return 0
}

func parseDurationUnit(valStr, unit string, defaultUnit time.Duration) time.Duration {
	val, err := strconv.ParseFloat(valStr, 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 {
		return 0
	}
	scale := defaultUnit
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "":
		scale = defaultUnit
	case "ms", "msec", "millisecond", "milliseconds":
		scale = time.Millisecond
	case "s", "sec", "second", "seconds":
		scale = time.Second
	case "m", "min", "minute", "minutes":
		scale = time.Minute
	default:
		return 0
	}
	ns := val * float64(scale)
	if ns >= float64(maxRateLimitCooldown) {
		return maxRateLimitCooldown
	}
	return clampRetryAfter(time.Duration(ns))
}

func clampRetryAfter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	if d > maxRateLimitCooldown {
		return maxRateLimitCooldown
	}
	return d
}
