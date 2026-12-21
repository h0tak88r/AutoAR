package noisegov

import (
	"strings"
	"time"
)

// Profile is a named politeness preset: how hard the governor is allowed to
// lean on a single host. Rates are per-host, not global, so hunting many hosts
// in parallel stays fast while no individual host is hammered.
type Profile struct {
	Name string

	// RPS is the steady-state request rate per host (tokens/second). 0 disables
	// rate limiting.
	RPS float64
	// Burst is the token-bucket capacity: how many requests may go out back to
	// back after an idle period before the RPS ceiling applies.
	Burst int
	// MaxInFlight caps concurrent in-flight requests per host.
	MaxInFlight int
	// Jitter is the maximum random delay added before each request, so traffic
	// does not arrive on a perfectly regular (bot-like) cadence.
	Jitter time.Duration

	// MaxRetries is how many times a 429/503 is retried (0 = single attempt).
	MaxRetries int
	// BaseBackoff seeds the exponential backoff (base * 2^attempt).
	BaseBackoff time.Duration
	// MaxBackoff caps the exponential backoff per attempt.
	MaxBackoff time.Duration

	// CacheTTL, when > 0, enables the optional GET dedup/short cache: identical
	// concurrent GETs collapse into one request, and a GET response is reused
	// for this long. 0 disables caching entirely (the safe default — scanners
	// that expect a fresh response every time are unaffected).
	CacheTTL time.Duration
}

// The built-in profiles. There is deliberately no unthrottled profile, and the
// higher-throughput "fast" profile is capped modestly and is never the default.
var (
	// ProfileQuiet is the gentlest preset (~2 rps/host) for sensitive targets.
	ProfileQuiet = Profile{
		Name:        "quiet",
		RPS:         2,
		Burst:       2,
		MaxInFlight: 2,
		Jitter:      200 * time.Millisecond,
		MaxRetries:  5,
		BaseBackoff: time.Second,
		MaxBackoff:  30 * time.Second,
		CacheTTL:    0,
	}

	// ProfileBalanced (~5 rps/host) is the default: polite but productive.
	ProfileBalanced = Profile{
		Name:        "balanced",
		RPS:         5,
		Burst:       5,
		MaxInFlight: 4,
		Jitter:      100 * time.Millisecond,
		MaxRetries:  5,
		BaseBackoff: time.Second,
		MaxBackoff:  30 * time.Second,
		CacheTTL:    0,
	}

	// ProfileFast (~10 rps/host) is the most aggressive preset on offer. It is
	// still throttled and in-flight capped, and is NEVER selected by default —
	// an operator must opt in explicitly via AUTOAR_NOISE_PROFILE=fast.
	ProfileFast = Profile{
		Name:        "fast",
		RPS:         10,
		Burst:       10,
		MaxInFlight: 8,
		Jitter:      50 * time.Millisecond,
		MaxRetries:  5,
		BaseBackoff: time.Second,
		MaxBackoff:  30 * time.Second,
		CacheTTL:    0,
	}
)

// DefaultProfileName is the profile used when none is configured.
const DefaultProfileName = "balanced"

// ProfileEnvVar is the environment variable that selects the active profile.
const ProfileEnvVar = "AUTOAR_NOISE_PROFILE"

// DisableEnvVar, set to "1"/"true", turns the governor into a pass-through
// (no throttling). A safety valve for debugging — not a way to ship aggression.
const DisableEnvVar = "AUTOAR_NOISE_DISABLE"

// ProfileByName returns the named built-in profile. Matching is
// case-insensitive and whitespace-trimmed. An unknown or empty name falls back
// to the balanced default, and ok reports whether the name matched a profile.
func ProfileByName(name string) (Profile, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "quiet":
		return ProfileQuiet, true
	case "balanced", "":
		return ProfileBalanced, true
	case "fast":
		return ProfileFast, true
	default:
		return ProfileBalanced, false
	}
}

// SelectProfile picks the active profile from the environment (via the supplied
// getenv, so it is testable). An unset, empty, or unrecognised value yields the
// balanced default — the governor is never silently disabled or made aggressive
// by a typo.
func SelectProfile(getenv func(string) string) Profile {
	p, _ := ProfileByName(getenv(ProfileEnvVar))
	return p
}

// envDisabled reports whether the governor should run in pass-through mode.
func envDisabled(getenv func(string) string) bool {
	switch strings.ToLower(strings.TrimSpace(getenv(DisableEnvVar))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
