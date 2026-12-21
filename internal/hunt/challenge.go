package hunt

// Operator take-over on a bot-challenge / CAPTCHA.
//
// When a Hunt Run's browser/worker flow walks into a human-verification wall
// (reCAPTCHA, hCaptcha, Cloudflare Turnstile, a Cloudflare interstitial, or a
// plain "verify you are human" page), the agent must NOT try to get past it.
// It stops, the engine PAUSES the run into the operator_needed state, and a
// human operator solves the challenge by hand and resumes the run.
//
// HARD RULE — human-in-the-loop ONLY. This file only DETECTS a challenge so the
// run can pause. There is deliberately NO solver, no OCR, no challenge-token
// reuse, no third-party CAPTCHA-solving service, and no bot-detection evasion,
// and there must never be one: the agent never defeats the challenge itself.
// TestNoAutoSolvePath guards that this file (and the package) stays detect-only.
//
// (Testing a target's CAPTCHA for a bypass *vulnerability* is a separate, manual
// activity a hunter does on purpose and reports as a finding — that is not this
// feature. This feature is purely "the tool hit someone else's bot-wall mid-hunt
// and should hand control to the human".)

import (
	"errors"
	"strings"
)

// ErrOperatorNeeded is the sentinel the engine recognizes to pause a run for a
// human operator. It is a pause, not a failure.
var ErrOperatorNeeded = errors.New("hunt: operator needed to solve a bot-challenge (human-in-the-loop only; never auto-solved)")

// BotChallenge describes a detected human-verification challenge. It records
// only what kind of wall was hit and the marker that gave it away — never any
// attempt to characterize how to defeat it.
type BotChallenge struct {
	// Kind is the challenge family: recaptcha | hcaptcha | turnstile |
	// cloudflare | generic.
	Kind string `json:"kind"`
	// Marker is the exact (lower-cased) marker text that matched, for evidence.
	Marker string `json:"marker"`
}

// OperatorNeededError wraps a detected challenge as an error the engine handles
// by pausing the run. Unwraps to ErrOperatorNeeded.
type OperatorNeededError struct {
	Challenge BotChallenge
}

func (e *OperatorNeededError) Error() string {
	if e == nil {
		return ErrOperatorNeeded.Error()
	}
	return "hunt: operator needed — hit a " + e.Challenge.Kind + " bot-challenge (marker: " + e.Challenge.Marker + ")"
}

// Unwrap lets errors.Is(err, ErrOperatorNeeded) match.
func (e *OperatorNeededError) Unwrap() error { return ErrOperatorNeeded }

// challengeMarker pairs a lower-cased substring to look for with the challenge
// family it indicates. Order matters only for which Kind is reported when more
// than one matches; detection itself is "any marker present".
type challengeMarker struct {
	kind   string
	marker string
}

// challengeMarkers is the catalogue of common bot-challenge / CAPTCHA signatures
// found in page content (HTML, scripts, visible text) or a challenge URL. These
// are DETECTION signatures only — nothing here is a key, token, or step toward
// solving a challenge.
var challengeMarkers = []challengeMarker{
	// Google reCAPTCHA (v2/v3/enterprise).
	{"recaptcha", "g-recaptcha"},
	{"recaptcha", "grecaptcha"},
	{"recaptcha", "www.google.com/recaptcha"},
	{"recaptcha", "recaptcha/api.js"},
	{"recaptcha", "recaptcha.net"},
	// hCaptcha.
	{"hcaptcha", "h-captcha"},
	{"hcaptcha", "hcaptcha.com"},
	{"hcaptcha", "js.hcaptcha.com"},
	// Cloudflare Turnstile.
	{"turnstile", "cf-turnstile"},
	{"turnstile", "challenges.cloudflare.com/turnstile"},
	{"turnstile", "challenges.cloudflare.com/turnstile/v0"},
	// Cloudflare interstitial / managed challenge / "Just a moment…".
	{"cloudflare", "/cdn-cgi/challenge-platform/"},
	{"cloudflare", "cf_chl_opt"},
	{"cloudflare", "cf-chl-"},
	{"cloudflare", "just a moment"},
	{"cloudflare", "checking if the site connection is secure"},
	{"cloudflare", "attention required! | cloudflare"},
	{"cloudflare", "enable javascript and cookies to continue"},
	// Generic human-verification wording (vendor-independent).
	{"generic", "verify you are human"},
	{"generic", "verify you are a human"},
	{"generic", "verifying you are human"},
	{"generic", "confirm you are human"},
	{"generic", "are you a robot"},
	{"generic", "i'm not a robot"},
	{"generic", "i am not a robot"},
	{"generic", "complete the captcha"},
	{"generic", "please complete the security check"},
	{"generic", "complete the security check to access"},
	{"generic", "unusual traffic from your computer"},
	{"generic", "prove you are not a robot"},
	{"generic", "press and hold to confirm you are a human"},
	{"generic", "captcha-delivery.com"}, // DataDome challenge host
	{"generic", "px-captcha"},           // PerimeterX / HUMAN challenge
	// A bare widget attribute (reCAPTCHA/hCaptcha share it) — last-resort, vendor
	// unknown, so it is reported generic.
	{"generic", "data-sitekey"},
}

// DetectBotChallenge reports whether content looks like a bot-challenge /
// CAPTCHA page and, if so, what kind. content may be HTML, visible page text, a
// URL, or the raw observations an agent reported. Matching is a case-insensitive
// substring scan. This is pure detection: it changes nothing and never tries to
// pass the challenge.
func DetectBotChallenge(content string) (BotChallenge, bool) {
	lc := strings.ToLower(content)
	if strings.TrimSpace(lc) == "" {
		return BotChallenge{}, false
	}
	for _, m := range challengeMarkers {
		if strings.Contains(lc, m.marker) {
			return BotChallenge{Kind: m.kind, Marker: m.marker}, true
		}
	}
	return BotChallenge{}, false
}

// OperatorNeededMessage builds the operator-facing message surfaced in the run
// state, the Discord notification, and the run-graph. It tells the human what to
// do — solve the challenge manually in a browser, then resume — and is explicit
// that the tool did not and will not try to solve it.
func OperatorNeededMessage(target string, ch BotChallenge) string {
	host := strings.TrimSpace(target)
	if host == "" {
		host = "the target"
	}
	kind := ch.Kind
	if kind == "" {
		kind = "bot"
	}
	return "Hunt paused: hit a " + kind + " challenge on " + host +
		" (marker: " + ch.Marker + "). The agent did not attempt to solve or bypass it. " +
		"A human operator must solve the challenge manually in a browser, then resume the run."
}
