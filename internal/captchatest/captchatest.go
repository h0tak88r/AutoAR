// Package captchatest probes whether a target's CAPTCHA / anti-bot control is
// actually enforced on the SERVER. It is a vulnerability *tester*, not a
// solver.
//
// What it does: it takes the exact request a captcha is supposed to gate (the
// one the operator captured) and replays it in a few benign variations —
//
//   - with the captcha token removed            (no_token)
//   - with the captcha token blanked out         (empty_token)
//   - with an obviously invalid token            (garbage_token)
//   - with a previously-used / stale token        (reused_token)
//   - straight at the endpoint, skipping the gate (direct_no_gate)
//
// — and reports the control as broken when the server ACCEPTS a request it
// should have rejected. That is a real, reportable finding: missing
// server-side verification, token-never-validated, token reuse, or an
// unenforced gate.
//
// What it deliberately does NOT do, and must never do: it does not solve,
// OCR, or otherwise defeat a working challenge; it integrates no solver
// service; it performs no bot-detection evasion or stealth. There is no code
// path here that reads, decodes, or answers a challenge image or a JS
// anti-bot payload. The tool only measures the server's own enforcement by
// sending crafted requests and classifying the response. (When a hunter is
// themselves blocked by a *working* captcha mid-hunt, that is handled
// elsewhere by operator take-over — never here.)
//
// Safety: callers scope-check the target (in-scope only) and validate the URL
// before building a Runner. The Runner sends only a handful of probes, hard-
// capped by MaxProbeAttempts, and throttles between them. It is not a flood,
// a brute-forcer, or a load test.
package captchatest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// GarbageToken is the obviously-invalid value sent for the garbage_token probe.
// It is human-readable on purpose so a defender reading their logs sees exactly
// what it is: a probe, not a real or guessed token.
const GarbageToken = "AUTOAR-CAPTCHA-PROBE-INVALID-TOKEN"

// MaxProbeAttempts is the hard cap on probe requests a single run may send.
// This is a vulnerability check, not a brute-forcer: a run sends at most one
// request per probe kind, and never more than this.
const MaxProbeAttempts = 8

// DefaultThrottle is the pause between probe requests when the caller does not
// set one. A run is a few requests, spaced out — never a burst.
const DefaultThrottle = 750 * time.Millisecond

// defaultBodyLimit bounds how many response bytes the runner reads per probe.
const defaultBodyLimit = 64 << 10

// excerptLimit bounds the stored response excerpt (evidence), in bytes.
const excerptLimit = 2048

// TokenLocation says where the captcha token rides in the protected request.
type TokenLocation string

const (
	TokenInForm   TokenLocation = "form"   // application/x-www-form-urlencoded body field
	TokenInJSON   TokenLocation = "json"   // top-level JSON body field
	TokenInQuery  TokenLocation = "query"  // URL query-string parameter
	TokenInHeader TokenLocation = "header" // request header
)

// ValidLocations lists the token locations the builder understands.
var ValidLocations = []TokenLocation{TokenInForm, TokenInJSON, TokenInQuery, TokenInHeader}

func (l TokenLocation) valid() bool {
	for _, v := range ValidLocations {
		if l == v {
			return true
		}
	}
	return false
}

// Target describes the captcha-gated request the operator captured, plus where
// the captcha token lives in it.
type Target struct {
	Method     string            // GET/POST/...; defaults to POST
	URL        string            // the protected endpoint
	Headers    map[string]string // headers to send as captured (Content-Type, Cookie, ...)
	Body       string            // request body as captured
	TokenParam string            // the captcha token's field / query key / header name
	TokenIn    TokenLocation     // where TokenParam lives
	UsedToken  string            // a previously-used / stale captcha token, for the reuse probe (optional)
}

// ProbeKind is one variation of the protected request.
type ProbeKind string

const (
	ProbeNoToken      ProbeKind = "no_token"       // token field removed entirely
	ProbeEmptyToken   ProbeKind = "empty_token"    // token field present but blank
	ProbeGarbageToken ProbeKind = "garbage_token"  // token field set to an invalid value
	ProbeReusedToken  ProbeKind = "reused_token"   // token field set to a previously-used token
	ProbeDirect       ProbeKind = "direct_no_gate" // endpoint hit directly, gate context stripped
)

// AllProbeKinds is every probe in a stable order.
var AllProbeKinds = []ProbeKind{ProbeNoToken, ProbeEmptyToken, ProbeGarbageToken, ProbeReusedToken, ProbeDirect}

func (k ProbeKind) known() bool {
	for _, v := range AllProbeKinds {
		if k == v {
			return true
		}
	}
	return false
}

// findingTitle is the reportable title when a probe of this kind is ACCEPTED
// by the server (i.e. the control is broken for that case).
func (k ProbeKind) findingTitle() string {
	switch k {
	case ProbeNoToken:
		return "CAPTCHA token not verified server-side — request accepted with the token removed"
	case ProbeEmptyToken:
		return "CAPTCHA token not verified server-side — request accepted with an empty token"
	case ProbeGarbageToken:
		return "CAPTCHA token accepted without validation — request accepted with an arbitrary/garbage token"
	case ProbeReusedToken:
		return "CAPTCHA token reuse accepted — a previously-used token was replayed and accepted"
	case ProbeDirect:
		return "CAPTCHA gate not enforced — the protected endpoint is reachable directly, skipping the challenge"
	default:
		return string(k)
	}
}

// DefaultProbeKinds is the set of probes to run for t: every kind, minus the
// reuse probe when no previously-used token was supplied.
func DefaultProbeKinds(t Target) []ProbeKind {
	out := make([]ProbeKind, 0, len(AllProbeKinds))
	for _, k := range AllProbeKinds {
		if k == ProbeReusedToken && strings.TrimSpace(t.UsedToken) == "" {
			continue
		}
		out = append(out, k)
	}
	return out
}

// ── Pure probe-request builders ─────────────────────────────────────────────

// BuildRequest builds the HTTP request for one probe from t. It is pure: it
// reads t, mutates nothing, and performs no I/O. An error means the probe is
// not applicable (e.g. reused_token with no UsedToken) or the captured request
// is malformed.
func BuildRequest(ctx context.Context, t Target, kind ProbeKind) (*http.Request, error) {
	if !kind.known() {
		return nil, fmt.Errorf("unknown probe kind %q", kind)
	}
	if strings.TrimSpace(t.URL) == "" {
		return nil, fmt.Errorf("target URL is required")
	}
	if strings.TrimSpace(t.TokenParam) == "" {
		return nil, fmt.Errorf("token parameter name is required")
	}
	if !t.TokenIn.valid() {
		return nil, fmt.Errorf("token location %q must be one of form, json, query, header", t.TokenIn)
	}
	if kind == ProbeReusedToken && strings.TrimSpace(t.UsedToken) == "" {
		return nil, fmt.Errorf("reused_token probe needs a previously-used token (used_token)")
	}

	method := strings.ToUpper(strings.TrimSpace(t.Method))
	if method == "" {
		method = http.MethodPost
	}

	// Copy headers so the builder stays pure.
	headers := map[string]string{}
	for k, v := range t.Headers {
		headers[k] = v
	}

	reqURL := t.URL
	body := t.Body

	// What value (if any) the token field should carry for this probe.
	// setToken=false means "remove the field entirely".
	tokenValue, setToken := probeTokenValue(t, kind)

	switch t.TokenIn {
	case TokenInQuery:
		u, err := url.Parse(reqURL)
		if err != nil {
			return nil, fmt.Errorf("invalid URL: %w", err)
		}
		q := u.Query()
		if setToken {
			q.Set(t.TokenParam, tokenValue)
		} else {
			q.Del(t.TokenParam)
		}
		u.RawQuery = q.Encode()
		reqURL = u.String()
	case TokenInForm:
		vals, err := url.ParseQuery(body)
		if err != nil {
			return nil, fmt.Errorf("body is not a valid urlencoded form: %w", err)
		}
		if setToken {
			vals.Set(t.TokenParam, tokenValue)
		} else {
			vals.Del(t.TokenParam)
		}
		body = vals.Encode()
	case TokenInJSON:
		obj := map[string]any{}
		if strings.TrimSpace(body) != "" {
			if err := json.Unmarshal([]byte(body), &obj); err != nil {
				return nil, fmt.Errorf("body is not a valid JSON object: %w", err)
			}
		}
		if setToken {
			obj[t.TokenParam] = tokenValue
		} else {
			delete(obj, t.TokenParam)
		}
		b, err := json.Marshal(obj)
		if err != nil {
			return nil, err
		}
		body = string(b)
	case TokenInHeader:
		if setToken {
			headers[t.TokenParam] = tokenValue
		} else {
			delete(headers, canonicalHeaderKey(headers, t.TokenParam))
		}
	}

	// The direct_no_gate probe also sheds the session/gate context an honest
	// client would only have after passing the challenge: cookies and the
	// captcha header. It measures whether the endpoint is reachable at all
	// without having gone through the gate.
	if kind == ProbeDirect {
		for k := range headers {
			lk := strings.ToLower(k)
			if lk == "cookie" || strings.EqualFold(k, t.TokenParam) {
				delete(headers, k)
			}
		}
	}

	var bodyReader io.Reader
	if body != "" {
		bodyReader = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

// probeTokenValue returns the token value a probe should carry and whether the
// field should be present at all.
func probeTokenValue(t Target, kind ProbeKind) (value string, present bool) {
	switch kind {
	case ProbeNoToken, ProbeDirect:
		return "", false
	case ProbeEmptyToken:
		return "", true
	case ProbeGarbageToken:
		return GarbageToken, true
	case ProbeReusedToken:
		return t.UsedToken, true
	default:
		return "", false
	}
}

// canonicalHeaderKey finds the actual key in headers that matches name
// case-insensitively, so delete removes it regardless of casing.
func canonicalHeaderKey(headers map[string]string, name string) string {
	for k := range headers {
		if strings.EqualFold(k, name) {
			return k
		}
	}
	return name
}

// ── Pure verdict logic ──────────────────────────────────────────────────────

// Classifier decides whether a probe response means the server ACCEPTED a
// request it should have rejected. The zero value accepts any 2xx status.
type Classifier struct {
	// AcceptStatuses, when non-empty, is the exact set of status codes that
	// count as "accepted". When empty, any 2xx status counts.
	AcceptStatuses map[int]bool
	// RejectBodyRe, when set and it matches the body, forces the verdict to
	// "rejected" regardless of status (e.g. a captcha-failed error rendered
	// behind a 200).
	RejectBodyRe *regexp.Regexp
	// AcceptBodyRe, when set, additionally requires the body to match for the
	// verdict to be "accepted".
	AcceptBodyRe *regexp.Regexp
}

// Accepted reports whether (status, body) means the server honored the request.
func (c Classifier) Accepted(status int, body string) bool {
	if c.RejectBodyRe != nil && c.RejectBodyRe.MatchString(body) {
		return false
	}
	ok := false
	if len(c.AcceptStatuses) > 0 {
		ok = c.AcceptStatuses[status]
	} else {
		ok = status >= 200 && status <= 299
	}
	if !ok {
		return false
	}
	if c.AcceptBodyRe != nil && !c.AcceptBodyRe.MatchString(body) {
		return false
	}
	return true
}

// ── Results ─────────────────────────────────────────────────────────────────

// ProbeResult is the outcome of one probe.
type ProbeResult struct {
	Kind        ProbeKind `json:"kind"`
	Description string    `json:"description"`
	Sent        bool      `json:"sent"`
	Skipped     string    `json:"skipped,omitempty"`
	Method      string    `json:"method,omitempty"`
	URL         string    `json:"url,omitempty"`
	Status      int       `json:"status,omitempty"`
	BodyExcerpt string    `json:"body_excerpt,omitempty"`
	Accepted    bool      `json:"accepted"`
	Bug         bool      `json:"bug"`
	Finding     string    `json:"finding,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// Report is the result of a full run.
type Report struct {
	Target     string        `json:"target"`
	AttemptCap int           `json:"attempt_cap"`
	Attempts   int           `json:"attempts"`
	Probes     []ProbeResult `json:"probes"`
	Bugs       []string      `json:"bugs,omitempty"`
	Vulnerable bool          `json:"vulnerable"`
	Summary    string        `json:"summary"`
	Note       string        `json:"note"`
}

const reportNote = "This tool probes whether the SERVER enforces its own CAPTCHA/anti-bot control. " +
	"It does NOT solve, OCR, or defeat a working challenge, and integrates no solver service. " +
	"A 'bug' here means the server accepted a request it should have rejected."

// probeDescription is a short, honest description of what each probe sends.
func probeDescription(k ProbeKind) string {
	switch k {
	case ProbeNoToken:
		return "replay the protected request with the captcha token field removed"
	case ProbeEmptyToken:
		return "replay the protected request with an empty captcha token"
	case ProbeGarbageToken:
		return "replay the protected request with an arbitrary/garbage captcha token"
	case ProbeReusedToken:
		return "replay the protected request with a previously-used captcha token"
	case ProbeDirect:
		return "send the request straight to the endpoint with the gate context (cookies/captcha header) stripped"
	default:
		return string(k)
	}
}

// ── Runner (sends the probes) ───────────────────────────────────────────────

// Runner executes probes against a Target. The HTTP client is injected so the
// caller controls transport security (the MCP tool passes an SSRF-guarded,
// public-only client; tests pass a plain client for a local fake server).
type Runner struct {
	Client      *http.Client
	Classifier  Classifier
	MaxAttempts int                 // clamped to [1, MaxProbeAttempts]
	Throttle    time.Duration       // pause between requests
	BodyLimit   int64               // max response bytes read (default defaultBodyLimit)
	Sleep       func(time.Duration) // injectable for tests; default time.Sleep
}

// Run executes the given probe kinds (or DefaultProbeKinds when none are
// given), honoring the attempt cap and throttle, and returns a Report. A nil
// kinds slice runs the defaults. Probe build errors are recorded per-probe and
// do not count against the attempt cap.
func (r Runner) Run(ctx context.Context, t Target, kinds []ProbeKind) (*Report, error) {
	if r.Client == nil {
		return nil, fmt.Errorf("captchatest: Runner.Client is required")
	}
	if len(kinds) == 0 {
		kinds = DefaultProbeKinds(t)
	}
	attemptCap := r.MaxAttempts
	if attemptCap <= 0 || attemptCap > MaxProbeAttempts {
		attemptCap = MaxProbeAttempts
	}
	bodyLimit := r.BodyLimit
	if bodyLimit <= 0 {
		bodyLimit = defaultBodyLimit
	}
	sleep := r.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}

	rep := &Report{
		Target:     t.URL,
		AttemptCap: attemptCap,
		Note:       reportNote,
	}

	for _, kind := range kinds {
		pr := ProbeResult{Kind: kind, Description: probeDescription(kind)}

		// Build first: a build error (e.g. no used_token) is not a sent request.
		req, err := BuildRequest(ctx, t, kind)
		if err != nil {
			pr.Error = err.Error()
			rep.Probes = append(rep.Probes, pr)
			continue
		}

		// Enforce the hard cap: once reached, remaining probes are skipped,
		// not sent. This keeps a run to a handful of requests by design.
		if rep.Attempts >= attemptCap {
			pr.Skipped = fmt.Sprintf("attempt cap reached (%d)", attemptCap)
			rep.Probes = append(rep.Probes, pr)
			continue
		}

		// Throttle between requests (never before the first).
		if rep.Attempts > 0 && r.Throttle > 0 {
			sleep(r.Throttle)
		}

		pr.Method = req.Method
		pr.URL = req.URL.String()
		rep.Attempts++
		pr.Sent = true

		resp, err := r.Client.Do(req)
		if err != nil {
			pr.Error = err.Error()
			rep.Probes = append(rep.Probes, pr)
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
		_ = resp.Body.Close()
		body := string(raw)

		pr.Status = resp.StatusCode
		pr.BodyExcerpt = excerpt(body)
		pr.Accepted = r.Classifier.Accepted(resp.StatusCode, body)
		pr.Bug = pr.Accepted
		if pr.Bug {
			pr.Finding = kind.findingTitle()
			rep.Bugs = append(rep.Bugs, pr.Finding)
		}
		rep.Probes = append(rep.Probes, pr)
	}

	sort.Strings(rep.Bugs)
	rep.Vulnerable = len(rep.Bugs) > 0
	rep.Summary = summarize(rep)
	return rep, nil
}

func excerpt(body string) string {
	if len(body) <= excerptLimit {
		return body
	}
	return body[:excerptLimit] + fmt.Sprintf("… (%d bytes total, truncated)", len(body))
}

func summarize(rep *Report) string {
	sent := 0
	for _, p := range rep.Probes {
		if p.Sent {
			sent++
		}
	}
	if rep.Vulnerable {
		return fmt.Sprintf("CAPTCHA/anti-bot control is NOT enforced server-side: %d of %d probe(s) were accepted when they should have been rejected.",
			len(rep.Bugs), sent)
	}
	return fmt.Sprintf("No server-side enforcement flaw found: the server rejected all %d probe(s) (crafted requests that should fail).", sent)
}
