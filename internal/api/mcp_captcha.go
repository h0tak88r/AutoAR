package api

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/captchatest"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// ─────────────────────────────────────────────────────────────────────────────
// captcha_bypass_test MCP tool — CAPTCHA / anti-bot *enforcement* tester.
//
// It checks whether a target's CAPTCHA/anti-bot control is actually verified on
// the SERVER. Given the captcha-gated request the operator captured, it replays
// it in benign variations — token removed, token blank, garbage token, a
// previously-used token, and straight-at-the-endpoint — and reports a finding
// when the server ACCEPTS a request it should have rejected (missing server-
// side verification, token-never-validated, token reuse, or an unenforced gate).
//
// It does NOT solve, OCR, or defeat a working challenge, and it has no solver
// service and no evasion/stealth. See internal/captchatest for the enforced
// no-solver guarantee (TestNoSolverOrOCRCodePath).
//
// Safety: the target host must be IN SCOPE (triageScopeFor == "in"); the URL
// must be public (SSRF guard); and the run is a handful of throttled probes,
// hard-capped by captchatest.MaxProbeAttempts — never a flood or brute-force.
// ─────────────────────────────────────────────────────────────────────────────

var mcpCaptchaTool = mcpTool{
	Name: "captcha_bypass_test",
	Description: "CAPTCHA / anti-bot ENFORCEMENT tester: checks whether the SERVER verifies its own captcha, and reports the flaw. " +
		"It does NOT solve, OCR, or defeat a working challenge (no solver service, no evasion). " +
		"Give it the captcha-gated request you captured — url, method, body, headers, and where the token rides (token_param + token_in: form|json|query|header). " +
		"It replays that request with the token removed (no_token), blank (empty_token), garbage (garbage_token), a previously-used token (reused_token, needs used_token), and straight at the endpoint with the gate context stripped (direct_no_gate), then flags every variation the server ACCEPTS when it should have rejected it. " +
		"In-scope hosts only; a few throttled probes, hard-capped (no flood/brute-force). " +
		"Classify acceptance with accept_status / accept_regex / reject_regex when a 2xx alone is ambiguous.",
	InputSchema: obj(map[string]any{
		"url":           strProp("the captcha-protected endpoint URL (the request the captcha is supposed to gate). Must be in scope and public"),
		"method":        strProp("HTTP method of the protected request (default POST)"),
		"token_param":   strProp("name of the captcha token field/param/header in the request (e.g. g-recaptcha-response, cf-turnstile-response, h-captcha-response)"),
		"token_in":      strProp("where the token rides: form (urlencoded body field) | json (top-level JSON body field) | query (URL param) | header"),
		"body":          strProp("the protected request body exactly as captured (urlencoded form or JSON, matching token_in)"),
		"headers":       strArrProp("request headers as \"Name: Value\" strings, as captured (Content-Type, Cookie, auth, etc.)"),
		"used_token":    strProp("a previously-used / stale captcha token value — enables the reused_token probe (token-reuse check)"),
		"probes":        strArrProp("which probes to run: no_token | empty_token | garbage_token | reused_token | direct_no_gate (default: all applicable)"),
		"accept_status": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "status codes that count as the server ACCEPTING the request (default: any 2xx)"},
		"accept_regex":  strProp("optional regex the response body must match for 'accepted' (e.g. a success marker)"),
		"reject_regex":  strProp("optional regex that marks a REJECTED response (e.g. 'captcha', 'verification failed') — overrides status, so a soft-fail 200 is not a false positive"),
		"max_attempts":  intProp(fmt.Sprintf("hard cap on probe requests actually sent (1-%d, default %d)", captchatest.MaxProbeAttempts, captchatest.MaxProbeAttempts)),
		"throttle_ms":   intProp("pause between probe requests in milliseconds (default 750, max 5000)"),
	}, "url", "token_param", "token_in"),
}

func init() {
	mcpTools = append(mcpTools, mcpCaptchaTool)
	mcpMemberTools["captcha_bypass_test"] = true
	mcpRoleTools["captcha_bypass_test"] = mcpCaptchaBypassTest
}

// mcpCaptchaBypassTest runs the captcha-enforcement probes. role/base are
// unused; actor is for the audit record.
func mcpCaptchaBypassTest(role, actor, base string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	getInt := func(k string, def int) int {
		if f, ok := args[k].(float64); ok {
			return int(f)
		}
		return def
	}
	getStrs := func(k string) []string {
		raw, _ := args[k].([]any)
		var out []string
		for _, x := range raw {
			if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}

	rawURL := getStr("url")
	if rawURL == "" {
		return mcpErr(fmt.Errorf("url is required (the captcha-protected endpoint)"))
	}
	tokenParam := getStr("token_param")
	if tokenParam == "" {
		return mcpErr(fmt.Errorf("token_param is required (the captcha token's field/param/header name)"))
	}
	tokenIn := captchatest.TokenLocation(strings.ToLower(getStr("token_in")))
	validLoc := false
	for _, v := range captchatest.ValidLocations {
		if tokenIn == v {
			validLoc = true
		}
	}
	if !validLoc {
		return mcpErr(fmt.Errorf("token_in must be one of form, json, query, header"))
	}

	// ── Safety gate 1: in-scope only ────────────────────────────────────────
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return mcpErr(fmt.Errorf("invalid url"))
	}
	host := u.Hostname()
	sc := triageScopeFor(host)
	if sc.Status != "in" {
		return mcpErr(fmt.Errorf("refusing to probe %s: scope is %q%s. captcha_bypass_test runs on in-scope assets only — confirm the asset with scope_check / the program policy first",
			host, sc.Status, scopeProgramSuffix(sc.Program)))
	}

	// ── Safety gate 2: public URL only (SSRF guard, DNS-rebind safe) ────────
	if err := utils.ValidatePublicHTTPURL(rawURL); err != nil {
		return mcpErr(fmt.Errorf("refusing to probe: %w", err))
	}

	// Build the target from the captured request.
	tgt := captchatest.Target{
		Method:     getStr("method"),
		URL:        rawURL,
		Headers:    parseHeaderLines(getStrs("headers")),
		Body:       asString(args["body"]),
		TokenParam: tokenParam,
		TokenIn:    tokenIn,
		UsedToken:  getStr("used_token"),
	}

	// Which probes.
	var kinds []captchatest.ProbeKind
	for _, p := range getStrs("probes") {
		k := captchatest.ProbeKind(strings.ToLower(p))
		known := false
		for _, v := range captchatest.AllProbeKinds {
			if k == v {
				known = true
			}
		}
		if !known {
			return mcpErr(fmt.Errorf("unknown probe %q — use no_token, empty_token, garbage_token, reused_token, direct_no_gate", p))
		}
		kinds = append(kinds, k)
	}

	// Classifier.
	cls := captchatest.Classifier{}
	if raw, ok := args["accept_status"].([]any); ok {
		cls.AcceptStatuses = map[int]bool{}
		for _, x := range raw {
			if f, ok := x.(float64); ok {
				cls.AcceptStatuses[int(f)] = true
			}
		}
		if len(cls.AcceptStatuses) == 0 {
			cls.AcceptStatuses = nil
		}
	}
	if re := getStr("accept_regex"); re != "" {
		rx, err := regexp.Compile(re)
		if err != nil {
			return mcpErr(fmt.Errorf("accept_regex is not a valid regex: %w", err))
		}
		cls.AcceptBodyRe = rx
	}
	if re := getStr("reject_regex"); re != "" {
		rx, err := regexp.Compile(re)
		if err != nil {
			return mcpErr(fmt.Errorf("reject_regex is not a valid regex: %w", err))
		}
		cls.RejectBodyRe = rx
	}

	// Throttle + cap.
	throttle := time.Duration(getInt("throttle_ms", 750)) * time.Millisecond
	if throttle < 0 {
		throttle = 0
	}
	if throttle > 5*time.Second {
		throttle = 5 * time.Second
	}
	maxAttempts := getInt("max_attempts", captchatest.MaxProbeAttempts)

	runner := captchatest.Runner{
		Client:      utils.NewPublicHTTPClient(20 * time.Second),
		Classifier:  cls,
		MaxAttempts: maxAttempts,
		Throttle:    throttle,
	}
	rep, err := runner.Run(context.Background(), tgt, kinds)
	if err != nil {
		return mcpErr(err)
	}

	auditActor(actor, "captcha.bypass_test", host, fmt.Sprintf("probes=%d vulnerable=%v", rep.Attempts, rep.Vulnerable))

	return mcpText(mcpJSON(map[string]any{
		"scope":  map[string]any{"status": sc.Status, "program": sc.Program},
		"report": rep,
	}))
}

// scopeProgramSuffix adds " (program: h1 acme)" when a program label is known.
func scopeProgramSuffix(program string) string {
	if strings.TrimSpace(program) == "" {
		return ""
	}
	return " (program: " + program + ")"
}

// parseHeaderLines turns ["Name: value", ...] into a header map.
func parseHeaderLines(lines []string) map[string]string {
	if len(lines) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, line := range lines {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		out[k] = strings.TrimSpace(v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// asString coerces a JSON arg to a string (bodies are usually strings; tolerate
// a client that sent an object/number).
func asString(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case nil:
		return ""
	default:
		return mcpJSON(v)
	}
}
