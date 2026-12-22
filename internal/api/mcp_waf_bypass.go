package api

// ─────────────────────────────────────────────────────────────────────────────
// waf_bypass MCP tool — authorized WEB WAF-bypass PoC confirmation.
//
// Given an IN-SCOPE endpoint, a parameter, a base attack payload (SQLi, XSS,
// ...) and a success oracle, it sends the raw payload once (baseline) and then
// a small, deterministic set of encoded/mutated variants from internal/wafbypass
// until one satisfies the oracle — proving the WAF was bypassed and the payload
// reached the application. It reports WHICH variant landed.
//
// This is WEB WAF bypass for PoC confirmation only. It is NOT a fuzzer, NOT a
// load/DoS tool, and NOT EDR/AV/endpoint evasion. Two hard safety rails:
//
//   1. SCOPE — the target host must resolve to an in-scope program via the same
//      catalog/inventory check the scope_check tool uses (triageScopeFor). Out
//      of scope, paused, or unknown hosts are refused before any request goes
//      out.
//   2. ATTEMPT CAP + PACING — at most wafBypassHardCap variant requests per call
//      (default wafBypassDefaultCap), sent serially through a token-bucket rate
//      limiter, and the loop STOPS at the first landing variant. This is PoC
//      confirmation, not fuzzing-at-scale.
// ─────────────────────────────────────────────────────────────────────────────

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/wafbypass"
)

const (
	// wafBypassDefaultCap / wafBypassHardCap bound the number of variant requests
	// a single call may make. Modest on purpose: confirming a bypass needs a
	// handful of tries, not a fuzzing run.
	wafBypassDefaultCap = 20
	wafBypassHardCap    = 40

	// Pacing: serial requests through a small token bucket so a call can never
	// turn into a burst against the target.
	wafBypassRate  = 5 // requests per second
	wafBypassBurst = 2

	wafBypassReqTimeout   = 10 * time.Second
	wafBypassTotalTimeout = 60 * time.Second
	wafBypassBodyCap      = 64 << 10 // response bytes read for the oracle
	wafBypassSnippet      = 240      // body chars echoed back as evidence
	wafBypassTriedMax     = 40       // attempts listed in the result
)

var mcpWAFBypassTool = mcpTool{
	Name: "waf_bypass",
	Description: "Authorized WEB WAF-bypass PoC confirmation on an IN-SCOPE target. Given a URL, a parameter and a base " +
		"attack payload (SQLi/XSS/etc.), it sends the raw payload (baseline) then a small deterministic set of encoded/" +
		"mutated variants (case, inline/versioned comments, keyword nesting, whitespace-byte swaps, multi-level URL/unicode " +
		"encoding, full-width, HPP) until one satisfies the success oracle — then reports WHICH variant bypassed the WAF. " +
		"Scope-checked (in-scope only, same check as scope_check) and attempt-capped (default " +
		"20, max 40 variant requests, serial + rate-limited, stops at the first landing variant). This is PoC confirmation, " +
		"NOT fuzzing, NOT DoS, NOT EDR/endpoint evasion. Oracle: give at least one of success_contains / success_regex / " +
		"success_status (a variant lands when the response matches), or blocked_status / blocked_contains (a variant lands " +
		"when the WAF block signal is absent).",
	InputSchema: obj(map[string]any{
		"url":              strProp("target endpoint URL (http/https). Must be in scope."),
		"param":            strProp("the parameter (query/body/header name, or path marker) to inject the payload into"),
		"payload":          strProp("the base attack payload to smuggle past the WAF, e.g. \"' OR '1'='1\" or \"<script>alert(1)</script>\""),
		"location":         map[string]any{"type": "string", "enum": []string{"query", "body", "header", "path", "json"}, "description": "where param lives (default query)"},
		"method":           strProp("HTTP method (default GET; POST for body/json)"),
		"success_contains": strProp("oracle: body substring that proves the payload landed (e.g. a SQL value or reflected marker)"),
		"success_regex":    strProp("oracle: regex matched against the response body that proves the payload landed"),
		"success_status":   intProp("oracle: HTTP status that proves the payload landed (e.g. 500 for a SQL error)"),
		"blocked_status":   intProp("oracle: the status the WAF returns when it blocks (e.g. 403); used for the baseline and as a negative signal"),
		"blocked_contains": strProp("oracle: text the WAF block page contains (e.g. \"Request blocked\")"),
		"max_attempts":     intProp("cap on variant requests (default 20, hard max 40)"),
	}, "url", "param", "payload"),
}

func init() {
	mcpTools = append(mcpTools, mcpWAFBypassTool)
	mcpMemberTools["waf_bypass"] = true // standard hunting; no secrets, settings or money
	mcpRoleTools["waf_bypass"] = mcpWAFBypass
}

// wafOracle decides, for one response, whether the payload landed (bypassed the
// WAF) or was blocked.
type wafOracle struct {
	successContains string
	successRe       *regexp.Regexp
	successStatus   int
	blockedStatus   int
	blockedContains string
}

func (o wafOracle) hasPositive() bool {
	return o.successContains != "" || o.successRe != nil || o.successStatus != 0
}

func (o wafOracle) hasAny() bool {
	return o.hasPositive() || o.blockedStatus != 0 || o.blockedContains != ""
}

func (o wafOracle) blocked(status int, body string) bool {
	if o.blockedStatus != 0 && status == o.blockedStatus {
		return true
	}
	return o.blockedContains != "" && strings.Contains(body, o.blockedContains)
}

// landed reports whether the response shows the payload reached the app. With a
// positive signal configured, landing means that signal matched; otherwise it
// means the WAF block signal is absent.
func (o wafOracle) landed(status int, body string) bool {
	if o.hasPositive() {
		if o.successContains != "" && strings.Contains(body, o.successContains) {
			return true
		}
		if o.successRe != nil && o.successRe.MatchString(body) {
			return true
		}
		return o.successStatus != 0 && status == o.successStatus
	}
	return !o.blocked(status, body)
}

func mcpWAFBypass(role, actor, _ string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	getInt := func(k string) int {
		if f, ok := args[k].(float64); ok {
			return int(f)
		}
		return 0
	}

	rawURL := getStr("url")
	param := getStr("param")
	payload, _ := args["payload"].(string) // keep payload bytes verbatim (no trim)
	if rawURL == "" || param == "" || payload == "" {
		return mcpErr(fmt.Errorf("url, param and payload are required"))
	}

	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return mcpErr(fmt.Errorf("url must be an absolute http(s) URL"))
	}

	// ── Safety rail 1: scope. Same verdict the scope_check tool returns. ──
	host := u.Hostname()
	sc := triageScopeFor(host)
	if sc.Status != "in" {
		verdict := sc.Status
		if sc.Program != "" {
			verdict += " (" + sc.Program + ")"
		}
		return mcpErr(fmt.Errorf("refused: %s is not in scope (scope_check: %s). waf_bypass runs only against in-scope assets — add it to a program's scope first", host, verdict))
	}

	oracle := wafOracle{
		successContains: getStr("success_contains"),
		successStatus:   getInt("success_status"),
		blockedStatus:   getInt("blocked_status"),
		blockedContains: getStr("blocked_contains"),
	}
	if sr := getStr("success_regex"); sr != "" {
		re, err := regexp.Compile(sr)
		if err != nil {
			return mcpErr(fmt.Errorf("success_regex does not compile: %v", err))
		}
		oracle.successRe = re
	}
	if !oracle.hasAny() {
		return mcpErr(fmt.Errorf("give a success oracle: at least one of success_contains, success_regex, success_status, blocked_status, blocked_contains"))
	}

	loc := wafbypass.ParseContext(getStr("location"))
	method := strings.ToUpper(getStr("method"))
	if method == "" {
		if loc == wafbypass.ContextBody || loc == wafbypass.ContextJSON {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
	}

	attemptCap := wafBypassDefaultCap
	if n := getInt("max_attempts"); n > 0 {
		attemptCap = n
	}
	if attemptCap > wafBypassHardCap {
		attemptCap = wafBypassHardCap
	}

	client := &http.Client{
		Timeout:       wafBypassReqTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext:       (&net.Dialer{Control: mcpDialControl(role)}).DialContext,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // bug-bounty targets often use self-signed/expired certs
			DisableKeepAlives: true,
		},
	}
	limiter := utils.NewRateLimiter(wafBypassRate, wafBypassBurst)
	ctx, cancel := context.WithTimeout(context.Background(), wafBypassTotalTimeout)
	defer cancel()

	send := func(value, tech string, hpp bool) (status int, body, line string, err error) {
		if werr := limiter.Wait(ctx); werr != nil {
			return 0, "", "", werr
		}
		req, line, berr := wafBuildRequest(ctx, method, loc, u, param, value, tech, hpp)
		if berr != nil {
			return 0, "", line, berr
		}
		req.Header.Set("User-Agent", "AutoAR-waf-bypass/1.0 (authorized bug-bounty PoC)")
		resp, derr := client.Do(req)
		if derr != nil {
			return 0, "", line, derr
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, wafBypassBodyCap))
		return resp.StatusCode, string(b), line, nil
	}

	result := map[string]any{
		"target":      rawURL,
		"param":       param,
		"location":    string(loc),
		"method":      method,
		"scope":       map[string]any{"status": sc.Status, "program": sc.Program},
		"attempt_cap": attemptCap,
	}

	// ── Baseline: the raw payload. ──
	bStatus, bBody, bLine, bErr := send(payload, "", false)
	if bErr != nil {
		return mcpErr(fmt.Errorf("baseline request failed: %v", bErr))
	}
	baseLanded := oracle.landed(bStatus, bBody)
	result["baseline"] = map[string]any{
		"technique": "raw", "status": bStatus, "request": bLine,
		"blocked": oracle.blocked(bStatus, bBody), "landed": baseLanded,
		"snippet": wafSnippet(bBody),
	}
	auditActor(actor, "waf_bypass.run", host, fmt.Sprintf("%s %s param=%s loc=%s baseline=%d", method, host, param, loc, bStatus))

	if baseLanded {
		result["result"] = "no_waf"
		result["note"] = "the raw payload already satisfies the oracle — no WAF is blocking it here, so no bypass variant is needed. Confirm the underlying vulnerability directly."
		result["attempts"] = 0
		return mcpText(mcpJSON(result))
	}

	// ── Variants, capped and paced, stopping at the first landing one. ──
	variants := wafbypass.Generate(payload, loc)
	tried := make([]map[string]any, 0, attemptCap)
	attempts := 0
	var landed *map[string]any

	for _, v := range variants {
		if attempts >= attemptCap {
			break
		}
		attempts++
		status, body, line, err := send(v.Value, v.Technique, v.HPP)
		row := map[string]any{"technique": v.Technique, "hpp": v.HPP}
		if err != nil {
			row["error"] = err.Error()
			if len(tried) < wafBypassTriedMax {
				tried = append(tried, row)
			}
			if ctx.Err() != nil {
				break // overall budget exhausted
			}
			continue
		}
		ok := oracle.landed(status, body)
		row["status"] = status
		row["landed"] = ok
		if len(tried) < wafBypassTriedMax {
			tried = append(tried, row)
		}
		if ok {
			l := map[string]any{
				"technique": v.Technique, "value": v.Value, "hpp": v.HPP, "note": v.Note,
				"status": status, "request": line, "snippet": wafSnippet(body),
			}
			landed = &l
			break
		}
	}

	result["attempts"] = attempts
	result["variants_available"] = len(variants)
	result["tried"] = tried
	if landed != nil {
		result["result"] = "bypassed"
		result["landed_variant"] = *landed
		result["note"] = "WAF bypassed: the raw payload was blocked but this encoded/mutated variant satisfied the oracle. Replay the 'request' to demonstrate the underlying vulnerability for the report."
	} else {
		result["result"] = "not_bypassed"
		result["note"] = fmt.Sprintf("no variant satisfied the oracle within %d attempt(s). The raw payload was blocked and no mutation got through — try a different injection location, a different base payload, or a more specific oracle.", attempts)
	}
	return mcpText(mcpJSON(result))
}

// wafBuildRequest places value at the injection point for the given context and
// returns the request plus a one-line human description for the report. Transport
// encoding (URL-escaping, JSON-escaping) is applied here; the structural
// mutations in value survive it.
func wafBuildRequest(ctx context.Context, method string, loc wafbypass.Context, target *url.URL, param, value, tech string, hpp bool) (*http.Request, string, error) {
	u := *target // copy; never mutate the caller's URL

	switch loc {
	case wafbypass.ContextBody:
		form := url.Values{}
		if hpp {
			form[param] = []string{"1", value}
		} else {
			form.Set(param, value)
		}
		body := form.Encode()
		req, err := http.NewRequestWithContext(ctx, method, u.String(), strings.NewReader(body))
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req, fmt.Sprintf("%s %s\n\n%s", method, u.String(), body), nil

	case wafbypass.ContextJSON:
		body := wafJSONBody(param, value, tech)
		req, err := http.NewRequestWithContext(ctx, method, u.String(), strings.NewReader(body))
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("Content-Type", "application/json")
		return req, fmt.Sprintf("%s %s\n\n%s", method, u.String(), body), nil

	case wafbypass.ContextHeader:
		req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
		if err != nil {
			return nil, "", err
		}
		// Header values cannot carry CR/LF; strip them so a whitespace-byte
		// variant can never become header injection.
		safe := strings.NewReplacer("\r", "", "\n", "").Replace(value)
		req.Header.Set(param, safe)
		return req, fmt.Sprintf("%s %s\n%s: %s", method, u.String(), param, safe), nil

	case wafbypass.ContextPath:
		u.Path = strings.TrimRight(u.Path, "/") + "/" + value // u.String() re-escapes the segment
		req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
		if err != nil {
			return nil, "", err
		}
		return req, fmt.Sprintf("%s %s", method, u.String()), nil

	default: // query
		q := u.Query()
		if hpp {
			q[param] = []string{"1", value}
		} else {
			q.Set(param, value)
		}
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
		if err != nil {
			return nil, "", err
		}
		return req, fmt.Sprintf("%s %s", method, u.String()), nil
	}
}

// wafJSONBody builds a {"param":"value"} body. The json_unicode variant is
// already a valid JSON string body (only \uXXXX and alphanumerics), so it is
// placed verbatim to preserve the escapes; every other value is JSON-escaped so
// the request stays well-formed.
func wafJSONBody(param, value, tech string) string {
	kb, _ := json.Marshal(param)
	if tech == "json_unicode" {
		return "{" + string(kb) + ":\"" + value + "\"}"
	}
	vb, _ := json.Marshal(value)
	return "{" + string(kb) + ":" + string(vb) + "}"
}

// wafSnippet returns a short, single-line excerpt of a response body for
// evidence, trimmed to wafBypassSnippet characters.
func wafSnippet(body string) string {
	s := strings.TrimSpace(body)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > wafBypassSnippet {
		s = s[:wafBypassSnippet] + "…"
	}
	return s
}
