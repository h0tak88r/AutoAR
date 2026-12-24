package api

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/captchasolver"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/stealth"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// ─────────────────────────────────────────────────────────────────────────────
// captcha_solve MCP tool — submits a CAPTCHA to a third-party solving service.
//
// Unlike captcha_bypass_test (which TESTS a target's CAPTCHA enforcement), this
// tool SOLVES a live CAPTCHA that is blocking an automated hunt flow, so the
// agent can continue working. It requires a solver API key in settings.
//
// Admin-only: the solver API key is a secret.
// ─────────────────────────────────────────────────────────────────────────────

var mcpCaptchaSolveTool = mcpTool{
	Name: "captcha_solve",
	Description: "Solve a CAPTCHA via a third-party service (2captcha, anti-captcha, capsolver). " +
		"Use when an automated flow hits a CAPTCHA that blocks progress. " +
		"Requires a solver service API key configured in settings (admin-only). " +
		"Returns the solved token to inject into the form/request. " +
		"In-scope hosts only.",
	InputSchema: obj(map[string]any{
		"type":      strProp("CAPTCHA type: recaptcha_v2 | recaptcha_v3 | hcaptcha | turnstile | image"),
		"site_key":  strProp("the data-sitekey value from the CAPTCHA widget (required for recaptcha/hcaptcha/turnstile)"),
		"page_url":  strProp("the page URL where the CAPTCHA appears"),
		"image_b64": strProp("base64-encoded CAPTCHA image (for image type only)"),
		"action":    strProp("action string (reCAPTCHA v3 only)"),
		"min_score": map[string]any{"type": "number", "description": "minimum score (reCAPTCHA v3 only, 0.0-1.0)"},
		"invisible": map[string]any{"type": "boolean", "description": "true for invisible reCAPTCHA"},
		"backend":   strProp("solver backend: 2captcha | anticaptcha | capsolver (default: from settings)"),
	}, "type", "page_url"),
}

func init() {
	mcpTools = append(mcpTools, mcpCaptchaSolveTool)
	mcpRoleTools["captcha_solve"] = mcpCaptchaSolve
}

func mcpCaptchaSolve(role, actor, base string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }

	pageURL := getStr("page_url")
	if pageURL == "" {
		return mcpErr(fmt.Errorf("page_url is required"))
	}

	// Scope check.
	u, err := url.Parse(pageURL)
	if err != nil || u.Host == "" {
		return mcpErr(fmt.Errorf("invalid page_url"))
	}
	sc := triageScopeFor(u.Hostname())
	if sc.Status != "in" {
		return mcpErr(fmt.Errorf("refusing: %s scope is %q — in-scope hosts only", u.Hostname(), sc.Status))
	}
	if err := utils.ValidatePublicHTTPURL(pageURL); err != nil {
		return mcpErr(fmt.Errorf("refusing: %w", err))
	}

	// Resolve solver backend and API key.
	backend := captchasolver.Backend(getStr("backend"))
	apiKey := ""
	if backend == "" {
		backend, apiKey = solverFromSettings()
	} else {
		_, apiKey = solverFromSettings()
	}
	if apiKey == "" {
		return mcpErr(fmt.Errorf("no CAPTCHA solver key is set: an admin sets CAPTCHA_SOLVER_BACKEND (2captcha | anticaptcha | capsolver) and CAPTCHA_SOLVER_API_KEY with settings action=set"))
	}

	ct := captchasolver.ChallengeType(getStr("type"))
	req := captchasolver.Request{
		Type:     ct,
		SiteKey:  getStr("site_key"),
		PageURL:  pageURL,
		ImageB64: getStr("image_b64"),
		Action:   getStr("action"),
	}
	if f, ok := args["min_score"].(float64); ok {
		req.MinScore = f
	}
	if b, ok := args["invisible"].(bool); ok {
		req.Invisible = b
	}

	solver := captchasolver.New(backend, apiKey)
	solver.Timeout = 180 * time.Second

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	result, err := solver.Solve(ctx, req)
	if err != nil {
		return mcpErr(fmt.Errorf("solve failed: %w", err))
	}

	auditActor(actor, "captcha.solve", u.Hostname(), fmt.Sprintf("type=%s backend=%s elapsed=%s", ct, result.Backend, result.Elapsed))

	return mcpText(mcpJSON(map[string]any{
		"token":   result.Token,
		"backend": result.Backend,
		"elapsed": result.Elapsed.String(),
	}))
}

// solverFromSettings reads the captcha solver config from AutoAR settings.
func solverFromSettings() (captchasolver.Backend, string) {
	backend := db.GetSettingOr("CAPTCHA_SOLVER_BACKEND", db.GetSettingOr("captcha_solver_backend", ""))
	apiKey := db.GetSettingOr("CAPTCHA_SOLVER_API_KEY", db.GetSettingOr("captcha_solver_api_key", ""))
	return captchasolver.Backend(backend), apiKey
}

// ─────────────────────────────────────────────────────────────────────────────
// stealth_profile MCP tool — returns browser-like HTTP client settings.
//
// Agents use this to get realistic headers, user-agent, and timing jitter
// parameters for authorized testing. No actual requests are made.
// Member-safe (no secrets, just public browser fingerprint data).
// ─────────────────────────────────────────────────────────────────────────────

var mcpStealthProfileTool = mcpTool{
	Name: "stealth_profile",
	Description: "Get a browser-like HTTP client profile for bot-detection stealth during authorized testing. " +
		"Returns realistic User-Agent, headers, TLS settings, and timing jitter parameters. " +
		"Use these values in raw_http or curl requests to avoid triggering bot-detection (WAFs, Cloudflare, DataDome). " +
		"Rotate profiles between requests for fingerprint diversity.",
	InputSchema: obj(map[string]any{
		"browser": strProp("specific browser profile: chrome_128 | firefox_130 | safari_18 | random (default: random)"),
	}),
}

func init() {
	mcpTools = append(mcpTools, mcpStealthProfileTool)
	mcpMemberTools["stealth_profile"] = true
	mcpRoleTools["stealth_profile"] = mcpStealthProfile
}

func mcpStealthProfile(role, actor, base string, args map[string]any) map[string]any {
	browser, _ := args["browser"].(string)
	browser = strings.TrimSpace(strings.ToLower(browser))

	var p stealth.Profile
	switch browser {
	case "chrome_128", "chrome":
		p = stealth.Chrome128
	case "firefox_130", "firefox":
		p = stealth.Firefox130
	case "safari_18", "safari":
		p = stealth.Safari18
	default:
		p = stealth.PickRandom()
	}

	return mcpText(mcpJSON(map[string]any{
		"profile":         p.Name,
		"user_agent":      p.PickUA(),
		"accept":          p.Accept,
		"accept_language": p.AcceptLanguage,
		"accept_encoding": p.AcceptEncoding,
		"platform":        p.Platform,
		"header_order":    p.HeaderOrder,
		"min_delay_ms":    p.MinDelay.Milliseconds(),
		"max_delay_ms":    p.MaxDelay.Milliseconds(),
		"jitter_ms":       p.Jitter().Milliseconds(),
		"tip": "Apply these headers in order. Rotate profiles between requests. " +
			"Use jitter_ms as a sleep before each request to mimic human timing.",
	}))
}
