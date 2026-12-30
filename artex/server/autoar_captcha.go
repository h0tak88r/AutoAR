package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	actool "github.com/Autumn-27/norma/tool"
)

// The CAPTCHA solver of AutoAR (its internal/api/hunt_captcha.go). A worker that meets a
// CAPTCHA which really blocks it asks AutoAR to solve it and gets the token to put into
// the form or the request. The solver service and its key stay in AutoAR's settings.

const (
	captchaSolvePath = "/internal/hunt/captcha-solve"
	captchaSolveWait = 190 * time.Second // AutoAR's solver waits up to three minutes
)

// captchaTypes are the challenges a solver service takes. Anti-bot sensors of a
// firewall (PerimeterX, DataDome, Cloudflare) are none of them.
var captchaTypes = map[string]bool{
	"recaptcha_v2": true,
	"recaptcha_v3": true,
	"hcaptcha":     true,
	"turnstile":    true,
	"image":        true,
}

// captchaTools is the tool captcha_solve for the workers of a hunt. Like signup_mail and
// browser_session it is in no list of tools: those are ARTEX's.
func (s *Server) captchaTools(ctx context.Context) []actool.CoreTool {
	run := agent.RunInfoFrom(ctx)
	if s.autoar == nil || s.autoar.origin == nil || run.TaskID <= 0 || run.IntentID <= 0 {
		return nil
	}
	t, ok := s.m.Task(strconv.FormatInt(run.TaskID, 10))
	if !ok {
		return nil
	}
	return []actool.CoreTool{wrTool("captcha_solve", "Solve a CAPTCHA that is really blocking this work: AutoAR's solver service gives back the token, which you then put into the page or the request as the CAPTCHA's answer. "+
		"Use it only for a challenge that is really shown, or a form that really refuses the answer, on a page of this hunt's scope; `page_url` is that page and its host has to be in scope. "+
		"`type` is recaptcha_v2, recaptcha_v3, hcaptcha, turnstile or image. For the first four, send the site key of the widget as `site_key` (it is in the page's source, the data-sitekey attribute or the script's render call). "+
		"For recaptcha_v3 send `action` when the page names one in its render call, and `min_score` (0.0-1.0) when the site's own threshold is known. Send `invisible` true for an invisible reCAPTCHA. "+
		"For `image`, send the CAPTCHA picture as base64 in `image_b64` and no site_key. "+
		"The token is good for a short time and for that page load: send it right away. A token that the site refuses is the site's own answer: record it and do not keep solving. "+
		"It cannot pass an anti-bot sensor that keeps its own challenge in the browser (PerimeterX Press & Hold, DataDome, Cloudflare): for those, record the block and ask the operator with ask_operator. "+
		"The solves cost the operator's solver credits: one call per challenge, not a loop."+mcpUntrustedNote,
		objSchema(map[string]any{
			"type":      map[string]any{"type": "string", "enum": []string{"recaptcha_v2", "recaptcha_v3", "hcaptcha", "turnstile", "image"}, "description": "The kind of CAPTCHA shown on the page."},
			"page_url":  strParam("The http(s) address of the page the CAPTCHA is on. Its host has to be in the scope of this hunt."),
			"site_key":  strParam("The data-sitekey of the widget (for recaptcha_v2, recaptcha_v3, hcaptcha, turnstile)."),
			"action":    strParam("recaptcha_v3 only: the action the page names in its render call, e.g. login or register."),
			"min_score": map[string]any{"type": "number", "description": "recaptcha_v3 only: the minimum score the site asks for, 0.0-1.0."},
			"invisible": map[string]any{"type": "boolean", "description": "true for an invisible reCAPTCHA."},
			"image_b64": strParam("type image only: the CAPTCHA picture as base64."),
		}, "type", "page_url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Type      string  `json:"type"`
				PageURL   string  `json:"page_url"`
				SiteKey   string  `json:"site_key"`
				Action    string  `json:"action"`
				MinScore  float64 `json:"min_score"`
				Invisible bool    `json:"invisible"`
				ImageB64  string  `json:"image_b64"`
			}
			if json.Unmarshal(in, &req) != nil {
				return actool.Errorf("captcha_solve: the input is not valid"), nil
			}
			req.Type = strings.TrimSpace(req.Type)
			req.PageURL = strings.TrimSpace(req.PageURL)
			req.SiteKey = strings.TrimSpace(req.SiteKey)
			if !captchaTypes[req.Type] {
				return actool.Errorf("captcha_solve: type must be recaptcha_v2, recaptcha_v3, hcaptcha, turnstile or image"), nil
			}
			host := hostOnly(req.PageURL)
			if host == "" {
				return actool.Errorf("captcha_solve: page_url must be the http(s) address of the page the CAPTCHA is on"), nil
			}
			p, err := s.scopeOf(scopeguard.Owner{TaskID: run.TaskID}, s.neverAddrs())
			if err != nil {
				return actool.Errorf("captcha_solve: " + err.Error()), nil
			}
			if p.CheckName(ctx, host, sandbox.AnyPort) != nil {
				return actool.Errorf("captcha_solve: " + host + " is not in the scope of this hunt"), nil
			}
			if req.Type != "image" && req.SiteKey == "" {
				return actool.Errorf("captcha_solve: site_key is required for " + req.Type + ": it is the data-sitekey of the widget"), nil
			}
			if req.Type == "image" && strings.TrimSpace(req.ImageB64) == "" {
				return actool.Errorf("captcha_solve: image_b64 is required for type image"), nil
			}
			var out struct {
				Token   string `json:"token"`
				Backend string `json:"backend"`
				Elapsed string `json:"elapsed"`
			}
			err = s.autoar.callAutoAR(ctx, captchaSolveWait, http.MethodPost, captchaSolvePath, map[string]any{
				"task":      run.TaskID,
				"created":   t.CreatedAt,
				"type":      req.Type,
				"site_key":  req.SiteKey,
				"page_url":  req.PageURL,
				"action":    strings.TrimSpace(req.Action),
				"min_score": req.MinScore,
				"invisible": req.Invisible,
				"image_b64": strings.TrimSpace(req.ImageB64),
			}, &out)
			if err != nil {
				return actool.Errorf("captcha_solve: " + err.Error()), nil
			}
			if strings.TrimSpace(out.Token) == "" {
				return actool.Errorf("captcha_solve: AutoAR gave no token"), nil
			}
			return actool.Text(fmt.Sprintf("Token for %s on %s: %s\nbackend: %s, solved in %s. Send it in the request or the page now; it expires in a minute or so.",
				req.Type, host, out.Token, out.Backend, out.Elapsed)), nil
		})}
}
