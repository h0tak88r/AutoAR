package api

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/captchasolver"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// The CAPTCHA solver of a hunt: the workers' captcha_solve tool asks here, so that the
// solver service and its key stay in AutoAR's settings and the key never leaves AutoAR.
// The engine has already checked that the page is in scope of the hunt (see
// artex/server/autoar_captcha.go). Like the sign-ups and the linked browser, the tool is
// not in the list of the engine's tools.

const (
	huntCaptchaBody    = 512 << 10 // a CAPTCHA image may be inside the request
	huntCaptchaTimeout = 180 * time.Second
	huntCaptchaNotice  = 200 // longest solver message given to the engine
)

// huntCaptchaTypes are the challenges the solver services take.
var huntCaptchaTypes = map[captchasolver.ChallengeType]bool{
	captchasolver.TypeRecaptchaV2:  true,
	captchasolver.TypeRecaptchaV3:  true,
	captchasolver.TypeHCaptcha:     true,
	captchasolver.TypeTurnstile:    true,
	captchasolver.TypeImageCaptcha: true,
}

func registerHuntCaptchaRoutes(r *gin.Engine) {
	r.POST(huntengine.CaptchaSolvePath, huntEngineTokenOnly, huntCaptchaSolve)
}

// huntCaptchaSolve solves one CAPTCHA of a hunt and gives the token back.
//
// A token answers one page load and expires: the worker uses it right away, on the
// host the page is on. Nothing of the request is kept here.
func huntCaptchaSolve(c *gin.Context) {
	var in struct {
		Task      int64   `json:"task"`
		Type      string  `json:"type"`
		SiteKey   string  `json:"site_key"`
		PageURL   string  `json:"page_url"`
		Action    string  `json:"action"`
		MinScore  float64 `json:"min_score"`
		Invisible bool    `json:"invisible"`
		ImageB64  string  `json:"image_b64"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, huntCaptchaBody)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid, or the CAPTCHA is too large."})
		return
	}
	ct := captchasolver.ChallengeType(strings.TrimSpace(in.Type))
	if !huntCaptchaTypes[ct] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "type must be recaptcha_v2, recaptcha_v3, hcaptcha, turnstile or image."})
		return
	}
	page := strings.TrimSpace(in.PageURL)
	u, uerr := url.Parse(page)
	host := ""
	if uerr == nil {
		host = u.Hostname()
	}
	if ct != captchasolver.TypeImageCaptcha {
		if uerr != nil || host == "" || u.Scheme != "http" && u.Scheme != "https" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "page_url must be the http(s) address of the page the CAPTCHA is on."})
			return
		}
		if strings.TrimSpace(in.SiteKey) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "site_key is required for " + string(ct) + "."})
			return
		}
	} else if strings.TrimSpace(in.ImageB64) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "image_b64 is required for type image."})
		return
	}

	backend, apiKey := solverFromSettings()
	if apiKey == "" {
		c.JSON(http.StatusConflict, gin.H{"error": "No CAPTCHA solver is set up: an admin sets CAPTCHA_SOLVER_BACKEND (2captcha | anticaptcha | capsolver) and CAPTCHA_SOLVER_API_KEY in Settings."})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), huntCaptchaTimeout+5*time.Second)
	defer cancel()
	result, err := solveCaptcha(ctx, backend, apiKey, captchasolver.Request{
		Type:      ct,
		SiteKey:   strings.TrimSpace(in.SiteKey),
		PageURL:   page,
		ImageB64:  in.ImageB64,
		Action:    strings.TrimSpace(in.Action),
		MinScore:  in.MinScore,
		Invisible: in.Invisible,
	})
	if err != nil {
		log.Printf("[captcha] hunt %d, %s on %s: %v", in.Task, ct, host, err)
		c.JSON(http.StatusBadGateway, gin.H{"error": "The solver gave no token: " + captchaRefusal(err, apiKey)})
		return
	}
	if result == nil || strings.TrimSpace(result.Token) == "" {
		c.JSON(http.StatusBadGateway, gin.H{"error": "The solver gave no token."})
		return
	}
	auditActor(huntAuditActor, "hunt.captcha.solve", "hunt "+strconv.FormatInt(in.Task, 10),
		fmt.Sprintf("type=%s backend=%s host=%s elapsed=%s", ct, result.Backend, host, result.Elapsed))
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"token": result.Token, "backend": result.Backend, "elapsed": result.Elapsed.String()})
}

// solveCaptcha asks the solver service for one token. It is a variable so a test can
// answer in place of the service.
var solveCaptcha = func(ctx context.Context, backend captchasolver.Backend, apiKey string, req captchasolver.Request) (*captchasolver.Result, error) {
	solver := captchasolver.New(backend, apiKey)
	solver.Timeout = huntCaptchaTimeout
	return solver.Solve(ctx, req)
}

// captchaRefusal is the solver's reason as a worker may read it: short, printable, and
// without the key or anything else long that a service may echo back.
func captchaRefusal(err error, apiKey string) string {
	text := err.Error()
	if apiKey != "" {
		text = strings.ReplaceAll(text, apiKey, "[key]")
	}
	text = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, text)
	text = strings.Join(strings.Fields(text), " ")
	// A URL or a long word in it is dropped, not cut.
	words := strings.Fields(text)
	for i, w := range words {
		if len(w) > 40 {
			words[i] = "[long value]"
		}
	}
	text = strings.Join(words, " ")
	if len(text) > huntCaptchaNotice {
		text = text[:huntCaptchaNotice] + "…"
	}
	if text == "" {
		text = "the solver refused. "
	}
	return text
}
