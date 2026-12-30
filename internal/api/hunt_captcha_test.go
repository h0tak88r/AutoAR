package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/h0tak88r/AutoAR/internal/captchasolver"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// setCaptchaSettings makes the solver 2captcha with key, or off when key is empty, and
// puts the old values back afterwards.
func setCaptchaSettings(t *testing.T, backend, key string) {
	t.Helper()
	oldBackend := db.GetSettingOr("CAPTCHA_SOLVER_BACKEND", "")
	oldKey := db.GetSettingOr("CAPTCHA_SOLVER_API_KEY", "")
	t.Cleanup(func() {
		_ = db.SetSetting("CAPTCHA_SOLVER_BACKEND", oldBackend)
		_ = db.SetSetting("CAPTCHA_SOLVER_API_KEY", oldKey)
	})
	if err := db.SetSetting("CAPTCHA_SOLVER_BACKEND", backend); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("CAPTCHA_SOLVER_API_KEY", key); err != nil {
		t.Fatal(err)
	}
}

// swapCaptchaSolver replaces the call to the solver service for one test.
func swapCaptchaSolver(t *testing.T, fn func(context.Context, captchasolver.Backend, string, captchasolver.Request) (*captchasolver.Result, error)) {
	t.Helper()
	was := solveCaptcha
	solveCaptcha = fn
	t.Cleanup(func() { solveCaptcha = was })
}

// The workers of a hunt ask here for a solved CAPTCHA, with the engine's own token and
// nothing else. The settings say which service and key are used, and the key never comes
// back in an answer.
func TestHuntCaptchaSolve(t *testing.T) {
	x := newGmailTest(t)
	cfg, err := huntengine.Load()
	if err != nil {
		t.Fatal(err)
	}
	key := "fake-" + "NEVER-SHOWN-CAPTCHA-KEY" // built at runtime: not a real key
	setCaptchaSettings(t, "2captcha", key)

	var got []captchasolver.Request
	var gotBackend captchasolver.Backend
	var gotKey string
	fail := false
	swapCaptchaSolver(t, func(ctx context.Context, backend captchasolver.Backend, apiKey string, req captchasolver.Request) (*captchasolver.Result, error) {
		gotBackend, gotKey = backend, apiKey
		got = append(got, req)
		if fail {
			return nil, errors.New("2captcha says ERROR_WRONG_USER_KEY " + apiKey)
		}
		return &captchasolver.Result{Token: "fake-captcha-token-1", Backend: captchasolver.Backend2Captcha, Elapsed: 12 * time.Second}, nil
	})

	valid := map[string]any{"task": 7, "type": "recaptcha_v3", "site_key": "6Lc-site-key", "page_url": "https://app.acme.example/register", "action": "register", "min_score": 0.5, "invisible": true}

	// Nobody but the engine.
	for _, who := range []string{"", "s1", cfg.EngineToken() + "x"} {
		if code, out := x.do(who, "POST", huntengine.CaptchaSolvePath, valid); code != http.StatusUnauthorized {
			t.Errorf("asked by %q: %d %v", who, code, out)
		}
	}
	if len(got) != 0 {
		t.Errorf("the solver was called for a request that was refused: %+v", got)
	}

	bad := func(what string, in map[string]any) {
		t.Helper()
		if code, out := x.do(cfg.EngineToken(), "POST", huntengine.CaptchaSolvePath, in); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v", what, code, out)
		}
		if strings.Contains(x.seen.String(), key) {
			t.Errorf("the key is in an answer")
		}
	}
	bad("no type", map[string]any{"task": 7, "site_key": "k", "page_url": "https://app.acme.example/"})
	bad("a challenge that is no CAPTCHA", map[string]any{"task": 7, "type": "press_and_hold", "site_key": "k", "page_url": "https://app.acme.example/"})
	bad("no page", map[string]any{"task": 7, "type": "recaptcha_v2", "site_key": "k"})
	bad("a page that is no address", map[string]any{"task": 7, "type": "recaptcha_v2", "site_key": "k", "page_url": "javascript:alert(1)"})
	bad("no site key", map[string]any{"task": 7, "type": "recaptcha_v2", "page_url": "https://app.acme.example/"})
	bad("an image without the image", map[string]any{"task": 7, "type": "image", "page_url": "https://app.acme.example/"})
	if len(got) != 0 {
		t.Errorf("the solver was called for a request that was refused: %+v", got)
	}

	code, out := x.do(cfg.EngineToken(), "POST", huntengine.CaptchaSolvePath, valid)
	if code != http.StatusOK || out["token"] != "fake-captcha-token-1" || out["backend"] != "2captcha" || out["elapsed"] != "12s" {
		t.Fatalf("solve: %d %v", code, out)
	}
	if len(got) != 1 || got[0].Type != captchasolver.TypeRecaptchaV3 || got[0].SiteKey != "6Lc-site-key" || got[0].PageURL != "https://app.acme.example/register" ||
		got[0].Action != "register" || got[0].MinScore != 0.5 || !got[0].Invisible {
		t.Errorf("the solver was asked %+v", got)
	}
	if gotBackend != captchasolver.Backend2Captcha || gotKey != key {
		t.Errorf("solver setup: %q with %d characters", gotBackend, len(gotKey))
	}
	if strings.Contains(x.seen.String(), key) {
		t.Errorf("the key is in an answer")
	}

	// An image CAPTCHA carries no site key and no page.
	code, out = x.do(cfg.EngineToken(), "POST", huntengine.CaptchaSolvePath, map[string]any{"task": 7, "type": "image", "image_b64": "ZmFrZS1pbWFnZQ=="})
	if code != http.StatusOK || len(got) != 2 || got[1].Type != captchasolver.TypeImageCaptcha || got[1].ImageB64 != "ZmFrZS1pbWFnZQ==" {
		t.Errorf("image: %d %v %+v", code, out, got)
	}

	// What the solver says, without the key.
	fail = true
	code, out = x.do(cfg.EngineToken(), "POST", huntengine.CaptchaSolvePath, valid)
	if code != http.StatusBadGateway {
		t.Errorf("failed solve: %d %v", code, out)
	}
	if text, _ := out["error"].(string); strings.Contains(text, key) || !strings.Contains(text, "ERROR_WRONG_USER_KEY") || !strings.Contains(text, "[key]") {
		t.Errorf("the answer says %q", text)
	}
	if strings.Contains(x.seen.String(), key) {
		t.Errorf("the key is in an answer")
	}

	// No solver set up: the worker is told so, and nothing is called.
	fail = false
	setCaptchaSettings(t, "", "")
	before := len(got)
	code, out = x.do(cfg.EngineToken(), "POST", huntengine.CaptchaSolvePath, valid)
	if code != http.StatusConflict || !strings.Contains(out["error"].(string), "CAPTCHA_SOLVER_API_KEY") || len(got) != before {
		t.Errorf("no solver: %d %v", code, out)
	}

	// A token nobody got is no answer.
	setCaptchaSettings(t, "2captcha", key)
	swapCaptchaSolver(t, func(context.Context, captchasolver.Backend, string, captchasolver.Request) (*captchasolver.Result, error) {
		return &captchasolver.Result{Backend: captchasolver.Backend2Captcha}, nil
	})
	if code, out := x.do(cfg.EngineToken(), "POST", huntengine.CaptchaSolvePath, valid); code != http.StatusBadGateway {
		t.Errorf("an empty token: %d %v", code, out)
	}
}

// What the solver says is shortened and keeps no key, and no other value of the settings.
func TestCaptchaRefusal(t *testing.T) {
	key := "fake-" + "KEY-NEVER-SHOWN-2"
	err := errors.New("2captcha says " + strings.Repeat("x", 400) + " with " + key + "\n\tand more")
	got := captchaRefusal(err, key)
	if strings.Contains(got, key) || utf8.RuneCountInString(got) > huntCaptchaNotice+1 || strings.ContainsAny(got, "\n\t") || !strings.HasPrefix(got, "2captcha says") {
		t.Errorf("refusal: %q", got)
	}
	if got := captchaRefusal(errors.New("2captcha says "+key), key); strings.Contains(got, key) || !strings.Contains(got, "[key]") {
		t.Errorf("refusal: %q", got)
	}
	// Long words and many words stay short.
	long := "2captcha says " + strings.Repeat("a", 100) + " and " + strings.Repeat("b ", 300)
	if got := captchaRefusal(errors.New(long), key); strings.Contains(got, "aaaa") || utf8.RuneCountInString(got) > huntCaptchaNotice+1 {
		t.Errorf("refusal: %q", got)
	}
}
