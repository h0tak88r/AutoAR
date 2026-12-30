// Package huntengine connects AutoAR to its embedded hunt engine: the modified
// ARTEX server in artex/, which runs as its own service.
//
// AutoAR serves the engine's pages under /hunt behind its own login, signs every
// request it forwards (Sign), and gives the engine a token (EngineToken) for the
// things it calls back: the model gateway, the MCP server, the callback addresses,
// the addresses for sign-ups and the sign-ins of linked browsers.
package huntengine

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

const (
	// URLEnv is the engine's base URL as AutoAR reaches it, e.g. http://hunt:8787.
	// Empty = there is no engine; the Hunt page then says how to set one up.
	URLEnv = "AUTOAR_HUNT_URL"
	// SecretEnv is the secret AutoAR and the engine share.
	SecretEnv = "AUTOAR_HUNT_SECRET"
	// CallbackEnv is AutoAR's base URL as the engine reaches it.
	CallbackEnv = "AUTOAR_HUNT_CALLBACK_URL"

	defaultCallback = "http://api:8000"
	minSecretLen    = 32
	engineTokenInfo = "autoar-hunt/engine-token/v1"
	engineTokenHead = "ahe_"

	// GatewayPath is the OpenAI-compatible model gateway the engine calls.
	GatewayPath = "/internal/hunt/llm/v1"
	// CallbacksPath is where the engine asks for callback addresses and their hits.
	CallbacksPath = "/internal/hunt/callbacks"
	// SignupsPath is where the engine asks for addresses for sign-ups and their mails.
	SignupsPath = "/internal/hunt/signups"
	// BrowserSessionsPath is where the engine asks for the sign-ins of a linked browser.
	BrowserSessionsPath = "/internal/hunt/browser-sessions"
	// BrowserDrivePath is where the engine sends the steps of agents in a lent browser.
	BrowserDrivePath = "/internal/hunt/browser-drive"
	// SignInsPath is where the engine reads and keeps the saved sign-ins of test accounts.
	SignInsPath = "/internal/hunt/sign-ins"
	// RecordsPath is where the engine looks up what AutoAR has on the program of a hunt.
	RecordsPath = "/internal/hunt/records"
	// CaptchaSolvePath is where the engine asks AutoAR to solve a CAPTCHA for a hunt.
	CaptchaSolvePath = "/internal/hunt/captcha-solve"
	// OwnHitHeader marks a request to a callback address as one of the engine's own
	// browsers (IsOwnHit).
	OwnHitHeader = "X-Autoar-Own-Hit"
	ownHitInfo   = "autoar-hunt/own-hit/v1 "
	// MountPath is where AutoAR serves the engine's pages and API.
	MountPath = "/hunt"
)

// ErrOff means no engine is configured.
var ErrOff = errors.New("the hunt engine is not configured (" + URLEnv + " is empty)")

// Config is the engine connection, read from the environment by Load.
type Config struct {
	BaseURL  *url.URL
	Callback string // no trailing slash
	secret   []byte
}

// Load reads and checks the configuration. It returns ErrOff when the engine is
// not configured, and another error when it is configured wrongly.
func Load() (Config, error) {
	raw := strings.TrimRight(strings.TrimSpace(os.Getenv(URLEnv)), "/")
	if raw == "" {
		return Config{}, ErrOff
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return Config{}, fmt.Errorf("%s must be an http(s) base URL", URLEnv)
	}
	secret := strings.TrimSpace(os.Getenv(SecretEnv))
	if len(secret) < minSecretLen {
		return Config{}, fmt.Errorf("%s must be at least %d characters", SecretEnv, minSecretLen)
	}
	cb := strings.TrimRight(strings.TrimSpace(os.Getenv(CallbackEnv)), "/")
	if cb == "" {
		cb = defaultCallback
	}
	return Config{BaseURL: u, Callback: cb, secret: []byte(secret)}, nil
}

// EngineToken is the bearer token the engine presents to AutoAR. It is derived
// from the shared secret, so the secret itself is never stored in the engine's
// database or sent over the wire.
func (c Config) EngineToken() string {
	m := hmac.New(sha256.New, c.secret)
	m.Write([]byte(engineTokenInfo))
	return engineTokenHead + hex.EncodeToString(m.Sum(nil))
}

// IsOwnHit reports whether value, sent in OwnHitHeader, is the engine's mark for
// the callback address id.
func IsOwnHit(id, value string) bool {
	c, err := Load()
	if err != nil || value == "" {
		return false
	}
	m := hmac.New(sha256.New, c.secret)
	m.Write([]byte(ownHitInfo + id))
	return subtle.ConstantTimeCompare([]byte(value), []byte(hex.EncodeToString(m.Sum(nil)))) == 1
}

// IsEngineToken reports, in constant time, whether tok is the engine's token.
// It is false when no engine is configured.
func IsEngineToken(tok string) bool {
	c, err := Load()
	if err != nil || !strings.HasPrefix(tok, engineTokenHead) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(c.EngineToken())) == 1
}
