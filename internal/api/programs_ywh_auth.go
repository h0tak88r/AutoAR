package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/totp"
)

// generateTOTP returns the current 6-digit TOTP code for a base32 secret
// (see internal/totp) — the same algorithm Google Authenticator and YesWeHack
// 2FA use. The secret is the base32 "seed" shown when setting up 2FA, NOT a
// one-time code.
func generateTOTP(secret string) (string, error) { return totp.Code(secret, time.Now()) }

func extractTOTPSecret(raw string) string { return totp.Secret(raw) }

func totpAt(secret string, t time.Time) (string, error) { return totp.Code(secret, t) }

// ywhCodeLife is how long one 2FA code stands. YesWeHack may refuse a code it has seen, so an
// account signs in at most once in that time, and whoever asks again gets the same answer.
const ywhCodeLife = 30 * time.Second

// ywhSignIn is the last sign-in of an account.
type ywhSignIn struct {
	mu     sync.Mutex
	with   []byte // ywhMark of the email, password and 2FA secret it was tried with
	at     time.Time
	token  string
	err    error
	worked bool // it has signed in with these before
}

var (
	ywhSignIns  sync.Map // by email
	ywhAuthBase = "https://api.yeswehack.com"
	ywhNextCode = func() { time.Sleep(time.Until(time.Now().Truncate(ywhCodeLife).Add(ywhCodeLife + time.Second))) }
)

// ywhMarkKey is another one after each start, so a mark tells nothing about a password.
var ywhMarkKey = []byte(rand.Text())

func ywhMark(parts ...string) []byte {
	mac := hmac.New(sha256.New, ywhMarkKey)
	for _, p := range parts {
		fmt.Fprintf(mac, "%d:%s", len(p), p)
	}
	return mac.Sum(nil)
}

var errYWHCode = errors.New("YesWeHack refused the 2FA code. If this stays, save the account's 2FA secret again")

// ywhReauth signs in to YesWeHack with email and password, and a code when the account has 2FA,
// and returns a fresh JWT. It speaks HTTP itself: bbscope ends the process when a login fails.
func ywhReauth(email, password, totpSecret string) (string, error) {
	if strings.TrimSpace(email) == "" || strings.TrimSpace(password) == "" {
		return "", fmt.Errorf("email and password required for YWH re-auth")
	}
	kept, _ := ywhSignIns.LoadOrStore(strings.ToLower(strings.TrimSpace(email)), &ywhSignIn{})
	s := kept.(*ywhSignIn)
	s.mu.Lock()
	defer s.mu.Unlock()
	if with := ywhMark(email, password, totpSecret); !hmac.Equal(s.with, with) {
		s.with, s.at, s.worked = with, time.Time{}, false
	}
	if time.Since(s.at) < ywhCodeLife {
		return s.token, s.err
	}
	s.token, s.err = ywhLogin(email, password, totpSecret)
	if errors.Is(s.err, errYWHCode) && s.worked {
		// The secret is right, so the code was used just before, here or elsewhere.
		ywhNextCode()
		s.token, s.err = ywhLogin(email, password, totpSecret)
	}
	s.at, s.worked = time.Now(), s.worked || s.err == nil
	return s.token, s.err
}

func ywhLogin(email, password, totpSecret string) (string, error) {
	var in struct {
		Token     string `json:"token"`
		TOTPToken string `json:"totp_token"`
	}
	status, err := ywhAuthPost("/login", map[string]string{"email": email, "password": password}, &in)
	switch {
	case err != nil:
		return "", fmt.Errorf("YWH login: %w", err)
	case status != http.StatusOK:
		return "", fmt.Errorf("YWH login failed (%d) — check email/password", status)
	case in.Token != "":
		return in.Token, nil // account has no 2FA
	case in.TOTPToken == "":
		return "", fmt.Errorf("YWH login: neither token nor totp_token returned")
	case strings.TrimSpace(totpSecret) == "":
		return "", fmt.Errorf("YWH account has 2FA enabled but no TOTP secret is stored")
	}
	code, err := generateTOTP(totpSecret)
	if err != nil {
		return "", err
	}
	status, err = ywhAuthPost("/account/totp", map[string]string{"token": in.TOTPToken, "code": code}, &in)
	switch {
	case err != nil:
		return "", fmt.Errorf("YWH 2FA: %w", err)
	case status == http.StatusBadRequest || status == http.StatusUnauthorized:
		return "", errYWHCode
	case status != http.StatusOK:
		return "", fmt.Errorf("YWH 2FA failed (%d)", status)
	case in.Token == "":
		return "", fmt.Errorf("YWH 2FA: no token in response")
	}
	return in.Token, nil
}

// ywhAuthPost sends one step of the sign-in and reads its answer into out when it is a 200.
func ywhAuthPost(path string, send map[string]string, out any) (int, error) {
	raw, err := json.Marshal(send)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequest("POST", ywhAuthBase+path, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return resp.StatusCode, fmt.Errorf("the answer cannot be read: %w", err)
	}
	return resp.StatusCode, nil
}
