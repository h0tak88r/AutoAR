package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Owner auth: a single password (the host operator). On success we set an
// HMAC-signed session cookie carrying only an expiry — no server-side session
// store needed. This panel is operator-only; it is not multi-user.
const sessionCookie = "panel_session"

type Auth struct {
	password string
	secret   []byte
	ttl      time.Duration
}

func NewAuth(password, secret string, ttl time.Duration) *Auth {
	return &Auth{password: password, secret: []byte(secret), ttl: ttl}
}

func (a *Auth) sign(exp int64) string {
	payload := strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + hex.EncodeToString(mac.Sum(nil))
}

func (a *Auth) valid(cookie string) bool {
	parts := strings.SplitN(cookie, ".", 2)
	if len(parts) != 2 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, a.secret)
	mac.Write(payload)
	want := mac.Sum(nil)
	got, err := hex.DecodeString(parts[1])
	if err != nil || subtle.ConstantTimeCompare(want, got) != 1 {
		return false
	}
	exp, err := strconv.ParseInt(string(payload), 10, 64)
	return err == nil && time.Now().Unix() < exp
}

// Login checks the password and, if good, sets the session cookie.
func (a *Auth) Login(w http.ResponseWriter, password string, secure bool) bool {
	if a.password == "" || subtle.ConstantTimeCompare([]byte(password), []byte(a.password)) != 1 {
		return false
	}
	exp := time.Now().Add(a.ttl).Unix()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: a.sign(exp), Path: "/",
		Expires: time.Unix(exp, 0), HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
	return true
}

func (a *Auth) Logout(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
}

func (a *Auth) LoggedIn(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	return err == nil && a.valid(c.Value)
}

// Require wraps a handler, redirecting unauthenticated browsers to /login and
// refusing unauthenticated API calls with 401.
func (a *Auth) Require(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.LoggedIn(r) {
			h(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	}
}
