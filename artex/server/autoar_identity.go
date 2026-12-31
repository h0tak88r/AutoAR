package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
)

// AutoAR mode: ARTEX runs behind AutoAR, which signs in the users and signs
// every request it forwards. It is on when AUTOAR_HUNT_SECRET is set; without
// it nothing in the autoar_*.go files applies.
const (
	// AutoARSecretEnv holds the secret AutoAR and this server share.
	AutoARSecretEnv = "AUTOAR_HUNT_SECRET"
	// AutoARURLEnv is AutoAR's own origin: the one private address the model
	// guard lets through.
	AutoARURLEnv = "AUTOAR_URL"

	autoarMinSecretLen = 32
	// autoarMaxSkew is how far X-Autoar-Time may be off, in either direction.
	autoarMaxSkew = 120 * time.Second
	// autoarStreamMax bounds an event stream. AutoAR checks a login only when a
	// request starts, so the browser has to reconnect now and then.
	autoarStreamMax = 30 * time.Minute

	roleAdmin   = "admin"
	roleMember  = "member"
	roleReader  = "reader"  // AutoAR on somebody's behalf, for texts without passwords and keys
	roleService = "service" // AutoAR itself
)

// autoarMode is the configuration of AutoAR mode.
type autoarMode struct {
	secret []byte
	origin *url.URL // nil when AUTOAR_URL is not set
	userID int64    // users.id of the ARTEX row, which stands for every AutoAR user

	planLimits sync.Map // task id -> the limit on planning calls its last note named
	// signupsKnown has the hunts whose sign-up addresses the delete guard knows (autoar_signup.go).
	signupsKnown sync.Map
	// callbackHost is the public host of the callback addresses (autoar_callbacks.go).
	callbackHost atomic.Pointer[string]
	// callbackAttrs keeps what an agent created a callback address for, by address id.
	callbackAttrs sync.Map
	// lentTried has the hosts that each work tried in the lent browser (autoar_challenge.go).
	lentTried sync.Map
}

// AutoARFromEnv reads AutoAR mode from the environment. The option does nothing
// when AUTOAR_HUNT_SECRET is not set. The error never contains the secret.
func AutoARFromEnv(getenv func(string) string) (Option, error) {
	secret := strings.TrimSpace(getenv(AutoARSecretEnv))
	if secret == "" {
		return func(*Server) {}, nil
	}
	if len(secret) < autoarMinSecretLen {
		return nil, fmt.Errorf("%s must be at least %d characters long", AutoARSecretEnv, autoarMinSecretLen)
	}
	mode := &autoarMode{secret: []byte(secret)}
	if raw := strings.TrimSpace(getenv(AutoARURLEnv)); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || urlOrigin(u) == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("%s must be an http or https address without a path, for example http://api:8000", AutoARURLEnv)
		}
		mode.origin = u
	}
	return func(s *Server) { s.autoar = mode }, nil
}

// start applies the settings outside the Server and looks up the user row.
func (a *autoarMode) start(s *Server) {
	intercept.SetIdentify(nil)
	agent.FitCalls(a != nil)
	if a == nil {
		return
	}
	if s.ctx != nil { // tests start a bare Server
		go reapOrphans(s.ctx) // agent commands run as children of this process
	}
	if a.origin == nil {
		log.Printf("[autoar] %s is not set: models served by AutoAR are refused when its address is private", AutoARURLEnv)
	}
	if s.m == nil || s.m.pg == nil {
		return
	}
	intercept.SetIdentify(s.identify)
	s.m.traffic.BashLoopGuard().TellOwnRequests()
	u, err := s.m.pg.GetUserByUsername(artexUsername)
	if err != nil || u == nil {
		log.Printf("[autoar] user row %s not found: %v", artexUsername, err)
		return
	}
	a.userID = u.ID
	if host, ok, err := s.m.pg.GetSetting(callbackHostSetting); err == nil && ok {
		a.callbackHost.Store(&host)
	}
	intercept.SetCallbackHost(func() string {
		if host := a.callbackHost.Load(); host != nil {
			return *host
		}
		return ""
	})
}

// autoarSignature is the hex HMAC-SHA256 AutoAR sends in X-Autoar-Signature.
func autoarSignature(secret []byte, method, path, user, role, ts string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(strings.Join([]string{"v1", method, path, user, role, ts}, "\n")))
	return hex.EncodeToString(m.Sum(nil))
}

// principal returns the caller AutoAR signed r for.
func (a *autoarMode) principal(r *http.Request, now time.Time) (Principal, error) {
	user, role := r.Header.Get("X-Autoar-User"), r.Header.Get("X-Autoar-Role")
	ts, sig := r.Header.Get("X-Autoar-Time"), r.Header.Get("X-Autoar-Signature")
	if sig == "" {
		return Principal{}, errNoToken
	}
	want := autoarSignature(a.secret, r.Method, r.URL.EscapedPath(), user, role, ts)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return Principal{}, errInvalidSession
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return Principal{}, errInvalidSession
	}
	at := time.Unix(sec, 0)
	if at.Before(now.Add(-autoarMaxSkew)) || at.After(now.Add(autoarMaxSkew)) {
		return Principal{}, errInvalidSession
	}
	if user == "" || (role != roleAdmin && role != roleMember && role != roleReader && role != roleService) {
		return Principal{}, errInvalidSession
	}
	return Principal{UserID: a.userID, Username: user, Method: AuthAutoAR, Role: role,
		IssuedAt: at, ExpiresAt: at.Add(autoarMaxSkew)}, nil
}

// closedToMembers are the perm.Admin routes that members do not have: the MCP servers, and
// what only AutoAR itself asks for.
var closedToMembers = regexp.MustCompile(` /api/(?:mcp|autoar)(?:/|$)| /api/sync/scopesentry/datasource$`)

// mayUse reports whether p may use the perm.Admin route pattern. ARTEX's own login has
// one user, who may do everything.
func (p Principal) mayUse(pattern string) bool {
	return p.Method != AuthAutoAR || p.Role == roleAdmin || p.Role == roleService ||
		p.Role == roleMember && !closedToMembers.MatchString(pattern)
}

// isReader reports whether the answer to r leaves out stored secrets.
func isReader(r *http.Request) bool {
	p, ok := requestPrincipal(r)
	return ok && p.Method == AuthAutoAR && p.Role == roleReader
}

// isMember reports whether r comes from an AutoAR member, or was made for one to read.
func isMember(r *http.Request) bool {
	p, ok := requestPrincipal(r)
	return ok && p.Method == AuthAutoAR && (p.Role == roleMember || p.Role == roleReader)
}

// passwordAuth serves ARTEX's own login routes, which do not exist in AutoAR mode.
func (s *Server) passwordAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.autoar != nil {
			writeErr(w, 404, "Sign in through AutoAR")
			return
		}
		h(w, r)
	}
}

// streamDeadline reports true until d has passed.
func streamDeadline(d time.Duration) func() bool {
	end := time.Now().Add(d)
	return func() bool { return time.Now().Before(end) }
}

// urlOrigin returns scheme://host:port in one spelling, or "" when u is not an
// absolute http or https URL.
func urlOrigin(u *url.URL) string {
	if u == nil || u.Opaque != "" || u.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	port, ok := urlEffectivePort(u)
	if !ok {
		return ""
	}
	return scheme + "://" + strings.ToLower(u.Hostname()) + ":" + strconv.Itoa(port)
}

// trusts reports whether u is on AutoAR's origin.
func (a *autoarMode) trusts(u *url.URL) bool {
	if a == nil || a.origin == nil {
		return false
	}
	o := urlOrigin(u)
	return o != "" && o == urlOrigin(a.origin)
}

var errStarterRole = errors.New("started_by_role must be admin or member")

// starter is the AutoAR user a task or a chat turn runs for.
type starter struct {
	User, Role string
	Direct     bool // the person is asking right now, not a trigger acting for them
}

// starterFor returns who a task created by r runs for. Only AutoAR itself may
// name somebody else; from anybody else user and role are ignored.
func starterFor(r *http.Request, user, role string) (starter, error) {
	p, ok := requestPrincipal(r)
	if !ok || p.Method != AuthAutoAR {
		return starter{}, nil
	}
	switch p.Role {
	case roleAdmin:
		return starter{User: p.Username, Role: roleAdmin}, nil
	case roleMember, roleReader:
		return starter{User: p.Username, Role: roleMember}, nil
	}
	user = strings.TrimSpace(user)
	if user == "" {
		user = p.Username
	}
	switch role {
	case "":
		role = roleMember
	case roleAdmin, roleMember:
	default:
		return starter{}, errStarterRole
	}
	return starter{User: firstLine(user, 128), Role: role}, nil
}

// requestStarter is starterFor without a named user.
func requestStarter(r *http.Request) starter {
	st, _ := starterFor(r, "", "")
	st.Direct = true
	return st
}
