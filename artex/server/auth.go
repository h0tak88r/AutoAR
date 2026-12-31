package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

const (
	jwtKeyFilename    = "jwt.key"
	authPassKey       = "auth.password_hash"
	authPwdVersionKey = "auth.password_version"
	jwtTTL            = 7 * 24 * time.Hour
	keyChars          = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// authLegacyRefusedKey set to "1" refuses tokens without a session row.
	authLegacyRefusedKey = "auth.legacy_tokens_refused"
	// authLegacyCutoffKey records the immutable Unix timestamp of the first
	// startup that migrated a pre-session-row password from settings, so
	// restarts never reopen the grace window for no-jti tokens.
	authLegacyCutoffKey = "auth.legacy_tokens_cutoff"

	// The lower bound matches the setup page's frontend validation — validation that
	// lives only in the frontend is as good as none: hitting the API directly bypasses
	// it. The upper bound is bcrypt's hard limit: past 72 bytes GenerateFromPassword returns ErrPasswordTooLong; rejecting early beats a cryptic "password encryption failed".
	// Both apply to new passwords only (init, change-password); login never checks
	// length, so passwords set under the old 8-character minimum still log in.
	minPasswordRunes = 12
	maxPasswordBytes = 72

	pwdLimitTokenPrefix = "tok:"
)

// errDataSourceUnavailable is the uniform reply when a password-related read fails.
// These handlers must never mistake a failed read for "not set": authInit once let an
// unauthenticated request through on a database error, overwriting the admin password.
const errDataSourceUnavailable = "Data source temporarily unavailable, please retry later"

// pwdState values. The zero value is unread, which still accepts a valid token
// at version 0. unreadable means a startup read failed and every token is rejected.
const (
	pwdUnread int32 = iota
	pwdReady
	pwdUnreadable
)

// validatePassword returns an empty string when passing, otherwise a reason ready to show the user.
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("Password must be at least %d characters", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("Password must not exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

// jwtLegacyBaseDir is the second legacy key location (the executable's directory,
// where releases before ARTEX_JWT_KEY_DIR wrote the key). A var so tests can point it
// at a temp dir.
var jwtLegacyBaseDir = config.BaseDir

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// ARTEX_JWT_KEY_DIR (the /app/keys volume in Docker) or the project base dir, NOT
// the browsable workspace root (dataDir) — the signing key must never be
// listable/downloadable via the file manager. When keyDir/jwt.key is missing, a key
// at dataDir/jwt.key, then at BaseDir()/jwt.key, is migrated (key preserved, so
// sessions stay valid) and the old file removed. Otherwise a random key is
// generated. An existing key file is never overwritten.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create jwt key dir: %w", err)
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod jwt key dir: %w", err)
	}
	path := filepath.Join(keyDir, jwtKeyFilename)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := migrateJWTKey(path, dataDir); err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err == nil {
		// keyDir is enforced 0700 above, but an existing key file may predate
		// this check (restored from a backup, copied by hand) and still be
		// group- or world-readable: tighten it to 0600 before using it.
		// An owner-only file (0400 on a read-only mount, say) is already
		// safe, and chmod would fail there with EROFS, so only change the
		// mode when it actually exposes the key.
		if fi, statErr := os.Stat(path); statErr != nil {
			return nil, fmt.Errorf("stat jwt key: %w", statErr)
		} else if perm := fi.Mode().Perm(); perm&0o077 != 0 || perm&0o400 == 0 {
			if err := os.Chmod(path, 0o600); err != nil {
				return nil, fmt.Errorf("chmod jwt key: %w", err)
			}
		}
		key := strings.TrimSpace(string(data))
		if len(key) < 32 {
			return nil, fmt.Errorf("jwt key %s is shorter than 32 bytes; fix or remove it (it is never overwritten)", path)
		}
		return []byte(key), nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read jwt key: %w", err)
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := writeNewJWTKey(path, buf); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] new JWT key written to %s", path)
	return buf, nil
}

// migrateJWTKey copies the first legacy key found (dataDir, then BaseDir) to dst
// and removes the old file. Candidates equal to dst are skipped.
func migrateJWTKey(dst, dataDir string) error {
	for _, src := range []string{
		filepath.Join(dataDir, jwtKeyFilename),
		filepath.Join(jwtLegacyBaseDir(), jwtKeyFilename),
	} {
		if samePath(src, dst) {
			continue
		}
		data, err := os.ReadFile(src)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			log.Printf("[auth] cannot read legacy JWT key %s: %v", src, err)
			continue
		}
		if err := writeNewJWTKey(dst, data); err != nil {
			return fmt.Errorf("migrate jwt key from %s: %w", src, err)
		}
		if err := os.Remove(src); err != nil {
			log.Printf("[auth] JWT key copied to %s but the old file %s could not be removed: %v", dst, src, err)
		}
		log.Printf("[auth] JWT key migrated from %s to %s", src, dst)
		return nil
	}
	return nil
}

// writeNewJWTKey creates path with mode 0600, failing if it already exists.
func writeNewJWTKey(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func samePath(a, b string) bool {
	if absA, err := filepath.Abs(a); err == nil {
		a = absA
	}
	if absB, err := filepath.Abs(b); err == nil {
		b = absB
	}
	return a == b
}

// jwtIssuer and jwtAudience go into every new session token. Tokens issued
// before they were added carry neither claim and are still accepted.
const (
	jwtIssuer   = "artex"
	jwtAudience = "artex-api"
)

// sessionClaims carries the password version the token was signed under.
// Two changes in the same second get different versions, so a cutoff based on
// the issued-at second cannot leave the older token valid.
type sessionClaims struct {
	Pwd int64 `json:"pwd"`
	jwt.RegisteredClaims
}

// signSessionJWT issues an HS256 token for the user named sub, bound to a
// password version and to the session row jti, expiring at exp. Only
// issueSession calls it, after creating that row. A token without a jti or a
// subject is refused here, so no new token can skip the session row.
func signSessionJWT(key []byte, version int64, jti, sub string, exp time.Time) (string, error) {
	if jti == "" || sub == "" {
		return "", errors.New("session token without a session id or user")
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd: version,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{jwtAudience},
			Subject:   sub,
			ID:        jti,
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(key)
}

// parseSessionJWT returns the claims of tokenStr when it is a valid,
// non-expired session token. Only HS256 is accepted, and a token without exp
// is refused (every release has set it). The iss and aud claims
// are checked when present; tokens issued before they were added have neither.
func parseSessionJWT(tokenStr string, key []byte) (*sessionClaims, bool) {
	claims := &sessionClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(*jwt.Token) (any, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
	if err != nil || !t.Valid {
		return nil, false
	}
	if claims.Issuer != "" && claims.Issuer != jwtIssuer {
		return nil, false
	}
	if len(claims.Audience) > 0 && !slices.Contains(claims.Audience, jwtAudience) {
		return nil, false
	}
	return claims, true
}

// verifyJWT returns true when tokenStr is a valid, non-expired session token
// for the password version (verifiedClaims). It does not read the session
// row; sessionOK does.
func verifyJWT(tokenStr string, key []byte, version int64) bool {
	_, ok := verifiedClaims(tokenStr, key, version)
	return ok
}

// verifiedClaims returns the claims of tokenStr when it is a valid,
// non-expired session token (parseSessionJWT). version 0 means no password
// change is stored yet, and any valid token is accepted. A later version
// requires the token's pwd claim to equal it.
func verifiedClaims(tokenStr string, key []byte, version int64) (*sessionClaims, bool) {
	claims, ok := parseSessionJWT(tokenStr, key)
	if !ok || (version > 0 && claims.Pwd != version) {
		return nil, false
	}
	return claims, true
}

// sessionOK reports whether token is a live session (principalForToken). A
// failed password version read or a failed session lookup rejects the token.
// Streams call it on every event and keep-alive, so a revoked session ends
// them. ctx is the stream's: a client that leaves ends the check too.
func (s *Server) sessionOK(ctx context.Context, token string) bool {
	_, err := s.principalForToken(ctx, token)
	return err == nil
}

// streamSession returns the check a stream repeats while it is open: the
// session of r's token, or with AutoAR in front the age of the stream.
func (s *Server) streamSession(r *http.Request) func() bool {
	if s.autoar != nil {
		return streamDeadline(autoarStreamMax)
	}
	tok := extractToken(r)
	return func() bool { return s.sessionOK(r.Context(), tok) }
}

// principalForToken returns the principal of token when it is a live session:
// a valid token for the password version this process has loaded, whose
// session row is active and belongs to the user the token names (sub), or a
// token from before session rows (legacyTokenOK) while ARTEX was enabled at
// the last password state read. Every other token gets errInvalidSession. A
// store error is returned as it is: the token is rejected then too, and the
// caller answers 503 instead of 401 (writeAuthError).
//
// While the password state is unreadable every token gets errInvalidSession,
// not a store error: only a login reads that state again, so a 503 would
// leave the console waiting with no way back.
func (s *Server) principalForToken(ctx context.Context, token string) (Principal, error) {
	if token == "" || s.pwdState.Load() == pwdUnreadable {
		return Principal{}, errInvalidSession
	}
	claims, ok := verifiedClaims(token, s.jwtKey, s.pwdVersion.Load())
	// Every token this server issued has iat (signSessionJWT, and
	// legacyTokenOK requires it), so the principal always has an issue time.
	if !ok || claims.IssuedAt == nil {
		return Principal{}, errInvalidSession
	}
	p := Principal{
		Username:  claims.Subject,
		SessionID: claims.ID,
		Method:    AuthPassword,
		IssuedAt:  claims.IssuedAt.Time,
		ExpiresAt: claims.ExpiresAt.Time, // parseSessionJWT requires exp
	}
	if claims.ID == "" {
		userID, cutoff, allowed := s.sessCache.legacyUser()
		if !allowed || !legacyTokenOKAt(claims, cutoff, time.Now()) {
			return Principal{}, errInvalidSession
		}
		p.UserID, p.Method = userID, AuthLegacyToken
		return p, nil
	}
	userID, active, err := s.sessionActive(ctx, claims.ID, claims.Subject)
	if err != nil {
		return Principal{}, err
	}
	if !active {
		return Principal{}, errInvalidSession
	}
	p.UserID = userID
	return p, nil
}

// legacyIssuedBefore is when this process started. Tokens without a jti were
// issued by releases before session rows; this one never issues them. One
// issued after an upgrade (by an older replica, or after a rollback) is
// accepted only if its iat is before this process started.
var legacyIssuedBefore = time.Now()

var legacyTokenLog sync.Once

// legacyTokenOK decides whether a valid token without a jti is accepted using
// the process-start cutoff. Production servers persist an immutable cutoff in
// settings (auth.legacy_tokens_cutoff) on genuine pre-session-row upgrades and
// permanently refuse no-jti tokens on fresh installs, password changes, and once
// jwtTTL has elapsed past the persisted cutoff.
func legacyTokenOK(c *sessionClaims) bool {
	return legacyTokenOKAt(c, legacyIssuedBefore, time.Now())
}

func legacyTokenOKAt(c *sessionClaims, cutoff, now time.Time) bool {
	if cutoff.IsZero() {
		cutoff = legacyIssuedBefore
	}
	if !now.Before(cutoff.Add(jwtTTL)) {
		return false
	}
	if c.Subject != artexUsername || c.IssuedAt == nil || c.ExpiresAt == nil ||
		!c.IssuedAt.Before(cutoff) || c.ExpiresAt.Sub(c.IssuedAt.Time) > jwtTTL {
		return false
	}
	legacyTokenLog.Do(func() {
		log.Printf("[auth] accepting session tokens issued before session rows (no session id) until they expire")
	})
	return true
}

// artexUsername is the break-glass account that migration 0029 seeds: the
// first-time setup sets its password, and /api/auth/status reports on it.
const artexUsername = "ARTEX"

// sessionStore is the part of *db.DB that backs session tokens. A field on
// Server so tests can run login without PostgreSQL.
type sessionStore interface {
	GetUserByUsername(username string) (*db.User, error)
	CreateSession(id string, userID int64, expiresAt time.Time, userAgent, clientIP string) (*db.UserSession, error)
	GetSession(ctx context.Context, id string) (*db.UserSession, error)
	TouchSession(ctx context.Context, id string) (bool, error)
	RevokeSession(id string) (bool, error)
	DeleteExpiredSessions() (int64, error)
}

var errNoSessionStore = errors.New("session store unavailable")

func (s *Server) sessionStore() sessionStore {
	if s.sessions != nil {
		return s.sessions
	}
	if s.m != nil && s.m.pg != nil {
		return s.m.pg
	}
	return nil
}

// sessionActive reports whether the session row id exists, is not revoked,
// has not expired, and belongs to the user named sub whose account is not
// disabled. Any store error rejects the session. A row found active is
// trusted for sessionRecheck without another read (sessionCache), so a
// streaming handler that checks its token on every event does not read the
// table on every event. The use is recorded in last_seen_at at most once per
// sessionTouchInterval per session and process, roughly: an entry dropped
// from the bounded cache or by revokedAll is touched again early. userID is
// the row's user id.
func (s *Server) sessionActive(ctx context.Context, id, sub string) (userID int64, active bool, err error) {
	store := s.sessionStore()
	if store == nil {
		return 0, false, errNoSessionStore
	}
	now := time.Now()
	if userID, ok := s.sessCache.fresh(id, sub, now); ok {
		return userID, true, nil
	}
	// Every stream repeats this check, and requireAuth makes it before the stream opens.
	// A blocked query must end when the client leaves (ctx), and also when the server
	// stops: http.Server.Shutdown waits for the handler.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if s.ctx != nil && s.ctx.Err() == nil {
		defer context.AfterFunc(s.ctx, cancel)()
	} else if s.ctx != nil {
		// The server already stopped (tests also build one on a cancelled context), but
		// this request is still served. The limit keeps a blocked query from holding Shutdown.
		ctx, cancel = context.WithTimeout(ctx, time.Second)
		defer cancel()
	}
	gen := s.sessCache.generation()
	sess, err := store.GetSession(ctx, id)
	if err != nil {
		logSessionStoreError("session lookup", err)
		return 0, false, err
	}
	if sess == nil || !sess.Active(now) || sess.Username != sub {
		return 0, false, nil
	}
	if s.sessCache.touchDue(id, now) {
		ok, err := store.TouchSession(ctx, id)
		if err != nil {
			s.sessCache.forget(id)
			logSessionStoreError("session touch", err)
			return 0, false, err
		}
		if !ok { // revoked or expired since the read
			s.sessCache.forget(id)
			return 0, false, nil
		}
	}
	s.sessCache.remember(id, sub, sess.UserID, gen, now, sess.ExpiresAt)
	return sess.UserID, true, nil
}

var sessionErrLogAt atomic.Int64

// logSessionStoreError logs a session store failure (lookup, touch, create,
// revoke, expired-row delete) at most once per 10 seconds for all of them:
// during an outage every request fails the same way.
func logSessionStoreError(what string, err error) {
	if errors.Is(err, context.Canceled) {
		return // the client left or the server stopped; the store did not fail
	}
	now := time.Now().Unix()
	last := sessionErrLogAt.Load()
	if now-last < 10 || !sessionErrLogAt.CompareAndSwap(last, now) {
		return
	}
	log.Printf("[auth] %s failed: %v", what, err)
}

const (
	// sessionRecheck is how long a session row found active is trusted
	// without reading it again. A revocation in this process (logout,
	// password change) takes effect at once; one written by another process
	// (rotate-secrets, reset-password.sh) within this time. The same holds
	// for a disabled user (the row read joins users): code in this process
	// that calls db.DisableUser must call sessCache.revokedAll after it.
	sessionRecheck       = 2 * time.Second
	sessionTouchInterval = time.Minute
	sessionCacheMax      = 4096
	userAgentMaxBytes    = db.SessionUserAgentMax
)

// sessionCache remembers, per session id, until when the row is trusted as
// active and when last_seen_at was last written. It holds at most
// sessionCacheMax entries; when full it keeps only entries still in use, at
// most half of the limit, so at worst a session is read or touched early.
//
// A revocation in this process bumps gen. A check that read the row before
// the bump does not remember it (remember compares gen), so a concurrent
// check cannot put a revoked session back.
type sessionCache struct {
	mu      sync.Mutex
	gen     uint64
	entries map[string]sessionCacheEntry
	// legacyRefused: tokens without a session row are refused, because
	// ARTEX was disabled or missing, or auth.legacy_tokens_refused was set
	// (fresh install, password rotation, or expired migration cutoff).
	// legacyCutoff holds the immutable migration cutoff persisted in settings
	// (zero when not loaded from the database).
	legacyRefused bool
	legacyUserID  int64
	legacyCutoff  time.Time
}

// setLegacyUser records the ARTEX user and the refusal setting read with the
// password state: tokens without a session row are refused while the user is
// missing or disabled, or when refused is set.
func (c *sessionCache) setLegacyUser(artex *db.User, refused bool) {
	c.setLegacyPolicy(artex, refused, time.Time{})
}

func (c *sessionCache) setLegacyPolicy(artex *db.User, refused bool, cutoff time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.legacyRefused = refused || artex == nil || artex.DisabledAt != nil
	c.legacyUserID = 0
	if artex != nil {
		c.legacyUserID = artex.ID
	}
	c.legacyCutoff = cutoff
}

func (c *sessionCache) refuseLegacy() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.legacyRefused = true
	c.legacyCutoff = time.Time{}
}

// legacyUser reports whether tokens without a session row may be accepted,
// the cutoff timestamp for legacy tokens, and the id of the user they act for.
func (c *sessionCache) legacyUser() (userID int64, cutoff time.Time, allowed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.legacyUserID, c.legacyCutoff, !c.legacyRefused
}

type sessionCacheEntry struct {
	activeUntil time.Time // zero: not trusted, read the row
	touched     time.Time
	user        string // the token subject the row was found active for
	userID      int64  // the row's user id
}

func (c *sessionCache) generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

// fresh reports whether id was found active for user recently enough to skip
// the read, and returns the row's user id then.
func (c *sessionCache) fresh(id, user string, now time.Time) (userID int64, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, found := c.entries[id]
	if !found || e.user != user || !now.Before(e.activeUntil) {
		return 0, false
	}
	return e.userID, true
}

// touchDue reports whether last_seen_at should be written now, and if so
// records now.
func (c *sessionCache) touchDue(id string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	if ok && now.Sub(e.touched) < sessionTouchInterval {
		return false
	}
	e.touched = now
	c.put(id, e, now)
	return true
}

// remember trusts id as active for user (userID) until now+sessionRecheck
// (never past its expiry), unless a revocation happened since gen was read.
func (c *sessionCache) remember(id, user string, userID int64, gen uint64, now, expires time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen {
		return
	}
	e := c.entries[id]
	e.activeUntil, e.user, e.userID = now.Add(sessionRecheck), user, userID
	if expires.Before(e.activeUntil) {
		e.activeUntil = expires
	}
	c.put(id, e, now)
}

// put stores e under id; c.mu is held.
func (c *sessionCache) put(id string, e sessionCacheEntry, now time.Time) {
	if _, ok := c.entries[id]; !ok && len(c.entries) >= sessionCacheMax {
		kept := make(map[string]sessionCacheEntry)
		for k, v := range c.entries {
			if len(kept) >= sessionCacheMax/2 {
				break
			}
			if now.Before(v.activeUntil) || now.Sub(v.touched) < sessionTouchInterval {
				kept[k] = v
			}
		}
		c.entries = kept
	}
	if c.entries == nil {
		c.entries = make(map[string]sessionCacheEntry)
	}
	c.entries[id] = e
}

// forget drops id after a failed or negative check.
func (c *sessionCache) forget(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, id)
}

// revoked stops trusting id and bumps gen, after a revocation in this
// process. The touch time is kept: a revoked row needs no touch.
func (c *sessionCache) revoked(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	if e, ok := c.entries[id]; ok {
		e.activeUntil = time.Time{}
		c.entries[id] = e
	}
}

// revokedAll drops every entry and bumps gen, after a password change.
func (c *sessionCache) revokedAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.entries = nil
}

// newSessionID returns a random 128-bit session id (the token's jti).
func newSessionID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// issueSession creates a session row for user u and returns a token that
// carries its id and u's name. The row expires with the token. Expired rows
// are deleted here too: login is rare and rate limited, so this keeps the
// table small without a background job; a failed delete is logged and login
// goes on.
func (s *Server) issueSession(r *http.Request, u *db.User, version int64) (string, error) {
	store := s.sessionStore()
	if store == nil {
		return "", errNoSessionStore
	}
	if u.DisabledAt != nil {
		return "", errAccountDisabled
	}
	if _, err := store.DeleteExpiredSessions(); err != nil {
		logSessionStoreError("deleting expired sessions", err)
	}
	jti, err := newSessionID()
	if err != nil {
		return "", err
	}
	// NumericDate keeps whole seconds; the row gets the same instant.
	exp := time.Now().Add(jwtTTL).Truncate(time.Second)
	if _, err := store.CreateSession(jti, u.ID, exp, sessionUserAgent(r), clientIP(r, s.trustedProxies)); err != nil {
		// db.ErrUserDisabled covers a missing user too; the caller read the
		// user, so here it means disabled (or deleted) since then.
		if errors.Is(err, db.ErrUserDisabled) {
			return "", errAccountDisabled
		}
		return "", err
	}
	// The only call of signSessionJWT: the row exists before the token.
	return signSessionJWT(s.jwtKey, version, jti, u.Username, exp)
}

var errAccountDisabled = errors.New("account is disabled")

// issueSessionFailed answers a failed issueSession: 403 for a disabled
// account, 503 for anything else.
func issueSessionFailed(w http.ResponseWriter, err error) {
	if errors.Is(err, errAccountDisabled) {
		writeErr(w, 403, "Account is disabled")
		return
	}
	logSessionStoreError("creating a session", err)
	writeErr(w, 503, errDataSourceUnavailable)
}

// sessionUserAgent returns the User-Agent cut to userAgentMaxBytes on a
// character boundary, as valid UTF-8 without control, format (such as the
// right-to-left override U+202E) or line and paragraph separator characters,
// so it is stored and shown as one plain line.
func sessionUserAgent(r *http.Request) string {
	ua := r.UserAgent()
	if len(ua) > userAgentMaxBytes {
		ua = ua[:userAgentMaxBytes]
	}
	return strings.Map(func(c rune) rune {
		if unicode.In(c, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(ua, ""))
}

// passwordHashKey is the setting where releases before the users table kept
// the ARTEX password hash. loadPasswordVersion moves a hash found there onto
// the ARTEX row.
func (s *Server) passwordHashKey() string {
	if s.authHashKey != "" {
		return s.authHashKey
	}
	return authPassKey
}

func (s *Server) passwordVersionKey() string {
	if s.authVersionKey != "" {
		return s.authVersionKey
	}
	return authPwdVersionKey
}

// legacyRefusedKey is the setting that, set to "1", refuses every token
// without a session row (InsertPassword, RotatePassword, MovePasswordSetting,
// and loadPasswordVersion set it).
func (s *Server) legacyRefusedKey() string {
	if s.authVersionKey != "" {
		return s.authVersionKey + ".legacy_refused"
	}
	return authLegacyRefusedKey
}

func (s *Server) legacyCutoffKey() string {
	if s.authVersionKey != "" {
		return s.authVersionKey + ".legacy_cutoff"
	}
	return authLegacyCutoffKey
}

// applyPasswordVersion records a version that was just committed.
func (s *Server) applyPasswordVersion(n int64) {
	s.pwdVersion.Store(n)
	s.pwdState.Store(pwdReady)
}

// approver is who a human decision is recorded for: the user name of the
// request's principal. The decision is recorded for the session that was let
// in, without a second check that a concurrent logout could fail. A request
// without a principal (a handler called outside requireAuth) gets "".
func (s *Server) approver(r *http.Request) string {
	p, ok := requestPrincipal(r)
	if !ok {
		return ""
	}
	return p.Username
}

// extractToken reads the JWT from Authorization: Bearer only. URLs must never
// carry reusable session credentials, including for SSE. A cookie is never a
// session either: the browser attaches cookies to requests a foreign page makes,
// while a bearer token is put there by the caller. The console sends the bearer
// header on every API call; its artex_token cookie only tells the Next.js
// route guard (web/src/proxy.ts) that a login happened.
func parseBearerToken(header string) string {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(rest)
}

func extractToken(r *http.Request) string {
	return parseBearerToken(r.Header.Get("Authorization"))
}

// originMatchesRequest checks strictly whether the Origin header matches the
// request's scheme and host:port, without trusting Sec-Fetch-Site. Used by
// cors() before echoing Access-Control-Allow-Origin so a non-browser caller or
// proxy cannot trigger reflection of an arbitrary Origin via Sec-Fetch-Site.
func parseOriginHeader(raw string) (*url.URL, bool) {
	o, err := url.Parse(raw)
	if err != nil || o.Scheme == "" || o.Hostname() == "" {
		return nil, false
	}
	if o.User != nil || o.Path != "" || o.RawQuery != "" || o.Fragment != "" {
		return nil, false
	}
	return o, true
}

func originMatchesRequest(r *http.Request) bool {
	o, ok := parseOriginHeader(r.Header.Get("Origin"))
	if !ok {
		return false
	}
	target := url.URL{Host: r.Host}
	if target.Hostname() == "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return strings.EqualFold(o.Scheme, scheme) && hostWithPort(o.Host, scheme) == hostWithPort(r.Host, scheme)
}

// hostWithPort returns host in lower case with its port, the scheme's default
// when host names none.
func hostWithPort(host, scheme string) string {
	u := url.URL{Host: host}
	port := u.Port()
	if port == "" {
		port = "80"
		if scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// loopbackOrigin reports whether the Origin and the request target are both
// loopback names, on any port. `next dev` serves the console on :3000 and opens
// the live streams directly against the Go backend on :8787, which is a
// cross-origin request that the strict same-origin policy refuses. Only cors()
// uses this.
func loopbackOrigin(r *http.Request) bool {
	o, ok := parseOriginHeader(r.Header.Get("Origin"))
	if !ok {
		return false
	}
	target := url.URL{Host: r.Host}
	return isLoopbackHost(o.Hostname()) && isLoopbackHost(target.Hostname())
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// requireAuth resolves the request's principal (authenticate) and puts it in
// the request context for h; without a valid session it answers 401, and 503
// when the session store cannot be read. /api/auth/*, /api/health and
// /api/ready are exempt: they get no principal here (requirePerm resolves one
// for an authenticated route under those paths). The session is only ever
// the bearer token (extractToken), so a foreign page cannot act with the
// operator's session through a cookie the browser attaches on its own.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" || p == "/api/ready" {
			h.ServeHTTP(w, r)
			return
		}
		pr, err := s.authenticate(r)
		if err != nil {
			writeAuthError(w, err)
			return
		}
		h.ServeHTTP(w, withPrincipal(r, pr))
	})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// A read failure must answer 503, not initialized:false: on initialized:false the
// frontend ships the user to /setup to set a password (login/page.tsx); wrapping a
// database outage in a 200 pushes the user toward overwriting the existing password.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	if s.autoar != nil {
		writeJSON(w, 200, map[string]any{"initialized": true})
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	// While the password state is unreadable, a hash may still wait in the
	// old setting (loadPasswordVersion): answering from the row could send
	// the console to the setup page.
	if s.pwdState.Load() == pwdUnreadable {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	u, err := pg.GetUserByUsername(artexUsername)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": u != nil && u.PasswordHash != ""})
}

// setupTokenOut is where the setup token is printed: the stderr of the process.
// It is a variable so that tests can capture it.
var setupTokenOut io.Writer = os.Stderr

// initSetupToken generates the one-time setup token when no admin password is set
// and prints it on the server console. Without it, anyone who can reach the port
// before the operator could claim the instance through POST /api/auth/init.
// The token goes to stderr directly, not through the standard logger: the log
// sink keeps every line for /api/logs and persists it.
func (s *Server) initSetupToken() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	var hash string
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		// A hash still in the old setting counts: loadPasswordVersion
		// moves it onto the ARTEX row after this.
		hash, _, err = s.m.pg.GetSetting(s.passwordHashKey())
		if err == nil && hash == "" {
			var u *db.User
			if u, err = s.m.pg.GetUserByUsername(artexUsername); u != nil {
				hash = u.PasswordHash
			}
		}
		if err == nil {
			if hash != "" {
				return
			}
			break
		}
		log.Printf("[auth] password lookup attempt %d/3: %v", attempt, err)
		if attempt < 3 {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
		}
	}
	if err != nil {
		log.Printf("[auth] password lookup failed; not issuing a setup token: %v", err)
		return
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		log.Fatalf("[auth] generate setup token: %v", err)
	}
	token := hex.EncodeToString(buf)
	s.setupMu.Lock()
	s.setupToken = token
	s.setupMu.Unlock()
	fmt.Fprintln(setupTokenOut, time.Now().Format("2006/01/02 15:04:05"), "[auth] no admin password is set. Setup token for the /setup page:", token)
	log.Printf("[auth] no admin password is set. The setup token for the /setup page was printed on the server console (stderr); it is not kept in this log")
}

// loadPasswordVersion reads the password state: it moves a password hash
// left in the old setting (passwordHashKey) onto the ARTEX row, reads
// auth.password_version, and reads whether ARTEX is enabled and whether
// auth.legacy_tokens_refused is set, which tokens from before session rows
// need (legacyUser). A missing version key leaves the version at zero,
// which accepts every valid token. A step that
// still fails after three tries rejects every token, and setup and the status
// check answer 503. Login calls this again while the state is unreadable, and
// stays closed if that fails too.
func (s *Server) loadPasswordVersion() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	var raw, refused, cutoffRaw string
	var ok, hasCutoff, moved, legacyRefused bool
	var legacyCutoff time.Time
	var artex *db.User
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		var movedNow bool
		if movedNow, err = s.m.pg.MovePasswordSetting(s.passwordHashKey(), s.passwordVersionKey(), s.legacyRefusedKey(), s.legacyCutoffKey(), artexUsername); movedNow {
			moved = true
			log.Printf("[auth] the %s password moved from the setting %s to the users table", artexUsername, s.passwordHashKey())
		} else if errors.Is(err, db.ErrUserInvalid) {
			// No ARTEX row to move the hash onto: keep the setting and go on, so
			// other users can still sign in. ARTEX itself cannot sign in then.
			log.Printf("[auth] the setting %s holds a password but there is no local %s user; it is kept: %v", s.passwordHashKey(), artexUsername, err)
			err = nil
		}
		if err == nil {
			raw, ok, err = s.m.pg.GetSetting(s.passwordVersionKey())
		}
		if err == nil {
			refused, _, err = s.m.pg.GetSetting(s.legacyRefusedKey())
		}
		if err == nil {
			cutoffRaw, hasCutoff, err = s.m.pg.GetSetting(s.legacyCutoffKey())
		}
		if err == nil {
			artex, err = s.m.pg.GetUserByUsername(artexUsername)
		}
		if err == nil {
			legacyRefused, legacyCutoff, err = s.resolveLegacyPolicy(artex, moved, refused == "1", cutoffRaw, hasCutoff)
		}
		if err == nil {
			break
		}
		log.Printf("[auth] password version attempt %d/3: %v", attempt, err)
		if attempt < 3 {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
		}
	}
	if err != nil {
		log.Printf("[auth] password state unreadable; rejecting sessions until login can read it: %v", err)
		s.pwdState.Store(pwdUnreadable)
		return
	}
	s.sessCache.setLegacyPolicy(artex, legacyRefused, legacyCutoff)
	if !ok || raw == "" {
		s.pwdVersion.Store(0)
		s.pwdState.Store(pwdReady)
		return
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		log.Printf("[auth] password version %q is not a counter; rejecting sessions until login can read it", raw)
		s.pwdState.Store(pwdUnreadable)
		return
	}
	s.applyPasswordVersion(n)
}

// resolveLegacyPolicy determines whether pre-session-row (no-jti) tokens may
// still be accepted after startup and persists an immutable cutoff or
// permanent refusal in settings so restarts never reopen a 7-day window.
func (s *Server) resolveLegacyPolicy(artex *db.User, moved, refused bool, cutoffRaw string, hasCutoff bool) (bool, time.Time, error) {
	if refused || artex == nil || artex.DisabledAt != nil {
		return true, time.Time{}, nil
	}
	now := time.Now().UTC()
	if moved && (!hasCutoff || cutoffRaw == "") {
		cutoffUnix := strconv.FormatInt(now.Unix(), 10)
		inserted, err := s.m.pg.InsertSettingIfAbsent(s.legacyCutoffKey(), cutoffUnix)
		if err != nil {
			return true, time.Time{}, err
		}
		if inserted {
			return false, time.Unix(now.Unix(), 0).UTC(), nil
		}
		cutoffRaw, hasCutoff, err = s.m.pg.GetSetting(s.legacyCutoffKey())
		if err != nil {
			return true, time.Time{}, err
		}
	}
	if hasCutoff && cutoffRaw != "" {
		sec, err := strconv.ParseInt(strings.TrimSpace(cutoffRaw), 10, 64)
		if err != nil || sec <= 0 {
			if setErr := s.m.pg.SetSetting(s.legacyRefusedKey(), "1"); setErr != nil {
				return true, time.Time{}, setErr
			}
			return true, time.Time{}, nil
		}
		cutoff := time.Unix(sec, 0).UTC()
		if !now.Before(cutoff.Add(jwtTTL)) {
			if err := s.m.pg.SetSetting(s.legacyRefusedKey(), "1"); err != nil {
				return true, time.Time{}, err
			}
			return true, time.Time{}, nil
		}
		return false, cutoff, nil
	}
	if artex.PasswordHash != "" {
		if err := s.m.pg.SetSetting(s.legacyRefusedKey(), "1"); err != nil {
			return true, time.Time{}, err
		}
		return true, time.Time{}, nil
	}
	return false, time.Time{}, nil
}

// checkSetupToken compares got with the active setup token in constant time.
// It fails when no token is active.
func (s *Server) checkSetupToken(got string) bool {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	return s.setupToken != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.setupToken)) == 1
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
// Requires the setup token from the server log.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	// As in authStatus: a hash may still wait in the old setting.
	if s.pwdState.Load() == pwdUnreadable {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	existing, err := pg.GetUserByUsername(artexUsername)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != nil && existing.PasswordHash != "" {
		writeErr(w, 403, "Password is already set")
		return
	}
	var req struct {
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if err := decode(w, r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "Password cannot be empty")
		return
	}
	// 403, not 401: the frontend treats any 401 as an expired session and redirects to /login.
	if !s.checkSetupToken(req.SetupToken) {
		writeErr(w, 403, "Invalid setup token. The server log prints it at startup while no password is set")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	// The hash and version commit in one transaction. InsertPassword writes the
	// hash only while the row has none, so the first password stays: the read
	// above is only a fast-fail path. bcrypt runs tens of milliseconds, another
	// request may set the password meanwhile, and the read itself can fail
	// under an outage.
	version, inserted, err := pg.InsertPassword(artexUsername, string(hash), s.passwordVersionKey(), s.legacyRefusedKey())
	if err != nil {
		log.Printf("[auth] saving the password failed: %v", err)
		writeErr(w, 500, "Save failed")
		return
	}
	if !inserted {
		writeErr(w, 403, "Password is already set")
		return
	}
	s.setupMu.Lock()
	s.setupToken = ""
	s.setupMu.Unlock()
	s.applyPasswordVersion(version)
	s.sessCache.revokedAll()
	s.sessCache.refuseLegacy()
	u, err := pg.GetUserByUsername(artexUsername)
	if err == nil && u == nil {
		err = errors.New("user " + artexUsername + " is missing")
	}
	if err != nil {
		issueSessionFailed(w, err)
		return
	}
	tok, err := s.issueSession(r, u, version)
	if err != nil {
		issueSessionFailed(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the password of the request's
// user. Requires a valid session (this route is under /api/auth/* which
// requireAuth exempts, so the session is checked here) AND the current
// password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, err := s.authenticate(r)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	if wait := s.passwordChangeWait(r); wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, 429, fmt.Sprintf("Too many password change attempts, try again in %d seconds", secs))
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "New password cannot be empty")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	// authenticate matched the token's subject to its session row, or, for a
	// token from before session rows, to an enabled ARTEX. The row found by
	// name must still be the principal's user: a session check trusted from
	// the cache can be up to sessionRecheck old.
	u, err := pg.GetUserByUsername(p.Username)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil || u.DisabledAt != nil || (p.UserID != 0 && u.ID != p.UserID) {
		writeErr(w, 401, "Unauthorized")
		return
	}
	if u.PasswordHash == "" {
		writeErr(w, 403, "Password not initialized; set a password first")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.OldPassword)); err != nil {
		// 403, not 401: the frontend treats any 401 as an expired session and
		// redirects to /login. A wrong current password is a failed re-check on
		// a valid session, like authInit's bad setup token.
		writeErr(w, 403, "Current password is wrong")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	// Hash and version commit together, and every session of the user is
	// revoked in the same transaction. The version is shared by all users, so
	// this signs out every user, as before users existed. A failed write
	// returns 500 and leaves the previous session valid. This response has no
	// replacement token.
	version, err := pg.RotatePassword(u.ID, string(newHash), s.passwordVersionKey(), s.legacyRefusedKey())
	if err != nil {
		log.Printf("[auth] saving the password failed: %v", err)
		writeErr(w, 500, "Save failed")
		return
	}
	s.passwordChangeReset(r)
	s.applyPasswordVersion(version)
	s.sessCache.revokedAll()
	s.sessCache.refuseLegacy()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/logout — revokes the session of the request's token and
// answers 204. requireAuth exempts /api/auth/*, so the token is checked here:
// an invalid one gets 401. A token issued before session rows has no jti and
// nothing to revoke; it gets 204 too and stays valid until it expires
// (legacyTokenOK).
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	// The console gives up on a slow logout and signs out anyway (signOut in
	// api-fetch.ts), so the session must still be revoked after the client left.
	p, err := s.authenticate(r.WithContext(context.WithoutCancel(r.Context())))
	if err != nil {
		writeAuthError(w, err)
		return
	}
	if p.SessionID != "" {
		// authenticate read the session row, so sessionStore is not nil here.
		if _, err := s.sessionStore().RevokeSession(p.SessionID); err != nil {
			logSessionStoreError("revoking a session", err)
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		s.sessCache.revoked(p.SessionID)
	}
	w.WriteHeader(http.StatusNoContent)
}

// passwordChangeWait records one authenticated change-password attempt against
// the client IP and the session token. Either bucket can block; rotating the
// source address with a stolen token still hits the token bucket.
func (s *Server) passwordChangeWait(r *http.Request) time.Duration {
	if s.pwdLimit == nil {
		return 0
	}
	ip := clientIP(r, s.trustedProxies)
	tok := pwdLimitTokenPrefix + extractToken(r)
	return max(s.pwdLimit.allow(ip), s.pwdLimit.allow(tok))
}

func (s *Server) passwordChangeReset(r *http.Request) {
	if s.pwdLimit == nil {
		return
	}
	s.pwdLimit.reset(clientIP(r, s.trustedProxies))
	s.pwdLimit.reset(pwdLimitTokenPrefix + extractToken(r))
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	s.login(w, r)
}

// dummyPasswordHash is a bcrypt hash, at bcrypt.DefaultCost, of a random
// value nobody knows. login compares the password with it when the user does
// not exist or has no password, so those failures take as long as a wrong
// password.
const dummyPasswordHash = "$2a$10$q3PtCPdK54phQysOf2IZZOHePImU5CNoJzh0KZMQzAGcM38h3tthy"

// login is authLogin past the data-source check; it reads users through
// sessionStore, so tests can run it without PostgreSQL. It checks the
// password of the users row named by the request (any letter case, as the
// unique index compares). An unknown user, a user without a password and a
// wrong password get the same 401 after one bcrypt comparison; a disabled
// user with the right password gets 403. Every attempt counts against the
// caller's IP (s.loginLimit, keyed by clientIP) and a successful one clears
// it. There is no per-account lockout and no password length check here.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, 429, fmt.Sprintf("Too many login attempts, try again in %d seconds", secs))
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	// The version is read before the hash. A password change that commits
	// after the hash read also applies a new version, so a login that
	// matched the old password gets a token at the old version, which is
	// rejected, and never one at the new version.
	if s.pwdState.Load() == pwdUnreadable {
		s.loadPasswordVersion()
	}
	if s.pwdState.Load() == pwdUnreadable {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	version := s.pwdVersion.Load()
	store := s.sessionStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	var u *db.User
	if name := strings.TrimSpace(req.Username); possibleUsername(name) {
		var err error
		if u, err = store.GetUserByUsername(name); err != nil {
			logSessionStoreError("user lookup", err)
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
	}
	hash := dummyPasswordHash
	if u != nil && u.PasswordHash != "" {
		hash = u.PasswordHash
	}
	match := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) == nil
	if u != nil && u.PasswordHash == "" && strings.EqualFold(u.Username, artexUsername) {
		writeErr(w, 403, "Password not initialized; set a password first")
		return
	}
	if u == nil || u.PasswordHash == "" || !match {
		writeErr(w, 401, "Incorrect username or password")
		return
	}
	tok, err := s.issueSession(r, u, version)
	if err != nil {
		issueSessionFailed(w, err)
		return
	}
	// Only a login that gets a token clears the IP's count: a disabled
	// account with its right password does not.
	s.loginLimit.reset(ip)
	writeJSON(w, 200, map[string]any{"token": tok})
}

// possibleUsername reports whether name could be stored in users (the
// users_username_* checks): not empty, valid UTF-8, at most
// db.UsernameMaxChars characters, no control character. login looks up only
// such a name: no user has another, and PostgreSQL rejects a NUL byte or
// invalid UTF-8 with an error, not a miss.
func possibleUsername(name string) bool {
	return name != "" && utf8.ValidString(name) && utf8.RuneCountInString(name) <= db.UsernameMaxChars &&
		strings.IndexFunc(name, unicode.IsControl) < 0
}
