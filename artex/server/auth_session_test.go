package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

// signJWT and signJWTVersion issue a legacy token: no jti, as releases before
// session rows did, issued a minute before this process started. Test-only,
// so the server itself cannot issue one.
func signJWT(key []byte) (string, error) {
	return signJWTVersion(key, 0)
}

func signJWTVersion(key []byte, version int64) (string, error) {
	iat := legacyIssuedBefore.Add(-time.Minute)
	return signLegacyJWT(key, version, jwt.NewNumericDate(iat), jwt.NewNumericDate(iat.Add(jwtTTL)))
}

func signLegacyJWT(key []byte, version int64, iat, exp *jwt.NumericDate) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd: version,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{jwtAudience},
			Subject:   artexUsername,
			ExpiresAt: exp,
			IssuedAt:  iat,
		},
	}).SignedString(key)
}

// memSessions is an in-memory sessionStore. err, when set, fails every call.
// onGet, when set, runs inside GetSession after the row is read; onUser runs
// inside GetUserByUsername. It starts with the user ARTEX (id 1, no password).
type memSessions struct {
	mu      sync.Mutex
	rows    map[string]*db.UserSession
	users   map[string]*db.User // by lower-case name
	gets    int
	touches int
	err     error
	onGet   func(id string)
	onUser  func(name string)
}

func newMemSessions() *memSessions {
	return &memSessions{rows: map[string]*db.UserSession{},
		users: map[string]*db.User{"artex": {ID: 1, Username: artexUsername, Source: db.UserSourceLocal, IsBreakGlass: true}}}
}

// addUser adds a local user with a bcrypt.MinCost hash of password, or no
// password when it is empty.
func (m *memSessions) addUser(t *testing.T, name, password string) *db.User {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	u := &db.User{ID: int64(len(m.users) + 1), Username: name, Source: db.UserSourceLocal}
	if password != "" {
		h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		u.PasswordHash = string(h)
	}
	m.users[strings.ToLower(name)] = u
	return u
}

// setDisabled disables or enables the user name.
func (m *memSessions) setDisabled(name string, disabled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[strings.ToLower(name)]
	u.DisabledAt = nil
	if disabled {
		now := time.Now()
		u.DisabledAt = &now
	}
}

func (m *memSessions) GetUserByUsername(name string) (*db.User, error) {
	m.mu.Lock()
	onUser := m.onUser
	var out *db.User
	if u, ok := m.users[strings.ToLower(strings.TrimSpace(name))]; ok && m.err == nil {
		c := *u
		out = &c
	}
	err := m.err
	m.mu.Unlock()
	if onUser != nil {
		onUser(name)
	}
	return out, err
}

// userByID returns the user with id; m.mu is held.
func (m *memSessions) userByID(id int64) *db.User {
	for _, u := range m.users {
		if u.ID == id {
			return u
		}
	}
	return nil
}

func (m *memSessions) CreateSession(id string, userID int64, exp time.Time, ua, ip string) (*db.UserSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	s := &db.UserSession{ID: id, UserID: userID, ExpiresAt: exp, UserAgent: ua, ClientIP: ip}
	m.rows[id] = s
	return s, nil
}

func (m *memSessions) GetSession(_ context.Context, id string) (*db.UserSession, error) {
	m.mu.Lock()
	m.gets++
	if m.err != nil {
		m.mu.Unlock()
		return nil, m.err
	}
	var row *db.UserSession
	if s, ok := m.rows[id]; ok {
		c := *s
		if u := m.userByID(c.UserID); u != nil {
			c.Username, c.UserDisabled = u.Username, u.DisabledAt != nil
		}
		row = &c
	}
	onGet := m.onGet
	m.mu.Unlock()
	if onGet != nil {
		onGet(id)
	}
	return row, nil
}

func (m *memSessions) counts() (gets, touches int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gets, m.touches
}

func (m *memSessions) TouchSession(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.touches++
	s, ok := m.rows[id]
	return ok && s.Active(time.Now()), m.err
}

func (m *memSessions) RevokeSession(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.rows[id]; ok && s.RevokedAt == nil {
		now := time.Now()
		s.RevokedAt = &now
		return true, m.err
	}
	return false, m.err
}

func (m *memSessions) DeleteExpiredSessions() (int64, error) { return 0, m.err }

// sessionTestServer returns a Server backed by PostgreSQL, with its own
// password keys and the password set, and a login function.
func sessionTestServer(t *testing.T) (*Server, func() string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	stamp := time.Now().UnixNano()
	s := &Server{
		m:              m,
		jwtKey:         []byte("0123456789abcdef0123456789abcdef"),
		loginLimit:     newLoginLimiter(time.Now),
		pwdLimit:       newLoginLimiter(time.Now),
		authHashKey:    fmt.Sprintf("test.password_hash.%d", stamp),
		authVersionKey: fmt.Sprintf("test.password_version.%d", stamp),
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1, $2, $3, $4)`, s.authHashKey, s.authVersionKey, s.legacyRefusedKey(), s.legacyCutoffKey())
	})
	t.Cleanup(clearArtexPassword(t, m))
	s.setupToken = "setup-ok"
	w := httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"correct-horse-1","setup_token":"setup-ok"}`)))
	if w.Code != 200 {
		t.Fatalf("init status=%d body=%s", w.Code, w.Body.String())
	}
	login := func() string {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
		r.Header.Set("User-Agent", "session-test")
		r.RemoteAddr = "192.0.2.7:1234"
		w := httptest.NewRecorder()
		s.authLogin(w, r)
		if w.Code != 200 {
			t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
		}
		var out struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" {
			t.Fatalf("login token: %v body=%s", err, w.Body.String())
		}
		return out.Token
	}
	return s, login
}

// clearArtexPassword removes the ARTEX account's password, so a test can run
// the first-time setup, and returns a function that puts the previous one
// back. Tests in this package run one at a time against its own database.
func clearArtexPassword(t *testing.T, m *Manager) func() {
	t.Helper()
	var prev *string
	if err := m.pg.QueryRow(`SELECT password_hash FROM users WHERE lower(username)=lower($1)`, artexUsername).Scan(&prev); err != nil {
		t.Fatalf("ARTEX user: %v", err)
	}
	if _, err := m.pg.Exec(`UPDATE users SET password_hash=NULL WHERE lower(username)=lower($1)`, artexUsername); err != nil {
		t.Fatal(err)
	}
	return func() {
		_, _ = m.pg.Exec(`UPDATE users SET password_hash=$2 WHERE lower(username)=lower($1)`, artexUsername, prev)
	}
}

// artexUser returns the ARTEX user from s's session store.
func artexUser(t *testing.T, s *Server) *db.User {
	t.Helper()
	u, err := s.sessionStore().GetUserByUsername(artexUsername)
	if err != nil || u == nil {
		t.Fatalf("ARTEX user: %v, %v", u, err)
	}
	return u
}

// protectedStatus runs a request with token through requireAuth.
func protectedStatus(s *Server, token string) int {
	w := httptest.NewRecorder()
	s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	})).ServeHTTP(w, requestWithToken("GET", "/api/tasks", token))
	return w.Code
}

func logoutStatus(s *Server, token string) int {
	w := httptest.NewRecorder()
	s.authLogout(w, requestWithToken("POST", "/api/auth/logout", token))
	return w.Code
}

func tokenJTI(t *testing.T, s *Server, token string) string {
	t.Helper()
	claims, ok := parseSessionJWT(token, s.jwtKey)
	if !ok || claims.ID == "" {
		t.Fatalf("token has no jti (ok=%v)", ok)
	}
	return claims.ID
}

func TestLoginCreatesSessionRow(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	jti := tokenJTI(t, s, tok)
	claims, _ := parseSessionJWT(tok, s.jwtKey)
	row, err := s.m.pg.GetSession(t.Context(), jti)
	if err != nil || row == nil {
		t.Fatalf("session row: %v, %v", row, err)
	}
	if !row.ExpiresAt.Equal(claims.ExpiresAt.Time) || row.UserAgent != "session-test" || row.ClientIP != "192.0.2.7" {
		t.Errorf("row = %+v, want expiry %v, the user agent and the client IP", row, claims.ExpiresAt.Time)
	}
	if u, _ := s.m.pg.GetUserByUsername(artexUsername); u == nil || row.UserID != u.ID {
		t.Errorf("row user = %d, want the ARTEX user", row.UserID)
	}
	if got := protectedStatus(s, tok); got != 200 {
		t.Fatalf("fresh session: status %d", got)
	}
}

func TestRevokedOrExpiredSessionIsRejected(t *testing.T) {
	s, login := sessionTestServer(t)

	revoked := login()
	if _, err := s.m.pg.RevokeSession(tokenJTI(t, s, revoked)); err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, revoked); got != 401 {
		t.Errorf("revoked session: status %d, want 401", got)
	}

	// The JWT is still valid for days; the row's expiry decides.
	expired := login()
	if _, err := s.m.pg.Exec(`UPDATE user_sessions SET expires_at=now() - interval '1 minute' WHERE id=$1`, tokenJTI(t, s, expired)); err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, expired); got != 401 {
		t.Errorf("expired session row: status %d, want 401", got)
	}

	// A well-signed token whose jti has no row.
	exp := time.Now().Add(time.Hour)
	forged, err := signSessionJWT(s.jwtKey, s.pwdVersion.Load(), "no-such-session", artexUsername, exp)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, forged); got != 401 {
		t.Errorf("unknown session: status %d, want 401", got)
	}
}

func TestLogoutRevokesSession(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	other := login()
	if got := logoutStatus(s, tok); got != 204 {
		t.Fatalf("logout: status %d, want 204", got)
	}
	if row, _ := s.m.pg.GetSession(t.Context(), tokenJTI(t, s, tok)); row == nil || row.RevokedAt == nil {
		t.Fatalf("row after logout = %+v, want revoked", row)
	}
	if got := protectedStatus(s, tok); got != 401 {
		t.Errorf("after logout: status %d, want 401", got)
	}
	if got := logoutStatus(s, tok); got != 401 {
		t.Errorf("second logout: status %d, want 401", got)
	}
	if got := protectedStatus(s, other); got != 200 {
		t.Errorf("another session after logout: status %d, want 200", got)
	}
}

func TestLogoutRejectsInvalidToken(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	other, err := signJWT([]byte("another-key-another-key-another-k"))
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"none": "", "garbage": "not-a-jwt", "foreign key": other} {
		if got := logoutStatus(s, tok); got != 401 {
			t.Errorf("%s: status %d, want 401", name, got)
		}
	}
}

// A token issued before session rows has no jti: it keeps working, and
// logout answers 204 with nothing to revoke.
func TestLegacyTokenStillAccepted(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, legacy); got != 200 {
		t.Errorf("legacy token: status %d, want 200", got)
	}
	if got := logoutStatus(s, legacy); got != 204 {
		t.Errorf("legacy logout: status %d, want 204", got)
	}
	if got := protectedStatus(s, legacy); got != 200 {
		t.Errorf("legacy token after logout: status %d, want 200", got)
	}
}

func TestPasswordChangeRevokesSessions(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	other := login()
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"correct-horse-1","new_password":"correct-horse-2"}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.authChangePassword(w, r)
	if w.Code != 200 {
		t.Fatalf("change status=%d body=%s", w.Code, w.Body.String())
	}
	for _, x := range []string{tok, other} {
		if row, _ := s.m.pg.GetSession(t.Context(), tokenJTI(t, s, x)); row == nil || row.RevokedAt == nil {
			t.Errorf("row after password change = %+v, want revoked", row)
		}
		if got := protectedStatus(s, x); got != 401 {
			t.Errorf("after password change: status %d, want 401", got)
		}
	}
}

// A password change applied between a login's hash read and its token does
// not give that login a token valid after the change: the version is read
// before the hash.
func TestLoginRacingPasswordChangeGetsOldVersion(t *testing.T) {
	t.Parallel()
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-horse-1"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	store := newMemSessions()
	store.users["artex"].PasswordHash = string(hash)
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now), sessions: store}
	s.applyPasswordVersion(1)
	store.onUser = func(string) {
		// The change commits and is applied right after this read.
		s.applyPasswordVersion(2)
		s.sessCache.revokedAll()
	}
	w := httptest.NewRecorder()
	s.login(w, httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`)))
	if w.Code != 200 {
		t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("login token: %v body=%s", err, w.Body.String())
	}
	if s.sessionOK(t.Context(), out.Token) {
		t.Fatal("a login that matched the old password got a token valid after the change")
	}
}

// The console gives up on a slow logout and signs out anyway. The session must
// be revoked all the same: nobody will ask again.
func TestLogoutRevokesAfterClientLeaves(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	tx, err := s.m.pg.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`LOCK TABLE user_sessions IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.authLogout(w, requestWithToken("POST", "/api/auth/logout", tok).WithContext(ctx))
	}()
	waitForPGLockWaiter(t, s.m.pg, "%FROM user_sessions s JOIN users u%")
	leave()
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond): // it still waits for the lock, as it should
	}
	_ = tx.Rollback()
	<-done
	if w.Code != 204 {
		t.Errorf("logout status = %d, want 204", w.Code)
	}
	if s.sessionOK(t.Context(), tok) {
		t.Error("the session is still accepted")
	}
}

// A failed session lookup never accepts the token: requireAuth answers 503
// and sessionOK is false.
func TestSessionStoreErrorFailsClosed(t *testing.T) {
	t.Parallel()
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store, loginLimit: newLoginLimiter(time.Now)}
	artex := artexUser(t, s)
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artex, 0)
	if err != nil {
		t.Fatal(err)
	}
	store.err = errors.New("db down")
	if got := protectedStatus(s, tok); got != 503 {
		t.Errorf("store error: status %d, want 503", got)
	}
	if s.sessionOK(t.Context(), tok) {
		t.Error("sessionOK accepted a token while the store failed")
	}
	if got := logoutStatus(s, tok); got != 503 {
		t.Errorf("logout on store error: status %d, want 503", got)
	}
	if _, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artex, 0); err == nil {
		t.Error("a session was issued while the store failed")
	}
	if w := loginAs(s, artexUsername, "anything-1"); w.Code != 503 {
		t.Errorf("login on store error: status %d, want 503", w.Code)
	}
	// No store at all: a jti token is rejected.
	if (&Server{jwtKey: s.jwtKey}).sessionOK(t.Context(), tok) {
		t.Error("sessionOK accepted a jti token without a session store")
	}
}

// Session rows are read at most once per sessionRecheck and touched at most
// once per sessionTouchInterval, however many requests use the token.
func TestSessionReadsAndTouchesLimited(t *testing.T) {
	t.Parallel()
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if !s.sessionOK(t.Context(), tok) {
			t.Fatal("session rejected")
		}
	}
	if gets, touches := store.counts(); gets != 1 || touches != 1 {
		t.Errorf("gets=%d touches=%d after 5 checks, want 1 and 1", gets, touches)
	}

	var c sessionCache
	now := time.Now()
	if !c.touchDue("a", now) || c.touchDue("a", now.Add(30*time.Second)) || !c.touchDue("a", now.Add(sessionTouchInterval)) {
		t.Error("touch not limited to once per interval")
	}
	c.remember("b", "u", 7, c.generation(), now, now.Add(time.Hour))
	if id, ok := c.fresh("b", "u", now.Add(sessionRecheck-time.Millisecond)); !ok || id != 7 {
		t.Errorf("an active row is not trusted for sessionRecheck: id=%d ok=%v, want 7", id, ok)
	}
	if _, ok := c.fresh("b", "u", now.Add(sessionRecheck)); ok {
		t.Error("an active row is trusted past sessionRecheck")
	}
	if _, ok := c.fresh("b", "other", now); ok {
		t.Error("a row found active for one user is trusted for another")
	}
	c.remember("c", "u", 7, c.generation(), now, now.Add(time.Millisecond))
	if _, ok := c.fresh("c", "u", now.Add(time.Millisecond)); ok {
		t.Error("a row is trusted past its expiry")
	}
	for i := range sessionCacheMax + 10 {
		c.touchDue(fmt.Sprint("s", i), now)
	}
	if n := len(c.entries); n > sessionCacheMax {
		t.Errorf("cache holds %d entries, want at most %d", n, sessionCacheMax)
	}
}

// A revocation written by another process (rotate-secrets, reset-password.sh)
// is seen once sessionRecheck has passed.
func TestSessionRevokedElsewhereSeenAfterRecheck(t *testing.T) {
	t.Parallel()
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !s.sessionOK(t.Context(), tok) {
		t.Fatal("session rejected")
	}
	if _, err := store.RevokeSession(tokenJTI(t, s, tok)); err != nil {
		t.Fatal(err)
	}
	expireCacheEntries(s) // as if sessionRecheck had passed
	if s.sessionOK(t.Context(), tok) {
		t.Error("a session revoked by another process is still accepted after sessionRecheck")
	}
}

// expireCacheEntries makes every cached session check stale, as if
// sessionRecheck had passed, without changing when the rows were touched.
func expireCacheEntries(s *Server) {
	s.sessCache.mu.Lock()
	defer s.sessCache.mu.Unlock()
	for id, e := range s.sessCache.entries {
		e.activeUntil = time.Now().Add(-time.Millisecond)
		s.sessCache.entries[id] = e
	}
}

// A check that read the row before a logout in this process does not put the
// session back into the cache (the generation guard in remember). The first
// check touches the row, so the second one has no touch due: without the
// guard nothing else would see the revocation.
func TestLogoutDuringCheckNotCached(t *testing.T) {
	t.Parallel()
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	jti := tokenJTI(t, s, tok)
	if !s.sessionOK(t.Context(), tok) {
		t.Fatal("session rejected")
	}
	expireCacheEntries(s)
	var once sync.Once
	store.onGet = func(id string) {
		// The row was read active; a logout lands before the check finishes.
		once.Do(func() {
			if _, err := store.RevokeSession(id); err != nil {
				t.Error(err)
			}
			s.sessCache.revoked(id)
		})
	}
	s.sessionOK(t.Context(), tok) // may answer true: it read the row before the revocation
	store.onGet = nil
	if _, touches := store.counts(); touches != 1 {
		t.Fatalf("touches = %d, want 1: the second check must not touch", touches)
	}
	if _, ok := s.sessCache.fresh(jti, artexUsername, time.Now()); ok {
		t.Fatal("a session revoked during the check was cached")
	}
	if s.sessionOK(t.Context(), tok) {
		t.Error("a session revoked during an earlier check is accepted")
	}
}

// A revocation written by another process between the row read and the
// touch rejects the check and is not cached: the touch finds the row revoked.
func TestSessionRevokedBeforeTouchRejected(t *testing.T) {
	t.Parallel()
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	jti := tokenJTI(t, s, tok)
	store.onGet = func(id string) {
		// The row was read active; another process revokes it before the touch.
		if _, err := store.RevokeSession(id); err != nil {
			t.Error(err)
		}
	}
	if s.sessionOK(t.Context(), tok) {
		t.Error("a session revoked between the read and the touch is accepted")
	}
	store.onGet = nil
	if _, touches := store.counts(); touches != 1 {
		t.Fatalf("touches = %d, want 1", touches)
	}
	if _, ok := s.sessCache.fresh(jti, artexUsername, time.Now()); ok {
		t.Error("a session revoked before the touch was cached")
	}
}

// When the cache is full it keeps the entries still in use (trusted or
// recently touched) and drops the stale ones.
func TestSessionCacheKeepsInUseEntries(t *testing.T) {
	t.Parallel()
	var c sessionCache
	now := time.Now()
	stale := now.Add(-2 * sessionTouchInterval)
	for i := range sessionCacheMax - 10 {
		c.touchDue(fmt.Sprint("stale", i), stale)
	}
	for i := range 10 {
		id := fmt.Sprint("live", i)
		c.touchDue(id, now)
		c.remember(id, "u", 1, c.generation(), now, now.Add(time.Hour))
	}
	c.touchDue("new", now) // the cache is full: this prunes it
	if n := len(c.entries); n != 11 {
		t.Errorf("cache holds %d entries after pruning, want the 10 in use and the new one", n)
	}
	for i := range 10 {
		if _, ok := c.fresh(fmt.Sprint("live", i), "u", now); !ok {
			t.Errorf("in-use entry live%d was dropped", i)
		}
	}
}

// sessionUserAgent cuts to userAgentMaxBytes on a character boundary and
// drops control, format and line/paragraph separator characters.
func TestSessionUserAgent(t *testing.T) {
	t.Parallel()
	ua := func(v string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", v)
		return sessionUserAgent(r)
	}
	long := strings.Repeat("a", userAgentMaxBytes-1) + "é" // é crosses the limit
	if got := ua(long); got != strings.Repeat("a", userAgentMaxBytes-1) {
		t.Errorf("cut: got %d bytes, want %d without a broken character", len(got), userAgentMaxBytes-1)
	}
	if got := ua("Mozilla\u202e/5.0\u2028x\u2029y\u200bz\x7f\tq"); got != "Mozilla/5.0xyzq" {
		t.Errorf("filtered = %q, want %q", got, "Mozilla/5.0xyzq")
	}
	if got := ua("Firefox/1.0 (Ünïcode)"); got != "Firefox/1.0 (Ünïcode)" {
		t.Errorf("plain text changed: %q", got)
	}
}

// Legacy tokens (no jti) are accepted only in the shape earlier releases
// issued: issued before this process started, with exp at most jwtTTL after
// iat.
func TestLegacyTokenShape(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	// Process start an hour ago, so a token can be issued after it and
	// still before now.
	prevStart := legacyIssuedBefore
	legacyIssuedBefore = time.Now().Add(-time.Hour)
	t.Cleanup(func() { legacyIssuedBefore = prevStart })
	before := legacyIssuedBefore.Add(-time.Minute)
	after := legacyIssuedBefore.Add(30 * time.Minute)
	cases := map[string]struct {
		iat, exp *jwt.NumericDate
		ok       bool
	}{
		"as issued":            {jwt.NewNumericDate(before), jwt.NewNumericDate(before.Add(jwtTTL)), true},
		"issued after start":   {jwt.NewNumericDate(after), jwt.NewNumericDate(after.Add(time.Hour)), false},
		"no iat":               {nil, jwt.NewNumericDate(time.Now().Add(time.Hour)), false},
		"no exp":               {jwt.NewNumericDate(before), nil, false},
		"lifetime over jwtTTL": {jwt.NewNumericDate(before), jwt.NewNumericDate(before.Add(jwtTTL + time.Hour)), false},
		"expired":              {jwt.NewNumericDate(before.Add(-jwtTTL)), jwt.NewNumericDate(before.Add(-time.Second)), false},
	}
	for name, c := range cases {
		tok, err := signLegacyJWT(s.jwtKey, 0, c.iat, c.exp)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.sessionOK(t.Context(), tok); got != c.ok {
			t.Errorf("%s: accepted=%v, want %v", name, got, c.ok)
		}
	}
	// A session token without exp is refused too.
	noExp, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: jwtIssuer, Audience: jwt.ClaimStrings{jwtAudience}, Subject: artexUsername, ID: "sid",
	}}).SignedString(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseSessionJWT(noExp, s.jwtKey); ok {
		t.Error("a token without exp was parsed as valid")
	}
}

// The first-time setup answers with a session token backed by a row, and
// revokes sessions left from an earlier password.
func TestInitCreatesSessionAndRevokesOldOnes(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	u, err := m.pg.GetUserByUsername(artexUsername)
	if err != nil || u == nil {
		t.Fatalf("ARTEX user: %v, %v", u, err)
	}
	old := fmt.Sprintf("old-session-%d", time.Now().UnixNano())
	if _, err := m.pg.CreateSession(old, u.ID, time.Now().Add(time.Hour), "", ""); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UnixNano()
	s := &Server{
		m:              m,
		jwtKey:         []byte("0123456789abcdef0123456789abcdef"),
		authHashKey:    fmt.Sprintf("test.password_hash.%d", stamp),
		authVersionKey: fmt.Sprintf("test.password_version.%d", stamp),
		setupToken:     "setup-ok",
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1, $2, $3, $4)`, s.authHashKey, s.authVersionKey, s.legacyRefusedKey(), s.legacyCutoffKey())
	})
	t.Cleanup(clearArtexPassword(t, m))
	w := httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"correct-horse-1","setup_token":"setup-ok"}`)))
	if w.Code != 200 {
		t.Fatalf("init status=%d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if row, err := m.pg.GetSession(t.Context(), tokenJTI(t, s, out.Token)); err != nil || row == nil || !row.Active(time.Now()) {
		t.Errorf("init session row = %+v, %v; want an active row", row, err)
	}
	if got := protectedStatus(s, out.Token); got != 200 {
		t.Errorf("init token: status %d, want 200", got)
	}
	if row, _ := m.pg.GetSession(t.Context(), old); row == nil || row.RevokedAt == nil {
		t.Errorf("session from before init = %+v, want revoked", row)
	}
}

// change-password answers 503, not 401, when the session store fails: the
// console treats a 401 as a lost session.
func TestChangePasswordStoreErrorIs503(t *testing.T) {
	t.Parallel()
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store, pwdLimit: newLoginLimiter(time.Now)}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	store.err = errors.New("db down")
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"a","new_password":"b"}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.m = &Manager{pg: &db.DB{}}
	s.authChangePassword(w, r)
	if w.Code != 503 {
		t.Errorf("status %d, want 503", w.Code)
	}
}

// An open log stream closes once its session is signed out.
func TestStreamLogsStopsAfterLogout(t *testing.T) {
	s := &Server{ctx: t.Context(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor := logSink.recent(0, 1)
	ready := make(chan struct{})
	var once sync.Once
	w := &flushNotify{ResponseWriter: httptest.NewRecorder(), notify: func() {
		once.Do(func() { close(ready) })
	}}
	done := make(chan struct{})
	go func() {
		s.requireAuth(http.HandlerFunc(s.streamLogs)).ServeHTTP(w, requestWithToken("GET", fmt.Sprintf("/api/logs/stream?since=%d", cursor), tok))
		close(done)
	}()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("log stream did not start")
	}
	if got := logoutStatus(s, tok); got != 204 {
		t.Fatalf("logout: status %d, want 204", got)
	}
	logSink.add(LogLine{Text: "after logout"})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("log stream stayed open after logout")
	}
}

// A disabled user's token is refused: at once when the caller drops the
// session cache after DisableUser, and within sessionRecheck when the user
// was disabled by another process without revoking the sessions. Login then
// answers 403.
func TestDisabledUserSessionRejected(t *testing.T) {
	s, login := sessionTestServer(t)
	artex, err := s.m.pg.GetUserByUsername(artexUsername)
	if err != nil || artex == nil {
		t.Fatalf("ARTEX user: %v, %v", artex, err)
	}
	// ARTEX is the last break-glass user; a second one lets DisableUser run.
	spare, err := s.m.pg.CreateUser(db.NewUser{Username: fmt.Sprintf("spare-break-glass-%d", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`UPDATE users SET disabled_at=NULL WHERE id=$1`, artex.ID)
		_, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, spare.ID)
	})
	if _, err := s.m.pg.Exec(`UPDATE users SET is_break_glass=TRUE WHERE id=$1`, spare.ID); err != nil {
		t.Fatal(err)
	}

	tok := login()
	if got := protectedStatus(s, tok); got != 200 {
		t.Fatalf("before disable: status %d", got)
	}
	if ok, err := s.m.pg.DisableUser(artex.ID); !ok || err != nil {
		t.Fatalf("DisableUser = %v, %v", ok, err)
	}
	s.sessCache.revokedAll()
	if got := protectedStatus(s, tok); got != 401 {
		t.Errorf("after DisableUser: status %d, want 401", got)
	}

	// Disabled by another process, sessions not revoked: the row read joins
	// users, so the token fails once the cached check ages out.
	if _, err := s.m.pg.Exec(`UPDATE users SET disabled_at=NULL WHERE id=$1`, artex.ID); err != nil {
		t.Fatal(err)
	}
	tok2 := login()
	if got := protectedStatus(s, tok2); got != 200 {
		t.Fatalf("re-enabled: status %d", got)
	}
	if _, err := s.m.pg.Exec(`UPDATE users SET disabled_at=now() WHERE id=$1`, artex.ID); err != nil {
		t.Fatal(err)
	}
	expireCacheEntries(s)
	if got := protectedStatus(s, tok2); got != 401 {
		t.Errorf("disabled elsewhere, after sessionRecheck: status %d, want 401", got)
	}

	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
	r.RemoteAddr = "192.0.2.8:1234"
	w := httptest.NewRecorder()
	s.authLogin(w, r)
	if w.Code != 403 {
		t.Errorf("login of a disabled user: status %d, want 403", w.Code)
	}
}

// Running the first-time setup again (the hash removed by hand) does not
// restart the password version, revokes sessions bound to the earlier
// password, and keeps no-jti tokens refused.
func TestSetupAgainKeepsVersionIncreasing(t *testing.T) {
	s, login := sessionTestServer(t)
	v1 := s.pwdVersion.Load()
	oldSession := login()
	if got := protectedStatus(s, oldSession); got != 200 {
		t.Fatalf("session token before the reset: status %d", got)
	}
	oldLegacy, err := signJWTVersion(s.jwtKey, v1)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, oldLegacy); got != 401 {
		t.Fatalf("fresh install must refuse no-jti token: status %d, want 401", got)
	}
	if _, err := s.m.pg.Exec(`UPDATE users SET password_hash=NULL WHERE lower(username)=lower($1)`, artexUsername); err != nil {
		t.Fatal(err)
	}
	s.setupToken = "setup-ok"
	w := httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"correct-horse-9","setup_token":"setup-ok"}`)))
	if w.Code != 200 {
		t.Fatalf("second init status=%d body=%s", w.Code, w.Body.String())
	}
	if v2 := s.pwdVersion.Load(); v2 <= v1 {
		t.Errorf("version after second setup = %d, want more than %d", v2, v1)
	}
	if got := protectedStatus(s, oldSession); got != 401 {
		t.Errorf("session token after the second setup: status %d, want 401", got)
	}
	if got := protectedStatus(s, oldLegacy); got != 401 {
		t.Errorf("legacy token after the second setup: status %d, want 401", got)
	}
}

// A failed password write answers a fixed message; the database error stays
// in the log.
func TestPasswordSaveErrorNotLeaked(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	// The version counter can no longer be incremented.
	if _, err := s.m.pg.Exec(`UPDATE settings SET value='not-a-number' WHERE key=$1`, s.authVersionKey); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"correct-horse-1","new_password":"correct-horse-2"}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.authChangePassword(w, r)
	var out struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 500 || out.Error != "Save failed" {
		t.Errorf("status=%d error=%q, want 500 and \"Save failed\"", w.Code, out.Error)
	}
}

// Handlers behind requireAuth get the principal: approver uses it instead of
// checking the session a second time.
func TestRequireAuthPassesPrincipal(t *testing.T) {
	t.Parallel()
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	var who string
	var p Principal
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ = requestPrincipal(r)
		store.err = errors.New("db down") // a second check would fail now
		who = s.approver(r)
	}))
	h.ServeHTTP(httptest.NewRecorder(), requestWithToken("POST", "/api/tasks/1/x", tok))
	if p.SessionID != tokenJTI(t, s, tok) || p.UserID != 1 || who != artexUsername {
		t.Errorf("principal=%+v approver=%q, want the token's session, user 1 and %q", p, who, artexUsername)
	}
	if got := s.approver(requestWithToken("POST", "/api/tasks/1/x", tok)); got != "" {
		t.Errorf("approver without requireAuth = %q, want none", got)
	}
}

// An open activity stream closes at its next event once its session is
// signed out.
func TestStreamActivityStopsAfterLogout(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("activity stream logout", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: t.Context(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	var once sync.Once
	w := &flushNotify{ResponseWriter: httptest.NewRecorder(), notify: func() {
		once.Do(func() { close(ready) })
	}}
	done := make(chan struct{})
	go func() {
		s.requireAuth(http.HandlerFunc(s.streamActivity)).ServeHTTP(w, requestWithToken("GET", "/api/activity/stream?task="+task.ID, tok))
		close(done)
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("activity stream did not start")
	}
	if got := logoutStatus(s, tok); got != 204 {
		t.Fatalf("logout: status %d, want 204", got)
	}
	s.engine.Broadcaster().Publish(task.ID, db.Activity{ID: 1 << 40})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("activity stream stayed open after logout")
	}
}

// loginAs posts a login for user and password from a fresh address, so the
// per-IP limit does not interfere, and returns the recorder.
func loginAs(s *Server, user, password string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"username": user, "password": password})
	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(string(body)))
	r.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", loginAsAddr.Add(1)%250+1)
	w := httptest.NewRecorder()
	s.login(w, r)
	return w
}

var loginAsAddr atomic.Int32

func tokenOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("login token: %v body=%s", err, w.Body.String())
	}
	return out.Token
}

// Login checks the password of the users row named in the request, in any
// letter case, and signs the token for the stored name. An unknown user, a
// user without a password, a wrong or empty password, and a name no user can
// have all get the same 401. A disabled user gets 403, only with the right
// password.
func TestLoginChecksUsersRow(t *testing.T) {
	t.Parallel()
	store := newMemSessions()
	alice := store.addUser(t, "Alice", "alice-pass-1")
	store.addUser(t, "sso-only", "")
	store.addUser(t, "Bob", "bob-pass-1")
	store.setDisabled("Bob", true)
	store.addUser(t, "Émile", "emile-pass-1") // NFC
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now), sessions: store}

	for _, name := range []string{"Alice", "alice", " ALICE "} {
		w := loginAs(s, name, "alice-pass-1")
		if w.Code != 200 {
			t.Fatalf("login as %q: status=%d body=%s", name, w.Code, w.Body.String())
		}
		tok := tokenOf(t, w)
		claims, _ := parseSessionJWT(tok, s.jwtKey)
		if claims.Subject != "Alice" || !s.sessionOK(t.Context(), tok) {
			t.Errorf("login as %q: sub=%q accepted=%v, want the stored name Alice", name, claims.Subject, s.sessionOK(t.Context(), tok))
		}
		if row, _ := store.GetSession(t.Context(), claims.ID); row == nil || row.UserID != alice.ID {
			t.Errorf("login as %q: session row %+v, want user %d", name, row, alice.ID)
		}
	}

	unknown := loginAs(s, "nobody", "alice-pass-1")
	if unknown.Code != 401 {
		t.Fatalf("unknown user: status=%d", unknown.Code)
	}
	for name, c := range map[string]struct{ user, password string }{
		"wrong password":        {"Alice", "alice-pass-2"},
		"empty password":        {"Alice", ""},
		"no password stored":    {"sso-only", ""},
		"sso-only user":         {"sso-only", "anything-1"},
		"empty name":            {"", "alice-pass-1"},
		"name too long":         {strings.Repeat("a", db.UsernameMaxChars+1), "alice-pass-1"},
		"NUL in name":           {"Ali\x00ce", "alice-pass-1"},
		"disabled, wrong":       {"Bob", "bob-pass-2"},
		"decomposed look-alike": {"Émile", "emile-pass-1"},
		"another user's":        {"Alice", "bob-pass-1"},
	} {
		w := loginAs(s, c.user, c.password)
		if w.Code != 401 || w.Body.String() != unknown.Body.String() {
			t.Errorf("%s: status=%d body=%q, want the unknown-user answer %q", name, w.Code, w.Body.String(), unknown.Body.String())
		}
	}
	if w := loginAs(s, "Bob", "bob-pass-1"); w.Code != 403 {
		t.Errorf("disabled user, right password: status=%d, want 403", w.Code)
	}
	// It does not clear the IP's count either: the 11th attempt is refused.
	post := func(user, password string) int {
		r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, user, password)))
		r.RemoteAddr = "203.0.113.9:1234"
		w := httptest.NewRecorder()
		s.login(w, r)
		return w.Code
	}
	for range loginMaxAttempts - 1 {
		post("Alice", "wrong-guess-1")
	}
	if got := post("Bob", "bob-pass-1"); got != 403 {
		t.Fatalf("disabled user from the limited IP: status=%d, want 403", got)
	}
	if got := post("Alice", "wrong-guess-1"); got != 429 {
		t.Errorf("attempt after a disabled account's login: status=%d, want 429", got)
	}
	if w := loginAs(s, "Émile", "emile-pass-1"); w.Code != 200 {
		t.Errorf("name as stored: status=%d, want 200", w.Code)
	}
	if w := loginAs(s, "ARTEX", "anything-1"); w.Code != 403 {
		t.Errorf("ARTEX before the first-time setup: status=%d, want 403", w.Code)
	}
}

// A login for a user that cannot sign in with a password runs one bcrypt
// comparison too, at the cost real hashes use, so it takes as long as a wrong
// password.
func TestLoginFailureRunsBcrypt(t *testing.T) {
	if c, err := bcrypt.Cost([]byte(dummyPasswordHash)); err != nil || c != bcrypt.DefaultCost {
		t.Fatalf("dummy hash cost = %d, %v; want %d", c, err, bcrypt.DefaultCost)
	}
	store := newMemSessions()
	store.addUser(t, "sso-only", "")
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now), sessions: store}
	// One DefaultCost comparison takes tens of milliseconds; a skipped one
	// takes well under one.
	for _, user := range []string{"nobody", "sso-only", strings.Repeat("a", db.UsernameMaxChars+1)} {
		start := time.Now()
		if w := loginAs(s, user, "some-password-1"); w.Code != 401 {
			t.Fatalf("%q: status=%d", user, w.Code)
		}
		if d := time.Since(start); d < 10*time.Millisecond {
			t.Errorf("%.20q: login failed in %v, without a bcrypt comparison", user, d)
		}
	}
}

// A token is accepted only for the user its session row belongs to.
func TestSessionRowUserMustMatchSubject(t *testing.T) {
	t.Parallel()
	store := newMemSessions()
	alice := store.addUser(t, "Alice", "")
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), alice, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, tok); got != 200 {
		t.Fatalf("own token: status %d", got)
	}
	jti := tokenJTI(t, s, tok)
	for _, sub := range []string{artexUsername, "alice"} {
		forged, err := signSessionJWT(s.jwtKey, 0, jti, sub, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if got := protectedStatus(s, forged); got != 401 {
			t.Errorf("Alice's session row with sub %q: status %d, want 401", sub, got)
		}
	}
	if got := protectedStatus(s, tok); got != 200 {
		t.Errorf("own token after the forged ones: status %d", got)
	}
}

// A token from before session rows is refused when its subject is not ARTEX,
// and while ARTEX was disabled or missing at the last password state read.
func TestLegacyTokenNeedsEnabledArtex(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	artex, err := m.pg.GetUserByUsername(artexUsername)
	if err != nil || artex == nil {
		t.Fatalf("ARTEX user: %v, %v", artex, err)
	}
	stamp := time.Now().UnixNano()
	s := &Server{m: m, jwtKey: []byte("0123456789abcdef0123456789abcdef"),
		authHashKey:    fmt.Sprintf("test.password_hash.%d", stamp),
		authVersionKey: fmt.Sprintf("test.password_version.%d", stamp)}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1, $2, $3, $4)`, s.authHashKey, s.authVersionKey, s.legacyRefusedKey(), s.legacyCutoffKey())
		_, _ = m.pg.Exec(`UPDATE users SET disabled_at=NULL, username=$2 WHERE id=$1`, artex.ID, artex.Username)
	})
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	s.loadPasswordVersion()
	if got := protectedStatus(s, tok); got != 200 {
		t.Fatalf("legacy token: status %d", got)
	}
	// Disabled by another process, then read at the next start.
	if _, err := m.pg.Exec(`UPDATE users SET disabled_at=now() WHERE lower(username)=lower($1)`, artexUsername); err != nil {
		t.Fatal(err)
	}
	s.loadPasswordVersion()
	if got := protectedStatus(s, tok); got != 401 {
		t.Errorf("legacy token while ARTEX is disabled: status %d, want 401", got)
	}
	if _, err := m.pg.Exec(`UPDATE users SET disabled_at=NULL WHERE lower(username)=lower($1)`, artexUsername); err != nil {
		t.Fatal(err)
	}
	s.loadPasswordVersion()
	if got := protectedStatus(s, tok); got != 200 {
		t.Errorf("legacy token after ARTEX is enabled again: status %d, want 200", got)
	}
	// No ARTEX row (renamed here instead of deleted, to keep its sessions).
	if _, err := m.pg.Exec(`UPDATE users SET username=$2 WHERE id=$1`, artex.ID, fmt.Sprintf("renamed-%d", stamp)); err != nil {
		t.Fatal(err)
	}
	s.loadPasswordVersion()
	if got := protectedStatus(s, tok); got != 401 {
		t.Errorf("legacy token without an ARTEX row: status %d, want 401", got)
	}

	iat := legacyIssuedBefore.Add(-time.Minute)
	other, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: jwtIssuer, Audience: jwt.ClaimStrings{jwtAudience}, Subject: "someone-else",
		IssuedAt: jwt.NewNumericDate(iat), ExpiresAt: jwt.NewNumericDate(iat.Add(jwtTTL)),
	}}).SignedString(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, other); got != 401 {
		t.Errorf("legacy token for another user: status %d, want 401", got)
	}
}

// An install from before the users table keeps its password in the setting
// auth.password_hash, and migration 0029 seeds ARTEX without it. At startup
// the hash moves onto the ARTEX row: the old password signs in, a token from
// before the upgrade stays valid, and the setup is not offered. A hash an
// older reset-password.sh writes there later moves at the next start.
func TestUpgradeMovesPasswordFromSetting(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	t.Cleanup(clearArtexPassword(t, m))
	stamp := time.Now().UnixNano()
	s := &Server{
		m:              m,
		jwtKey:         []byte("0123456789abcdef0123456789abcdef"),
		loginLimit:     newLoginLimiter(time.Now),
		authHashKey:    fmt.Sprintf("test.password_hash.%d", stamp),
		authVersionKey: fmt.Sprintf("test.password_version.%d", stamp),
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1, $2, $3, $4)`, s.authHashKey, s.authVersionKey, s.legacyRefusedKey(), s.legacyCutoffKey())
	})
	hash := func(pw string) string {
		h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		return string(h)
	}
	if err := m.pg.SetSetting(s.authHashKey, hash("old-password-1")); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(s.authVersionKey, "4"); err != nil {
		t.Fatal(err)
	}
	old, err := signJWTVersion(s.jwtKey, 4)
	if err != nil {
		t.Fatal(err)
	}

	// While the state is unreadable the hash may still wait in the setting:
	// neither the status nor the setup may treat the install as new.
	s.pwdState.Store(pwdUnreadable)
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))
	if w.Code != 503 {
		t.Errorf("status while unreadable: %d %s, want 503", w.Code, w.Body.String())
	}
	s.setupToken = "setup-ok"
	w = httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"new-password-12","setup_token":"setup-ok"}`)))
	if w.Code != 503 {
		t.Errorf("setup while unreadable: %d %s, want 503", w.Code, w.Body.String())
	}

	s.loadPasswordVersion() // startup
	if _, ok, err := m.pg.GetSetting(s.authHashKey); ok || err != nil {
		t.Errorf("setting after startup: present=%v err=%v, want it moved", ok, err)
	}
	if got := protectedStatus(s, old); got != 200 {
		t.Errorf("token from before the upgrade: status %d, want 200", got)
	}
	if w := loginAs(s, artexUsername, "old-password-1"); w.Code != 200 {
		t.Errorf("old password after the upgrade: status=%d body=%s", w.Code, w.Body.String())
	}
	for _, name := range []string{"x' OR lower(username)='artex' --", "AR\x00TEX", strings.Repeat("A", db.UsernameMaxChars+1)} {
		if w := loginAs(s, name, "old-password-1"); w.Code != 401 {
			t.Errorf("user name %.30q: status=%d, want 401", name, w.Code)
		}
	}
	w = httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"initialized":true`) {
		t.Errorf("status after the upgrade: %d %s, want initialized", w.Code, w.Body.String())
	}

	if err := m.pg.SetSetting(s.authHashKey, hash("reset-password-1")); err != nil {
		t.Fatal(err)
	}
	s.loadPasswordVersion() // next start
	if w := loginAs(s, artexUsername, "reset-password-1"); w.Code != 200 {
		t.Errorf("password from the setting at the next start: status=%d", w.Code)
	}
	if w := loginAs(s, artexUsername, "old-password-1"); w.Code != 401 {
		t.Errorf("replaced password: status=%d, want 401", w.Code)
	}
}

// change-password changes the password of the user the token belongs to,
// not ARTEX's.
func TestChangePasswordChangesOwnUser(t *testing.T) {
	s, _ := sessionTestServer(t)
	name := fmt.Sprintf("alice-%d", time.Now().UnixNano())
	alice, err := s.m.pg.CreateUser(db.NewUser{Username: name})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, alice.ID) })
	h, err := bcrypt.GenerateFromPassword([]byte("alice-pass-1"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.SetUserPassword(alice.ID, string(h)); err != nil {
		t.Fatal(err)
	}
	w := loginAs(s, name, "alice-pass-1")
	if w.Code != 200 {
		t.Fatalf("alice login: status=%d body=%s", w.Code, w.Body.String())
	}
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"alice-pass-1","new_password":"alice-pass-2"}`))
	r.Header.Set("Authorization", "Bearer "+tokenOf(t, w))
	w = httptest.NewRecorder()
	s.authChangePassword(w, r)
	if w.Code != 200 {
		t.Fatalf("change status=%d body=%s", w.Code, w.Body.String())
	}
	if w := loginAs(s, name, "alice-pass-2"); w.Code != 200 {
		t.Errorf("alice with the new password: status=%d", w.Code)
	}
	if w := loginAs(s, artexUsername, "correct-horse-1"); w.Code != 200 {
		t.Errorf("ARTEX with its unchanged password: status=%d", w.Code)
	}
}

// A token without a jti is accepted only for ARTEX, also while ARTEX is
// enabled.
func TestLegacyTokenOnlyForArtex(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	artexTok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, artexTok); got != 200 {
		t.Fatalf("legacy ARTEX token: status %d, want 200", got)
	}
	iat := legacyIssuedBefore.Add(-time.Minute)
	other, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: jwtIssuer, Audience: jwt.ClaimStrings{jwtAudience}, Subject: "someone-else",
		IssuedAt: jwt.NewNumericDate(iat), ExpiresAt: jwt.NewNumericDate(iat.Add(jwtTTL)),
	}}).SignedString(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, other); got != 401 {
		t.Errorf("legacy token for another user while ARTEX is enabled: status %d, want 401", got)
	}
}

// An older reset-password.sh writes the setting while this release serves;
// then the password is changed in the console; then the server restarts. The
// setting's hash replaces the row's at the restart, and the sessions of the
// replaced password are revoked with a new version.
func TestMoveOverNewerPasswordRevokesItsSessions(t *testing.T) {
	s, _ := sessionTestServer(t) // ARTEX password correct-horse-1, version 1
	scriptHash, err := bcrypt.GenerateFromPassword([]byte("script-pass-12"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, []any{s.authHashKey, string(scriptHash)}},
		{`INSERT INTO settings(key, value) VALUES ($1, '1') ON CONFLICT (key) DO UPDATE SET value = (settings.value::bigint + 1)::text, updated_at = now()`, []any{s.authVersionKey}},
		{`UPDATE user_sessions SET revoked_at = now() WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE lower(username) = 'artex')`, nil},
	} {
		if _, err := tx.Exec(q.sql, q.args...); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Before the restart the setting is not read: the old password still
	// signs in, and the script's does not.
	w := loginAs(s, artexUsername, "correct-horse-1")
	if w.Code != 200 {
		t.Fatalf("old password before restart: %d %s", w.Code, w.Body.String())
	}
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"correct-horse-1","new_password":"ui-password-123"}`))
	r.Header.Set("Authorization", "Bearer "+tokenOf(t, w))
	cw := httptest.NewRecorder()
	s.authChangePassword(cw, r)
	if cw.Code != 200 {
		t.Fatalf("change-password: %d %s", cw.Code, cw.Body.String())
	}
	w = loginAs(s, artexUsername, "ui-password-123")
	if w.Code != 200 {
		t.Fatalf("login with the console password: %d %s", w.Code, w.Body.String())
	}
	newest := tokenOf(t, w)

	s.loadPasswordVersion() // restart

	uiLogin := loginAs(s, artexUsername, "ui-password-123").Code
	scriptLogin := loginAs(s, artexUsername, "script-pass-12").Code
	survives := protectedStatus(s, newest)
	t.Logf("after restart: console password -> %d, older script password -> %d, session from the console password -> %d", uiLogin, scriptLogin, survives)
	if scriptLogin != 200 || uiLogin != 401 || survives != 401 {
		t.Errorf("after the restart the setting's password must replace the row's and its sessions must be revoked")
	}
}

// An empty hash on the ARTEX row (cleared by hand to run the first-time setup
// again) reads as no password for status, setup and login alike.
func TestEmptyHashCountsAsNoPassword(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	t.Cleanup(clearArtexPassword(t, m))
	stamp := time.Now().UnixNano()
	s := &Server{m: m, jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now),
		authHashKey:    fmt.Sprintf("test.password_hash.%d", stamp),
		authVersionKey: fmt.Sprintf("test.password_version.%d", stamp)}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1, $2, $3, $4)`, s.authHashKey, s.authVersionKey, s.legacyRefusedKey(), s.legacyCutoffKey())
	})
	if _, err := m.pg.Exec(`UPDATE users SET password_hash='' WHERE lower(username)=lower($1)`, artexUsername); err != nil {
		t.Fatal(err)
	}
	prevOut := setupTokenOut
	setupTokenOut = io.Discard
	t.Cleanup(func() { setupTokenOut = prevOut })
	s.initSetupToken()
	s.loadPasswordVersion()
	sw := httptest.NewRecorder()
	s.authStatus(sw, httptest.NewRequest("GET", "/api/auth/status", nil))
	s.setupMu.Lock()
	tok := s.setupToken
	s.setupMu.Unlock()
	iw := httptest.NewRecorder()
	s.authInit(iw, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"correct-horse-1","setup_token":"`+tok+`"}`)))
	lw := loginAs(s, artexUsername, "correct-horse-1")
	t.Logf("status=%d %s; setup token issued=%v; setup=%d %s; login=%d %s",
		sw.Code, strings.TrimSpace(sw.Body.String()), tok != "", iw.Code, strings.TrimSpace(iw.Body.String()), lw.Code, strings.TrimSpace(lw.Body.String()))
	if !strings.Contains(sw.Body.String(), `"initialized":false`) || iw.Code != 200 || lw.Code != 200 {
		t.Errorf("an empty hash must read as no password: status, setup and then login must work")
	}
}

// A hash left in the old setting while there is no ARTEX row does not make
// the password state unreadable: other users still sign in.
func TestLeftoverSettingWithoutArtexKeepsOtherLogins(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	artex, err := m.pg.GetUserByUsername(artexUsername)
	if err != nil || artex == nil {
		t.Fatalf("ARTEX user: %v, %v", artex, err)
	}
	stamp := time.Now().UnixNano()
	s := &Server{m: m, jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now),
		authHashKey:    fmt.Sprintf("test.password_hash.%d", stamp),
		authVersionKey: fmt.Sprintf("test.password_version.%d", stamp)}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, s.authHashKey, s.authVersionKey)
		_, _ = m.pg.Exec(`UPDATE users SET username=$2 WHERE id=$1`, artex.ID, artex.Username)
	})
	alice, err := m.pg.CreateUser(db.NewUser{Username: fmt.Sprintf("alice-%d", stamp)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM users WHERE id=$1`, alice.ID) })
	h, _ := bcrypt.GenerateFromPassword([]byte("alice-pass-1"), bcrypt.MinCost)
	if _, err := m.pg.SetUserPassword(alice.ID, string(h)); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(s.authHashKey, string(h)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE users SET username=$2 WHERE id=$1`, artex.ID, fmt.Sprintf("renamed-%d", stamp)); err != nil {
		t.Fatal(err)
	}
	s.loadPasswordVersion()
	w := loginAs(s, alice.Username, "alice-pass-1")
	if w.Code != 200 {
		t.Errorf("a user unrelated to the leftover ARTEX setting cannot sign in: %d %s", w.Code, w.Body.String())
	}
}

// Rollback after a password change: the earlier release finds no password,
// its first-time setup writes the setting and sets the version to 1. At the
// next start of this release the move replaces the row's hash and raises the
// version, so a token the password change revoked stays revoked.
func TestRollbackSetupKeepsKilledTokensDead(t *testing.T) {
	s, login := sessionTestServer(t) // setup: version 1
	legacy, err := signJWTVersion(s.jwtKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, legacy); got != 401 {
		t.Fatalf("fresh install must refuse no-jti token at version 1: status %d, want 401", got)
	}
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"correct-horse-1","new_password":"after-leak-pass-1"}`))
	r.Header.Set("Authorization", "Bearer "+login())
	cw := httptest.NewRecorder()
	s.authChangePassword(cw, r)
	if cw.Code != 200 {
		t.Fatalf("change-password: %d %s", cw.Code, cw.Body.String())
	}
	if got := protectedStatus(s, legacy); got != 401 {
		t.Fatalf("legacy token after the password change: status %d, want 401", got)
	}

	// Rollback to v0.7.1 and its first-time setup (what its InsertPassword does).
	h, _ := bcrypt.GenerateFromPassword([]byte("rollback-setup-1"), bcrypt.MinCost)
	if _, err := s.m.pg.Exec(`INSERT INTO settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`, s.authHashKey, string(h)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`INSERT INTO settings(key, value) VALUES ($1, '1') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, s.authVersionKey); err != nil {
		t.Fatal(err)
	}

	s.loadPasswordVersion() // roll forward
	if got := protectedStatus(s, legacy); got != 401 {
		t.Errorf("a token a password change revoked is accepted again after a rollback setup: status %d, want 401", got)
	}
	if got := loginAs(s, artexUsername, "rollback-setup-1").Code; got != 200 {
		t.Errorf("login with the password of the rollback setup: %d, want 200", got)
	}
}

// Rollback after two password changes (version 3): the earlier release's
// setup sets the version back to 1, and the move at the next start raises it
// only to 2. A token without a session row at version 2, revoked by the
// second change, must stay refused, at this start and the next.
func TestRollbackSetupRefusesTokensFromBefore(t *testing.T) {
	s, login := sessionTestServer(t) // setup: version 1
	change := func(tok, oldPw, newPw string) {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"`+oldPw+`","new_password":"`+newPw+`"}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		s.authChangePassword(w, r)
		if w.Code != 200 {
			t.Fatalf("change-password: %d %s", w.Code, w.Body.String())
		}
	}
	change(login(), "correct-horse-1", "second-pass-12") // version 2
	legacy2, err := signJWTVersion(s.jwtKey, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, legacy2); got != 401 {
		t.Fatalf("no-jti token after password rotation must be refused: status %d, want 401", got)
	}
	change(tokenOf(t, loginAs(s, artexUsername, "second-pass-12")), "second-pass-12", "third-pass-123") // version 3
	if got := protectedStatus(s, legacy2); got != 401 {
		t.Fatalf("legacy token after the second password change: status %d, want 401", got)
	}

	// Rollback to v0.7.1 and its first-time setup.
	h, _ := bcrypt.GenerateFromPassword([]byte("rollback-setup-1"), bcrypt.MinCost)
	if _, err := s.m.pg.Exec(`INSERT INTO settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`, s.authHashKey, string(h)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`INSERT INTO settings(key, value) VALUES ($1, '1') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, s.authVersionKey); err != nil {
		t.Fatal(err)
	}

	s.loadPasswordVersion() // roll forward
	if got := protectedStatus(s, legacy2); got != 401 {
		t.Errorf("a version-2 token a password change revoked: status %d after the rollback setup, want 401", got)
	}
	fresh, err := signJWTVersion(s.jwtKey, s.pwdVersion.Load())
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, fresh); got != 401 {
		t.Errorf("a token without a session row at the current version: status %d after the rollback setup, want 401", got)
	}
	if got := loginAs(s, artexUsername, "rollback-setup-1").Code; got != 200 {
		t.Errorf("login with the password of the rollback setup: %d, want 200", got)
	}
	s.loadPasswordVersion() // the refusal holds at the next start too
	if got := protectedStatus(s, legacy2); got != 401 {
		t.Errorf("a version-2 token after another restart: status %d, want 401", got)
	}
}
