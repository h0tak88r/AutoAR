package db

// Per-account HackerOne web-session storage. H1 credential claiming goes through
// the authenticated webapp GraphQL endpoint, which needs a logged-in session
// cookie + CSRF token — a different credential from the REST API token stored on
// the BBPAccount. Kept in its own table (not bolted onto bbp_accounts) so the
// shared accounts schema is untouched. Secrets are plaintext, same convention as
// account tokens; never returned by list endpoints, only the explicit reveal.

import (
	"errors"
	"time"
)

// H1WebSession is one H1 account's pasted web session.
type H1WebSession struct {
	AccountID     int64  `json:"account_id"`
	SessionCookie string `json:"session_cookie,omitempty"` // __Host-session value; reveal-only
	CSRFToken     string `json:"csrf_token,omitempty"`     // x-csrf-token; reveal-only
	CredEmail     string `json:"cred_email"`               // email alias submitted for inquiry claims
	Username      string `json:"username"`                 // H1 username (from CurrentUser), for display
	Status        string `json:"status"`                   // "ok" | "expired" | ""
	UpdatedAt     int64  `json:"updated_at"`
}

// SetH1WebSession upserts the cookie/csrf/email for an account (status reset to ok).
func SetH1WebSession(accountID int64, cookie, csrf, email string) error {
	if accountID <= 0 {
		return errors.New("h1 web session: account_id required")
	}
	c, err := progCredDB()
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	var exists int
	_ = c.query(`SELECT 1 FROM h1_web_sessions WHERE account_id=?`,
		func(r rowScanner) error { return r.Scan(&exists) }, accountID)
	if exists == 1 {
		return c.exec(`UPDATE h1_web_sessions SET session_cookie=?, csrf_token=?, cred_email=?, status='ok', updated_at=? WHERE account_id=?`,
			cookie, csrf, email, now, accountID)
	}
	return c.exec(`INSERT INTO h1_web_sessions (account_id, session_cookie, csrf_token, cred_email, username, status, updated_at) VALUES (?,?,?,?,'','ok',?)`,
		accountID, cookie, csrf, email, now)
}

// SetH1WebSessionStatus updates the liveness status (and username when known)
// without touching the secrets — used by the engine after a probe and by the
// keepalive. It also stamps updated_at, so the column reads as "last verified":
// without that, a session checked every 6h still showed the date it was pasted
// and there was no way to tell the keepalive was running at all.
func SetH1WebSessionStatus(accountID int64, status, username string) error {
	c, err := progCredDB()
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	if username != "" {
		return c.exec(`UPDATE h1_web_sessions SET status=?, username=?, updated_at=? WHERE account_id=?`, status, username, now, accountID)
	}
	return c.exec(`UPDATE h1_web_sessions SET status=?, updated_at=? WHERE account_id=?`, status, now, accountID)
}

// GetH1WebSession returns one account's session (secrets included — caller is
// the engine or the reveal endpoint).
func GetH1WebSession(accountID int64) (*H1WebSession, error) {
	c, err := progCredDB()
	if err != nil {
		return nil, err
	}
	var s *H1WebSession
	err = c.query(`SELECT account_id, session_cookie, csrf_token, cred_email, username, status, updated_at FROM h1_web_sessions WHERE account_id=?`,
		func(r rowScanner) error {
			var v H1WebSession
			if e := r.Scan(&v.AccountID, &v.SessionCookie, &v.CSRFToken, &v.CredEmail, &v.Username, &v.Status, &v.UpdatedAt); e != nil {
				return e
			}
			s = &v
			return nil
		}, accountID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, errors.New("h1 web session not found")
	}
	return s, nil
}

// ListH1WebSessions returns all stored sessions (secrets included — callers that
// serialize to the UI must redact).
func ListH1WebSessions() ([]H1WebSession, error) {
	c, err := progCredDB()
	if err != nil {
		return nil, err
	}
	var out []H1WebSession
	err = c.query(`SELECT account_id, session_cookie, csrf_token, cred_email, username, status, updated_at FROM h1_web_sessions`,
		func(r rowScanner) error {
			var v H1WebSession
			if e := r.Scan(&v.AccountID, &v.SessionCookie, &v.CSRFToken, &v.CredEmail, &v.Username, &v.Status, &v.UpdatedAt); e != nil {
				return e
			}
			out = append(out, v)
			return nil
		})
	return out, err
}

// DeleteH1WebSession removes an account's session.
func DeleteH1WebSession(accountID int64) error {
	c, err := progCredDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM h1_web_sessions WHERE account_id=?`, accountID)
}
