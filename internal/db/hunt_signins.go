package db

// The saved sign-ins of test accounts: a person signs in once, and later hunts start signed in.
// One for each account and site. What signs in is only in Sealed, and there is none without the
// key of the hunts. They go with their account.

import (
	"strings"
	"time"
)

// The states of a saved sign-in.
const (
	SignInWorks   = "ok"
	SignInExpired = "expired"
)

// TestSignIn is the sign-in of one test account at one site.
type TestSignIn struct {
	Account   int64
	Site      string // the host that a check opens
	Sealed    string // see internal/api/hunt_signins.go
	State     string
	SavedBy   string
	SavedAt   int64 // microseconds since 1970: which one it is, when it is saved again
	CheckedAt int64 // unix seconds
}

// SaveTestSignIn stores a sign-in that works now, in the place of the one before.
func SaveTestSignIn(s TestSignIn, now time.Time) error {
	c, err := testAccountDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO target_test_sessions (account, site, sealed, state, saved_by, saved_at, checked_at) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT (account, site) DO UPDATE SET sealed = EXCLUDED.sealed, state = EXCLUDED.state, saved_by = EXCLUDED.saved_by,
			saved_at = EXCLUDED.saved_at, checked_at = EXCLUDED.checked_at`,
		s.Account, s.Site, s.Sealed, SignInWorks, s.SavedBy, now.UnixMicro(), now.Unix())
}

// TestSignIns returns the sign-ins of the accounts, or all of them when none is named.
func TestSignIns(accounts ...int64) ([]TestSignIn, error) {
	c, err := testAccountDB()
	if err != nil {
		return nil, err
	}
	q, args := `SELECT account, site, sealed, state, saved_by, saved_at, checked_at FROM target_test_sessions`, []any(nil)
	if len(accounts) > 0 {
		q, args = q+` WHERE account = ANY(?)`, []any{accounts}
	}
	var out []TestSignIn
	err = c.query(q+` ORDER BY account, site`, func(r rowScanner) error {
		var s TestSignIn
		err := r.Scan(&s.Account, &s.Site, &s.Sealed, &s.State, &s.SavedBy, &s.SavedAt, &s.CheckedAt)
		out = append(out, s)
		return err
	}, args...)
	return out, err
}

// CheckedTestSignIn notes how a check of s went. A sign-in that works was renewed by it when
// s.Sealed is not empty. One that was saved again in the meantime stays as it is.
func CheckedTestSignIn(s TestSignIn, now time.Time) error {
	c, err := testAccountDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE target_test_sessions SET state = ?, checked_at = ?, sealed = CASE WHEN ? = '' THEN sealed ELSE ? END
		WHERE account = ? AND site = ? AND saved_at = ?`, s.State, now.Unix(), s.Sealed, s.Sealed, s.Account, s.Site, s.SavedAt)
}

// DropTestSignIn removes a sign-in, and the account stays.
func DropTestSignIn(account int64, site string) error {
	c, err := testAccountDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM target_test_sessions WHERE account = ? AND site = ?`, account, site)
}

// TestAccountOf returns the account with the login on the host, or ErrTestAccountNotFound.
func TestAccountOf(host, login string) (*TargetTestAccount, error) {
	c, err := testAccountDB()
	if err != nil {
		return nil, err
	}
	var out *TargetTestAccount
	err = c.query(`SELECT `+testAccountCols+` FROM target_test_accounts WHERE host = ? AND login_key = ?`, func(r rowScanner) error {
		out = &TargetTestAccount{}
		return scanTestAccount(r, out)
	}, HostOf(host), strings.ToLower(strings.TrimSpace(login)))
	if err == nil && out == nil {
		err = ErrTestAccountNotFound
	}
	return out, err
}
