package db

// Target test accounts: the logins a hunter (or a hunting agent) registered or
// was handed on one target host — the attacker / victim / admin accounts that
// IDOR, account-takeover and privilege tests need. They are kept per host so
// the next agent or session signs in with them instead of registering again.
//
// Three stores, three meanings — they never share rows:
//   - program_credentials: the sets a bug-bounty PLATFORM issues per program
//     (claimed from HackerOne / YesWeHack pools, or set by hand);
//   - found_secrets: keys and tokens the TARGET leaked;
//   - target_test_accounts (this file): accounts the hunter holds on a host.
//
// Passwords are stored the way the other two already are: plaintext in the DB
// (AutoAR has no at-rest crypto layer), never returned by a list, revealed
// only by id through an audited call.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// TestAccountRoles lists the valid roles, in the order a two-account test
// uses them; anything else is refused.
var TestAccountRoles = []string{"attacker", "victim", "admin", "user", "other"}

func normalizeTestAccountRole(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "user", nil
	}
	for _, r := range TestAccountRoles {
		if r == s {
			return s, nil
		}
	}
	return "", fmt.Errorf("role %q is not one of %s", s, strings.Join(TestAccountRoles, "/"))
}

// TargetTestAccount is one login held on one host.
type TargetTestAccount struct {
	ID       int64  `json:"id"`
	Host     string `json:"host"`
	Program  string `json:"program,omitempty"`
	Platform string `json:"platform,omitempty"`
	Role     string `json:"role"`
	Login    string `json:"login"`            // username or email
	Secret   string `json:"secret,omitempty"` // password; reveal-only
	LoginURL string `json:"login_url,omitempty"`
	Note     string `json:"note,omitempty"` // e.g. "org owner of org 42", "2FA off"
	Source   string `json:"source,omitempty"`
	Agent    string `json:"agent,omitempty"`
	Session  string `json:"session,omitempty"`
	Created  int64  `json:"created_at"`
	Updated  int64  `json:"updated_at"`
}

// login_key is the login lowercased: the same account named Alice@x.test and
// alice@x.test on one host is one row.
var testAccountSchemaPG = []string{
	`CREATE TABLE IF NOT EXISTS target_test_accounts (
		id BIGSERIAL PRIMARY KEY,
		host TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		role TEXT NOT NULL DEFAULT 'user',
		login TEXT NOT NULL DEFAULT '',
		login_key TEXT NOT NULL DEFAULT '',
		secret TEXT NOT NULL DEFAULT '',
		login_url TEXT NOT NULL DEFAULT '',
		note TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT '',
		agent TEXT NOT NULL DEFAULT '',
		session TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_target_test_accounts_key ON target_test_accounts(host, login_key)`,
	`CREATE INDEX IF NOT EXISTS idx_target_test_accounts_updated ON target_test_accounts(updated_at)`,
}

var testAccountSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS target_test_accounts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		host TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		role TEXT NOT NULL DEFAULT 'user',
		login TEXT NOT NULL DEFAULT '',
		login_key TEXT NOT NULL DEFAULT '',
		secret TEXT NOT NULL DEFAULT '',
		login_url TEXT NOT NULL DEFAULT '',
		note TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT '',
		agent TEXT NOT NULL DEFAULT '',
		session TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_target_test_accounts_key ON target_test_accounts(host, login_key)`,
	`CREATE INDEX IF NOT EXISTS idx_target_test_accounts_updated ON target_test_accounts(updated_at)`,
}

var (
	testAccountMu      sync.Mutex
	testAccountReadyOn DB
)

func testAccountDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	schema := testAccountSchemaPG
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, schema = sqliteTriage{s: d}, testAccountSchemaSQLite
	default:
		return nil, errors.New("target test accounts: unsupported backend")
	}
	testAccountMu.Lock()
	defer testAccountMu.Unlock()
	if testAccountReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("target test accounts schema: %w", err)
			}
		}
		testAccountReadyOn = dbInstance
	}
	return c, nil
}

const testAccountCols = `id, host, program, platform, role, login, secret, login_url, note, source, agent, session, created_at, updated_at`

func scanTestAccount(r rowScanner, a *TargetTestAccount) error {
	return r.Scan(&a.ID, &a.Host, &a.Program, &a.Platform, &a.Role, &a.Login, &a.Secret, &a.LoginURL,
		&a.Note, &a.Source, &a.Agent, &a.Session, &a.Created, &a.Updated)
}

// ErrTestAccountNotFound is returned for unknown ids.
var ErrTestAccountNotFound = errors.New("test account not found")

// GetTargetTestAccount returns one row, password included.
func GetTargetTestAccount(id int64) (*TargetTestAccount, error) {
	c, err := testAccountDB()
	if err != nil {
		return nil, err
	}
	var out *TargetTestAccount
	err = c.query(`SELECT `+testAccountCols+` FROM target_test_accounts WHERE id = ?`, func(r rowScanner) error {
		var a TargetTestAccount
		if err := scanTestAccount(r, &a); err != nil {
			return err
		}
		out = &a
		return nil
	}, id)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, ErrTestAccountNotFound
	}
	return out, nil
}

// SaveTargetTestAccount stores a login for a host and returns its id plus
// whether it was new. The same login on the same host is one row: saving it
// again replaces the password when one is given (it was changed) and the
// role, login URL and note when given; it never blanks a stored value.
func SaveTargetTestAccount(in TargetTestAccount) (int64, bool, error) {
	in.Host = HostOf(in.Host)
	if in.Host == "" && strings.Contains(in.LoginURL, "://") {
		in.Host = HostOf(in.LoginURL)
	}
	if in.Host == "" || strings.ContainsAny(in.Host, " \t\r\n") {
		return 0, false, errors.New("host is required (the target host the account lives on, e.g. app.example.com)")
	}
	in.Login = strings.TrimSpace(in.Login)
	if in.Login == "" {
		return 0, false, errors.New("login is required (the username or email of the account)")
	}
	if len(in.Login) > 500 {
		return 0, false, errors.New("login is longer than 500 bytes")
	}
	in.Secret = strings.TrimSpace(in.Secret)
	if len(in.Secret) > 4000 {
		return 0, false, errors.New("secret is longer than 4000 bytes")
	}
	role, err := normalizeTestAccountRole(in.Role)
	if err != nil {
		return 0, false, err
	}
	roleGiven := strings.TrimSpace(in.Role) != ""
	in.Role = role
	in.LoginURL = truncateRunes(strings.TrimSpace(in.LoginURL), 2000)
	in.Note = truncateRunes(strings.TrimSpace(in.Note), 4000)
	in.Program = truncateRunes(strings.TrimSpace(in.Program), 200)
	in.Platform = truncateRunes(strings.ToLower(strings.TrimSpace(in.Platform)), 40)
	in.Source = truncateRunes(strings.TrimSpace(in.Source), 100)
	in.Agent = truncateRunes(strings.TrimSpace(in.Agent), 200)
	in.Session = truncateRunes(strings.TrimSpace(in.Session), 200)
	key := strings.ToLower(in.Login)

	c, err := testAccountDB()
	if err != nil {
		return 0, false, err
	}
	now := time.Now().UTC().Unix()
	find := func() (*TargetTestAccount, error) {
		var cur *TargetTestAccount
		err := c.query(`SELECT `+testAccountCols+` FROM target_test_accounts WHERE host = ? AND login_key = ?`,
			func(r rowScanner) error {
				var a TargetTestAccount
				if err := scanTestAccount(r, &a); err != nil {
					return err
				}
				cur = &a
				return nil
			}, in.Host, key)
		return cur, err
	}
	cur, err := find()
	if err != nil {
		return 0, false, err
	}
	if cur == nil {
		var id int64
		err = c.query(`INSERT INTO target_test_accounts (host, program, platform, role, login, login_key, secret, login_url, note, source, agent, session, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
			func(r rowScanner) error { return r.Scan(&id) },
			in.Host, in.Program, in.Platform, in.Role, in.Login, key, in.Secret, in.LoginURL, in.Note,
			in.Source, in.Agent, in.Session, now, now)
		if err == nil {
			return id, true, nil
		}
		if cur, _ = find(); cur == nil { // lost a race with an identical save
			return 0, false, err
		}
	}
	pick := func(old, new string) string {
		if new != "" {
			return new
		}
		return old
	}
	if !roleGiven {
		in.Role = cur.Role
	}
	err = c.exec(`UPDATE target_test_accounts SET program = ?, platform = ?, role = ?, login = ?, secret = ?, login_url = ?, note = ?,
		source = ?, agent = ?, session = ?, updated_at = ? WHERE id = ?`,
		pick(cur.Program, in.Program), pick(cur.Platform, in.Platform), in.Role, in.Login, pick(cur.Secret, in.Secret),
		pick(cur.LoginURL, in.LoginURL), pick(cur.Note, in.Note), pick(cur.Source, in.Source), pick(cur.Agent, in.Agent),
		pick(cur.Session, in.Session), now, cur.ID)
	return cur.ID, false, err
}

// DeleteTargetTestAccount removes one row by id.
func DeleteTargetTestAccount(id int64) error {
	if _, err := GetTargetTestAccount(id); err != nil {
		return err
	}
	c, err := testAccountDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM target_test_accounts WHERE id = ?`, id)
}

// TestAccountFilter narrows ListTargetTestAccounts.
type TestAccountFilter struct {
	Target  string // one domain and everything under it
	Program string
	Role    string
	Limit   int
	Offset  int
}

// ListTargetTestAccounts returns matching rows (grouped by host, then role)
// and the total. Rows carry their passwords: callers that list to a client
// must redact.
func ListTargetTestAccounts(f TestAccountFilter) ([]*TargetTestAccount, int, error) {
	c, err := testAccountDB()
	if err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	where := []string{"1=1"}
	var args []any
	add := func(clause string, a ...any) { where = append(where, clause); args = append(args, a...) }
	if t := NormalizeTarget(f.Target); t != "" {
		add("(host = ? OR host LIKE ? ESCAPE '!')", t, "%."+likeEscape(t))
	}
	if p := strings.ToLower(strings.TrimSpace(f.Program)); p != "" {
		add("LOWER(program) = ?", p)
	}
	if strings.TrimSpace(f.Role) != "" {
		r, err := normalizeTestAccountRole(f.Role)
		if err != nil {
			return nil, 0, err
		}
		add("role = ?", r)
	}
	wsql := strings.Join(where, " AND ")
	total := 0
	if err := c.query(`SELECT COUNT(*) FROM target_test_accounts WHERE `+wsql, func(r rowScanner) error {
		return r.Scan(&total)
	}, args...); err != nil {
		return nil, 0, err
	}
	var out []*TargetTestAccount
	err = c.query(`SELECT `+testAccountCols+` FROM target_test_accounts WHERE `+wsql+` ORDER BY host, role, id LIMIT ? OFFSET ?`,
		func(r rowScanner) error {
			var a TargetTestAccount
			if err := scanTestAccount(r, &a); err != nil {
				return err
			}
			out = append(out, &a)
			return nil
		}, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// CountProvisionedTestAccounts counts the accounts the provisioning adapter
// created for one host during a hunt — the rows it stamped with the given source
// (e.g. "hunt-provision") and session ("hunt 7"). The hard cap that keeps
// provisioning "a handful, not mass creation" is enforced against this count,
// so it is deliberately scoped to the (host, hunt) pair: a different hunt, or a
// row added by hand, does not consume the budget. Host is normalized the same
// way SaveTargetTestAccount stores it.
func CountProvisionedTestAccounts(host, session, source string) (int, error) {
	host = HostOf(host)
	session = strings.TrimSpace(session)
	source = strings.TrimSpace(source)
	if host == "" || session == "" || source == "" {
		return 0, errors.New("host, session and source are all required to count provisioned accounts")
	}
	c, err := testAccountDB()
	if err != nil {
		return 0, err
	}
	total := 0
	err = c.query(`SELECT COUNT(*) FROM target_test_accounts WHERE host = ? AND session = ? AND source = ?`,
		func(r rowScanner) error { return r.Scan(&total) }, host, session, source)
	if err != nil {
		return 0, err
	}
	return total, nil
}

// TestAccountCountsByProgram counts the saved test accounts per program
// (lowercased handle). Accounts saved without a program are left out.
func TestAccountCountsByProgram() (map[string]int, error) {
	c, err := testAccountDB()
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	err = c.query(`SELECT LOWER(program), COUNT(*) FROM target_test_accounts WHERE program <> '' GROUP BY LOWER(program)`,
		func(r rowScanner) error {
			var p string
			var n int64
			if err := r.Scan(&p, &n); err != nil {
				return err
			}
			out[p] += int(n)
			return nil
		})
	return out, err
}
