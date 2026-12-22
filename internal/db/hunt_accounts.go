package db

// Target test accounts: the logins a hunter (or a hunting agent) registered or
// was handed on one target host — the attacker / victim / admin accounts that
// IDOR, account-takeover and privilege tests need. They are kept per host so
// the next agent or session signs in with them instead of registering again, and
// so the hunter can go back into one and show what a hunt made there. The
// accounts the agents of a hunt register are copied here (CopyTargetTestAccount)
// and stay when the hunt is deleted.
//
// Three stores, three meanings — they never share rows:
//   - program_credentials: the sets a bug-bounty PLATFORM issues per program
//     (claimed from HackerOne / YesWeHack pools, or set by hand);
//   - found_secrets: keys and tokens the TARGET leaked;
//   - target_test_accounts (this file): accounts the hunter holds on a host.
//
// Passwords are encrypted with the key of the hunts (internal/huntengine/seal.go).
// An AutoAR without AUTOAR_HUNT_SECRET has no key and stores them as they are, like
// the other two do. They are never returned by a list, and revealed only by id
// through an audited call.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/h0tak88r/AutoAR/internal/huntengine"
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
	SecretAt int64  `json:"-"` // when Secret was set, in microseconds since 1970
	Locked   bool   `json:"-"` // there is a password, and it does not open (ErrTestAccountLocked)
	Replaced string `json:"-"` // a testAccountMark for each password that a person replaced
	// The passwords that a hunt replaced, the newest first
	Former []string `json:"former_secrets,omitempty"`

	stored string // Secret and Former as the table has them
	former []string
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
		updated_at BIGINT NOT NULL DEFAULT 0,
		secret_at BIGINT NOT NULL DEFAULT 0,
		replaced TEXT NOT NULL DEFAULT '',
		former TEXT NOT NULL DEFAULT ''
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
		updated_at BIGINT NOT NULL DEFAULT 0,
		secret_at BIGINT NOT NULL DEFAULT 0,
		replaced TEXT NOT NULL DEFAULT '',
		former TEXT NOT NULL DEFAULT ''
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
		// Added after the table shipped.
		for _, col := range []string{`secret_at BIGINT NOT NULL DEFAULT 0`, `replaced TEXT NOT NULL DEFAULT ''`, `former TEXT NOT NULL DEFAULT ''`} {
			if err := c.exec(`ALTER TABLE target_test_accounts ADD COLUMN ` + col); err != nil {
				low := strings.ToLower(err.Error())
				if !strings.Contains(low, "duplicate column") && !strings.Contains(low, "already exists") {
					return nil, fmt.Errorf("target test accounts migration: %w", err)
				}
			}
		}
		if err := sealOldTestAccounts(c); err != nil {
			log.Printf("[db] test accounts: the old passwords are not encrypted yet: %v", err)
		}
		testAccountReadyOn = dbInstance
	}
	return c, nil
}

const testAccountCols = `id, host, program, platform, role, login, secret, login_url, note, source, agent, session, created_at, updated_at, secret_at, replaced, former`

func scanTestAccount(r rowScanner, a *TargetTestAccount) error {
	var former string
	err := r.Scan(&a.ID, &a.Host, &a.Program, &a.Platform, &a.Role, &a.Login, &a.stored, &a.LoginURL,
		&a.Note, &a.Source, &a.Agent, &a.Session, &a.Created, &a.Updated, &a.SecretAt, &a.Replaced, &former)
	if a.SecretAt == 0 { // saved before the column: not later than the last save
		a.SecretAt = a.Updated*1_000_000 + 999_999
	}
	a.Secret, a.Locked = openTestAccount(a.stored)
	_ = json.Unmarshal([]byte(former), &a.former) // empty when there are none
	for _, stored := range a.former {
		if secret, locked := openTestAccount(stored); !locked {
			a.Former = append(a.Former, secret)
		}
	}
	return err
}

// openTestAccount reads a password as it is stored; locked means that it does not open.
func openTestAccount(stored string) (secret string, locked bool) {
	if !huntengine.IsSealed(stored) {
		return stored, false
	}
	key, err := huntengine.Keys()
	if err == nil {
		secret, err = key.Open(testAccountSealName, stored)
	}
	return secret, err != nil
}

// ErrTestAccountLocked says why a stored password cannot be read.
var ErrTestAccountLocked = errors.New("the password does not open: " + huntengine.SecretEnv + " is not the one it was saved with. Put that one back, or save the account with its password again")

const testAccountSealName = "target_test_accounts.secret"

// sealTestAccount is a password as it is stored.
func sealTestAccount(secret string) (string, error) {
	key, err := huntengine.Keys()
	if err != nil || secret == "" {
		return secret, nil // no key
	}
	return key.Seal(testAccountSealName, secret)
}

// testAccountMark stands for a password. Without a key it is empty, and there are no hunts.
func testAccountMark(secret string) string {
	key, err := huntengine.Keys()
	if err != nil || secret == "" {
		return ""
	}
	return key.Mark(testAccountSealName, secret)
}

// sealOldTestAccounts encrypts the passwords that were stored without a key.
func sealOldTestAccounts(c triageConn) error {
	old := map[int64]string{}
	err := c.query(`SELECT id, secret FROM target_test_accounts WHERE secret <> ''`, func(r rowScanner) error {
		var id int64
		var secret string
		err := r.Scan(&id, &secret)
		if err == nil && !huntengine.IsSealed(secret) {
			old[id] = secret
		}
		return err
	})
	if err != nil {
		return err
	}
	for id, secret := range old {
		sealed, err := sealTestAccount(secret)
		if err != nil {
			return err
		}
		if err := c.exec(`UPDATE target_test_accounts SET secret = ? WHERE id = ? AND secret = ?`, sealed, id, secret); err != nil {
			return err
		}
	}
	return nil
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

// ErrTestAccountHost says that an account has no host, or something else in its place.
var ErrTestAccountHost = errors.New("host is required (the target host the account lives on, e.g. app.example.com)")

// Clean brings the values into the form they are stored in, or says why the account
// cannot be stored. An empty role stays empty.
func (a *TargetTestAccount) Clean() error {
	a.Host = HostOf(a.Host)
	if a.Host == "" && strings.Contains(a.LoginURL, "://") {
		a.Host = HostOf(a.LoginURL)
	}
	if a.Host == "" || strings.ContainsAny(a.Host, " \t\r\n") {
		return ErrTestAccountHost
	}
	a.Login = strings.TrimSpace(a.Login)
	if a.Login == "" {
		return errors.New("login is required (the username or email of the account)")
	}
	if len(a.Login) > 500 {
		return errors.New("login is longer than 500 bytes")
	}
	a.Secret = strings.TrimSpace(a.Secret)
	if len(a.Secret) > 4000 {
		return errors.New("secret is longer than 4000 bytes")
	}
	if a.Role = strings.TrimSpace(a.Role); a.Role != "" {
		role, err := normalizeTestAccountRole(a.Role)
		if err != nil {
			return err
		}
		a.Role = role
	}
	a.LoginURL = truncateRunes(strings.TrimSpace(a.LoginURL), 2000)
	a.Note = truncateRunes(strings.TrimSpace(a.Note), testAccountNoteMax)
	a.Program = truncateRunes(strings.TrimSpace(a.Program), 200)
	a.Platform = truncateRunes(strings.ToLower(strings.TrimSpace(a.Platform)), 40)
	a.Source = truncateRunes(strings.TrimSpace(a.Source), 100)
	a.Agent = truncateRunes(strings.TrimSpace(a.Agent), 200)
	a.Session = truncateRunes(strings.TrimSpace(a.Session), 200)
	return nil
}

const testAccountNoteMax = 4000

// testAccountSaveMu lets one save at a time read a row and write it back.
var testAccountSaveMu sync.Mutex

// addTestAccount returns the row for the host and the login of in, which is clean, and
// creates it when there is none. at is when the account was made and its password set, in
// microseconds since 1970.
func addTestAccount(c triageConn, in TargetTestAccount, at int64) (row TargetTestAccount, created bool, err error) {
	key := strings.ToLower(in.Login)
	find := func() (found bool, err error) {
		err = c.query(`SELECT `+testAccountCols+` FROM target_test_accounts WHERE host = ? AND login_key = ?`,
			func(r rowScanner) error { found = true; return scanTestAccount(r, &row) }, in.Host, key)
		return found, err
	}
	if found, err := find(); err != nil || found {
		return row, false, err
	}
	role, err := normalizeTestAccountRole(in.Role)
	if err != nil {
		return row, false, err
	}
	secret, err := sealTestAccount(in.Secret)
	if err != nil {
		return row, false, err
	}
	err = c.query(`INSERT INTO target_test_accounts (host, program, platform, role, login, login_key, secret, login_url, note, source, agent, session, created_at, updated_at, secret_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		func(r rowScanner) error { return r.Scan(&row.ID) },
		in.Host, in.Program, in.Platform, role, in.Login, key, secret, in.LoginURL, in.Note,
		in.Source, in.Agent, in.Session, at/1_000_000, time.Now().UTC().Unix(), at)
	if err == nil {
		return row, true, nil
	}
	if found, _ := find(); found { // another process was faster
		return row, false, nil
	}
	return row, false, err
}

// testAccountChanges collects the columns of one UPDATE.
type testAccountChanges struct {
	sets []string
	args []any
}

func (u *testAccountChanges) set(col string, v any) {
	u.sets, u.args = append(u.sets, col+" = ?"), append(u.args, v)
}

const testAccountFormerMax = 10

// setSecret sets the password. former are those that hunts replaced, as they are stored. When
// there are too many the first one stays, which is the one a person saved.
func (u *testAccountChanges) setSecret(secret string, at int64, former []string) error {
	sealed, err := sealTestAccount(secret)
	if err != nil {
		return err
	}
	former = slices.DeleteFunc(former, func(stored string) bool { old, _ := openTestAccount(stored); return old == secret })
	if len(former) > testAccountFormerMax {
		former = slices.Delete(former, testAccountFormerMax-1, len(former)-1)
	}
	list, err := json.Marshal(former)
	u.set("secret", sealed)
	u.set("secret_at", at)
	u.set("former", string(list))
	return err
}

func (u *testAccountChanges) save(c triageConn, id int64) error {
	u.set("updated_at", time.Now().UTC().Unix())
	return c.exec(`UPDATE target_test_accounts SET `+strings.Join(u.sets, ", ")+` WHERE id = ?`, append(u.args, id)...)
}

// SaveTargetTestAccount stores a login for a host and returns its id plus
// whether it was new. The same login on the same host is one row: saving it
// again replaces the password when one is given (it was changed) and the
// role, login URL and note when given; it never blanks a stored value, and who
// added the account stays.
func SaveTargetTestAccount(in TargetTestAccount) (int64, bool, error) {
	if err := in.Clean(); err != nil {
		return 0, false, err
	}
	c, err := testAccountDB()
	if err != nil {
		return 0, false, err
	}
	testAccountSaveMu.Lock()
	defer testAccountSaveMu.Unlock()
	now := time.Now().UnixMicro()
	cur, created, err := addTestAccount(c, in, now)
	if err != nil || created {
		return cur.ID, created, err
	}
	var u testAccountChanges
	u.set("login", in.Login)
	for _, f := range [][2]string{{"program", in.Program}, {"platform", in.Platform}, {"role", in.Role}, {"login_url", in.LoginURL}, {"note", in.Note}} {
		if f[1] != "" {
			u.set(f[0], f[1])
		}
	}
	if in.Secret != "" {
		if err := u.setSecret(in.Secret, now, cur.former); err != nil {
			return 0, false, err
		}
		// A hunt may still know the password that was there, and save it once more.
		replaced := append(strings.Fields(cur.Replaced), testAccountMark(cur.Secret))
		replaced = slices.DeleteFunc(replaced, func(m string) bool { return m == "" || m == testAccountMark(in.Secret) })
		u.set("replaced", strings.Join(replaced, " "))
	}
	return cur.ID, false, u.save(c, cur.ID)
}

// CopyTargetTestAccount stores an account that an agent of a hunt saved at the time at, in
// microseconds since 1970; again says that the hunt had this password before. When the
// account is already here, only a password that is new and was saved later than the stored
// one replaces it, and never one that a person has replaced; what is empty is filled, and
// the agent's note goes below the one that is there: a person's own words and who added the
// account stay, and the password that was there is kept in Former. programs are the names of
// the hunt's program: an account of another one is left as it is. changed is false when there
// was nothing new.
func CopyTargetTestAccount(in TargetTestAccount, at int64, again bool, programs ...string) (id int64, created, changed bool, err error) {
	if err := in.Clean(); err != nil {
		return 0, false, false, err
	}
	c, err := testAccountDB()
	if err != nil {
		return 0, false, false, err
	}
	testAccountSaveMu.Lock()
	defer testAccountSaveMu.Unlock()
	cur, created, err := addTestAccount(c, in, at)
	if err != nil || created {
		return cur.ID, created, created, err
	}
	if cur.Program != "" && len(programs) > 0 && !slices.ContainsFunc(programs, func(p string) bool { return strings.EqualFold(p, cur.Program) }) {
		return cur.ID, false, false, nil
	}
	var u testAccountChanges
	empty := cur.Secret == "" && !cur.Locked
	old := again || at <= cur.SecretAt || slices.Contains(strings.Fields(cur.Replaced), testAccountMark(in.Secret))
	if in.Secret != "" && in.Secret != cur.Secret && (empty || !old) {
		former := cur.former
		if !empty {
			former = append([]string{cur.stored}, former...)
		}
		if err := u.setSecret(in.Secret, at, former); err != nil {
			return 0, false, false, err
		}
	}
	if cur.Program == "" && in.Program != "" {
		u.set("program", in.Program)
		u.set("platform", in.Platform)
	}
	if cur.LoginURL == "" && in.LoginURL != "" {
		u.set("login_url", in.LoginURL)
	}
	if note := strings.TrimSpace(cur.Note + "\n" + in.Note); !strings.Contains(cur.Note, in.Note) && utf8.RuneCountInString(note) <= testAccountNoteMax {
		u.set("note", note)
	}
	if len(u.sets) == 0 {
		return cur.ID, false, false, nil
	}
	return cur.ID, false, true, u.save(c, cur.ID)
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
	Newest  bool // newest first, instead of by host and role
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
	order := "host, role, id"
	if f.Newest {
		order = "created_at DESC, id DESC"
	}
	var out []*TargetTestAccount
	err = c.query(`SELECT `+testAccountCols+` FROM target_test_accounts WHERE `+wsql+` ORDER BY `+order+` LIMIT ? OFFSET ?`,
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
