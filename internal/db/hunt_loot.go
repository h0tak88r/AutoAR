package db

// Found secrets: credentials, keys and tokens discovered DURING a hunt — an
// API key in a JS bundle, a token in a debug endpoint, a password in a public
// repo. program_credentials holds the logins a program GAVE the hunter; these
// are the ones the target leaked.
//
// A leaked key is only worth reporting once it is shown to work (see the
// status and access fields), and that check often happens in a later session
// or by a different agent than the one that found it. Without a store the
// value lived in one agent's transcript and was found again, or lost.
//
// Values are stored the way platform tokens and program credentials already
// are: plaintext in the DB (AutoAR has no at-rest crypto layer), never
// returned by a list, revealed only by id through an audited call.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Found-secret statuses.
const (
	SecretUnverified = "unverified" // found, not tried
	SecretValid      = "valid"      // shown to authenticate; Access says to what
	SecretInvalid    = "invalid"    // tried, does not work (expired, fake, placeholder)
	SecretRevoked    = "revoked"    // worked once, since rotated
	SecretReported   = "reported"   // filed with the program
)

// FoundSecretStatuses lists the valid statuses, in workflow order.
var FoundSecretStatuses = []string{SecretUnverified, SecretValid, SecretInvalid, SecretRevoked, SecretReported}

// FoundSecretKinds lists the valid kinds; anything else is stored as "other".
var FoundSecretKinds = []string{"api_key", "token", "jwt", "password", "cookie", "private_key", "connection_string", "other"}

func validFoundSecretStatus(s string) bool {
	for _, v := range FoundSecretStatuses {
		if v == s {
			return true
		}
	}
	return false
}

func normalizeFoundSecretKind(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.NewReplacer(" ", "_", "-", "_").Replace(s)
	for _, v := range FoundSecretKinds {
		if v == s {
			return s
		}
	}
	return "other"
}

// FoundSecret is one discovered credential.
type FoundSecret struct {
	ID       int64  `json:"id"`
	Kind     string `json:"kind"`
	Name     string `json:"name"` // what it is: "Stripe live key in main.js"
	Host     string `json:"host,omitempty"`
	Program  string `json:"program,omitempty"`
	Platform string `json:"platform,omitempty"`
	Location string `json:"location,omitempty"` // exact URL / file / response it was found in
	Login    string `json:"login,omitempty"`    // username or key id; reveal-only
	Secret   string `json:"secret,omitempty"`   // the value; reveal-only
	// Fingerprint is a short hash of login+secret: the same value found twice
	// is one row, and two rows can be compared without revealing either.
	Fingerprint string `json:"fingerprint"`
	Status      string `json:"status"`
	Access      string `json:"access,omitempty"` // what it was shown to reach, once verified
	FindingID   int64  `json:"finding_id,omitempty"`
	Note        string `json:"note,omitempty"`
	Source      string `json:"source,omitempty"`
	Agent       string `json:"agent,omitempty"`
	Session     string `json:"session,omitempty"`
	Seen        int    `json:"seen"` // times it was reported
	FirstSeen   int64  `json:"first_seen"`
	UpdatedAt   int64  `json:"updated_at"`
}

// The linked finding's column is fid, not finding_id: every write whose SQL
// mentions "finding" bumps the findings cache generation (noteFindingWrite),
// and storing a secret should not invalidate the findings list.
var foundSecretSchemaPG = []string{
	`CREATE TABLE IF NOT EXISTS found_secrets (
		id BIGSERIAL PRIMARY KEY,
		kind TEXT NOT NULL DEFAULT 'other',
		name TEXT NOT NULL DEFAULT '',
		host TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		location TEXT NOT NULL DEFAULT '',
		login TEXT NOT NULL DEFAULT '',
		secret TEXT NOT NULL DEFAULT '',
		fingerprint TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'unverified',
		access TEXT NOT NULL DEFAULT '',
		fid BIGINT NOT NULL DEFAULT 0,
		note TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT '',
		agent TEXT NOT NULL DEFAULT '',
		session TEXT NOT NULL DEFAULT '',
		seen BIGINT NOT NULL DEFAULT 1,
		first_seen BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_found_secrets_key ON found_secrets(host, kind, fingerprint)`,
	`CREATE INDEX IF NOT EXISTS idx_found_secrets_updated ON found_secrets(updated_at)`,
}

var foundSecretSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS found_secrets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		kind TEXT NOT NULL DEFAULT 'other',
		name TEXT NOT NULL DEFAULT '',
		host TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		location TEXT NOT NULL DEFAULT '',
		login TEXT NOT NULL DEFAULT '',
		secret TEXT NOT NULL DEFAULT '',
		fingerprint TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'unverified',
		access TEXT NOT NULL DEFAULT '',
		fid BIGINT NOT NULL DEFAULT 0,
		note TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT '',
		agent TEXT NOT NULL DEFAULT '',
		session TEXT NOT NULL DEFAULT '',
		seen BIGINT NOT NULL DEFAULT 1,
		first_seen BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_found_secrets_key ON found_secrets(host, kind, fingerprint)`,
	`CREATE INDEX IF NOT EXISTS idx_found_secrets_updated ON found_secrets(updated_at)`,
}

var (
	foundSecretMu      sync.Mutex
	foundSecretReadyOn DB
)

func foundSecretDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	schema := foundSecretSchemaPG
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, schema = sqliteTriage{s: d}, foundSecretSchemaSQLite
	default:
		return nil, errors.New("found secrets: unsupported backend")
	}
	foundSecretMu.Lock()
	defer foundSecretMu.Unlock()
	if foundSecretReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("found secrets schema: %w", err)
			}
		}
		foundSecretReadyOn = dbInstance
	}
	return c, nil
}

// SecretFingerprint is the short, non-reversible identity of a login+secret
// pair (16 hex chars of SHA-256).
func SecretFingerprint(login, secret string) string {
	sum := sha256.Sum256([]byte(login + "\x00" + secret))
	return hex.EncodeToString(sum[:8])
}

const foundSecretCols = `id, kind, name, host, program, platform, location, login, secret, fingerprint, status, access, fid, note, source, agent, session, seen, first_seen, updated_at`

func scanFoundSecret(r rowScanner, s *FoundSecret) error {
	var seen int64
	if err := r.Scan(&s.ID, &s.Kind, &s.Name, &s.Host, &s.Program, &s.Platform, &s.Location, &s.Login, &s.Secret,
		&s.Fingerprint, &s.Status, &s.Access, &s.FindingID, &s.Note, &s.Source, &s.Agent, &s.Session,
		&seen, &s.FirstSeen, &s.UpdatedAt); err != nil {
		return err
	}
	s.Seen = int(seen)
	return nil
}

// ErrFoundSecretNotFound is returned for unknown ids.
var ErrFoundSecretNotFound = errors.New("found secret not found")

// GetFoundSecret returns one row, value included.
func GetFoundSecret(id int64) (*FoundSecret, error) {
	c, err := foundSecretDB()
	if err != nil {
		return nil, err
	}
	var out *FoundSecret
	err = c.query(`SELECT `+foundSecretCols+` FROM found_secrets WHERE id = ?`, func(r rowScanner) error {
		var s FoundSecret
		if err := scanFoundSecret(r, &s); err != nil {
			return err
		}
		out = &s
		return nil
	}, id)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, ErrFoundSecretNotFound
	}
	return out, nil
}

// Longer texts are cut to this many characters.
const (
	FoundSecretNameMax     = 200
	FoundSecretLocationMax = 2000
	FoundSecretAccessMax   = 2000
	FoundSecretNoteMax     = 4000
)

// AddFoundSecret stores a discovered credential and returns its id plus
// whether it was new. The same value on the same host (same kind) is one row:
// reporting it again counts a sighting and fills fields that were empty, but
// never downgrades what a verification already established (status, access).
func AddFoundSecret(in FoundSecret) (int64, bool, error) {
	in.Secret = strings.TrimSpace(in.Secret)
	in.Login = strings.TrimSpace(in.Login)
	if in.Secret == "" {
		return 0, false, errors.New("secret is required (the value that was found)")
	}
	if len(in.Secret) > 16000 {
		return 0, false, errors.New("secret is longer than 16000 bytes — store the file's location, not the file")
	}
	in.Kind = normalizeFoundSecretKind(in.Kind)
	in.Host = HostOf(in.Host)
	in.Name = truncateRunes(strings.TrimSpace(in.Name), FoundSecretNameMax)
	if in.Name == "" {
		return 0, false, errors.New("name is required (what the secret is, e.g. \"Stripe live key in main.js\")")
	}
	in.Location = truncateRunes(strings.TrimSpace(in.Location), FoundSecretLocationMax)
	in.Login = truncateRunes(in.Login, 500)
	in.Access = truncateRunes(strings.TrimSpace(in.Access), FoundSecretAccessMax)
	in.Note = truncateRunes(strings.TrimSpace(in.Note), FoundSecretNoteMax)
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if in.Status == "" {
		in.Status = SecretUnverified
	}
	if !validFoundSecretStatus(in.Status) {
		return 0, false, fmt.Errorf("status %q is not one of %s", in.Status, strings.Join(FoundSecretStatuses, "/"))
	}
	in.Fingerprint = SecretFingerprint(in.Login, in.Secret)
	c, err := foundSecretDB()
	if err != nil {
		return 0, false, err
	}
	now := time.Now().UTC().Unix()
	find := func() (*FoundSecret, error) {
		var cur *FoundSecret
		err := c.query(`SELECT `+foundSecretCols+` FROM found_secrets WHERE host = ? AND kind = ? AND fingerprint = ?`,
			func(r rowScanner) error {
				var s FoundSecret
				if err := scanFoundSecret(r, &s); err != nil {
					return err
				}
				cur = &s
				return nil
			}, in.Host, in.Kind, in.Fingerprint)
		return cur, err
	}
	cur, err := find()
	if err != nil {
		return 0, false, err
	}
	if cur == nil {
		var id int64
		err = c.query(`INSERT INTO found_secrets (kind, name, host, program, platform, location, login, secret, fingerprint, status, access, fid, note, source, agent, session, seen, first_seen, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?) RETURNING id`,
			func(r rowScanner) error { return r.Scan(&id) },
			in.Kind, in.Name, in.Host, in.Program, in.Platform, in.Location, in.Login, in.Secret, in.Fingerprint,
			in.Status, in.Access, in.FindingID, in.Note, in.Source, in.Agent, in.Session, now, now)
		if err == nil {
			return id, true, nil
		}
		if cur, _ = find(); cur == nil {
			return 0, false, err
		}
	}
	// Seen again: fill what was empty, keep what was established.
	keep := func(old, new string) string {
		if old != "" {
			return old
		}
		return new
	}
	status := cur.Status
	if status == SecretUnverified {
		status = in.Status
	}
	fid := cur.FindingID
	if fid == 0 {
		fid = in.FindingID
	}
	err = c.exec(`UPDATE found_secrets SET location = ?, program = ?, platform = ?, status = ?, access = ?, fid = ?, note = ?,
		seen = seen + 1, updated_at = ? WHERE id = ?`,
		keep(cur.Location, in.Location), keep(cur.Program, in.Program), keep(cur.Platform, in.Platform), status,
		keep(cur.Access, in.Access), fid, keep(cur.Note, in.Note), now, cur.ID)
	return cur.ID, false, err
}

// FoundSecretOnHost is the row with this value on this host, whatever kind and
// login it was stored with, or nil.
func FoundSecretOnHost(host, secret string) (same *FoundSecret, err error) {
	c, err := foundSecretDB()
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT `+foundSecretCols+` FROM found_secrets WHERE host = ? ORDER BY id DESC`, func(r rowScanner) error {
		var s FoundSecret
		if err := scanFoundSecret(r, &s); err != nil {
			return err
		}
		if s.Secret == strings.TrimSpace(secret) {
			same = &s // the oldest one, read last
		}
		return nil
	}, HostOf(host))
	return same, err
}

// FoundSecretOpens reports whether this value is already known to open
// something, on whatever host it was found.
func FoundSecretOpens(secret string) (known bool, err error) {
	c, err := foundSecretDB()
	if err != nil {
		return false, err
	}
	err = c.query(`SELECT COUNT(*) FROM found_secrets WHERE secret = ? AND status IN (?, ?)`, func(r rowScanner) error {
		n := 0
		err := r.Scan(&n)
		known = n > 0
		return err
	}, strings.TrimSpace(secret), SecretValid, SecretReported)
	return known, err
}

// FoundSecretEdit is a partial update; nil fields are left alone.
type FoundSecretEdit struct {
	Name      *string
	Status    *string
	Access    *string
	Note      *string
	Location  *string
	FindingID *int64
}

// UpdateFoundSecret applies an edit — normally the outcome of verifying the
// secret (status + what it reaches) or linking it to its finding.
func UpdateFoundSecret(id int64, e FoundSecretEdit) error {
	var sets []string
	var args []any
	set := func(col string, v any) { sets = append(sets, col+" = ?"); args = append(args, v) }
	if e.Name != nil {
		n := truncateRunes(strings.TrimSpace(*e.Name), FoundSecretNameMax)
		if n == "" {
			return errors.New("name cannot be empty")
		}
		set("name", n)
	}
	if e.Status != nil {
		s := strings.ToLower(strings.TrimSpace(*e.Status))
		if !validFoundSecretStatus(s) {
			return fmt.Errorf("status %q is not one of %s", *e.Status, strings.Join(FoundSecretStatuses, "/"))
		}
		set("status", s)
	}
	if e.Access != nil {
		set("access", truncateRunes(strings.TrimSpace(*e.Access), FoundSecretAccessMax))
	}
	if e.Note != nil {
		set("note", truncateRunes(strings.TrimSpace(*e.Note), FoundSecretNoteMax))
	}
	if e.Location != nil {
		set("location", truncateRunes(strings.TrimSpace(*e.Location), FoundSecretLocationMax))
	}
	if e.FindingID != nil {
		if *e.FindingID < 0 {
			return errors.New("finding_id cannot be negative")
		}
		set("fid", *e.FindingID)
	}
	if len(sets) == 0 {
		return errors.New("nothing to change")
	}
	if _, err := GetFoundSecret(id); err != nil {
		return err
	}
	c, err := foundSecretDB()
	if err != nil {
		return err
	}
	set("updated_at", time.Now().UTC().Unix())
	args = append(args, id)
	return c.exec(`UPDATE found_secrets SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...)
}

// DeleteFoundSecret removes one row by id.
func DeleteFoundSecret(id int64) error {
	if _, err := GetFoundSecret(id); err != nil {
		return err
	}
	c, err := foundSecretDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM found_secrets WHERE id = ?`, id)
}

// FoundSecretFilter narrows ListFoundSecrets.
type FoundSecretFilter struct {
	ID      int64
	Target  string // one domain and everything under it
	Program string
	Status  string
	Kind    string
	// Search holds words that must all appear in what is stored about the
	// secret. The value and its login are never searched.
	Search string
	Useful bool // what opens something first, then the untried, not the most recent
	Limit  int
	Offset int
}

// foundSecretUseful puts first what a person can act on.
const foundSecretUseful = `CASE status WHEN 'valid' THEN 0 WHEN 'unverified' THEN 1 WHEN 'reported' THEN 2 WHEN 'revoked' THEN 3 ELSE 4 END, first_seen DESC, id DESC`

// foundSecretText is what a search reads.
const foundSecretText = `LOWER(name || ' ' || host || ' ' || program || ' ' || location || ' ' || access || ' ' || note || ' ' || agent || ' ' || session)`

func (f FoundSecretFilter) where() (string, []any, error) {
	where := []string{"1=1"}
	var args []any
	add := func(clause string, a ...any) { where = append(where, clause); args = append(args, a...) }
	if f.ID > 0 {
		add("id = ?", f.ID)
	}
	if t := NormalizeTarget(f.Target); t != "" {
		add("(host = ? OR host LIKE ? ESCAPE '!')", t, "%."+likeEscape(t))
	}
	if p := strings.ToLower(strings.TrimSpace(f.Program)); p != "" {
		add("LOWER(program) = ?", p)
	}
	if s := strings.ToLower(strings.TrimSpace(f.Status)); s != "" {
		if !validFoundSecretStatus(s) {
			return "", nil, fmt.Errorf("status %q is not one of %s", f.Status, strings.Join(FoundSecretStatuses, "/"))
		}
		add("status = ?", s)
	}
	if k := strings.TrimSpace(f.Kind); k != "" {
		add("kind = ?", normalizeFoundSecretKind(k))
	}
	for _, w := range strings.Fields(strings.ToLower(truncateRunes(f.Search, 200))) {
		add(foundSecretText+" LIKE ? ESCAPE '!'", "%"+likeEscape(w)+"%")
	}
	return strings.Join(where, " AND "), args, nil
}

// ListFoundSecrets returns matching rows (most recent first) and the total.
// Rows carry their values: callers that list to a client must redact.
func ListFoundSecrets(f FoundSecretFilter) ([]*FoundSecret, int, error) {
	c, err := foundSecretDB()
	if err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	wsql, args, err := f.where()
	if err != nil {
		return nil, 0, err
	}
	total := 0
	if err := c.query(`SELECT COUNT(*) FROM found_secrets WHERE `+wsql, func(r rowScanner) error {
		return r.Scan(&total)
	}, args...); err != nil {
		return nil, 0, err
	}
	order := "updated_at DESC, id DESC"
	if f.Useful {
		order = foundSecretUseful
	}
	var out []*FoundSecret
	err = c.query(`SELECT `+foundSecretCols+` FROM found_secrets WHERE `+wsql+` ORDER BY `+order+` LIMIT ? OFFSET ?`,
		func(r rowScanner) error {
			var s FoundSecret
			if err := scanFoundSecret(r, &s); err != nil {
				return err
			}
			out = append(out, &s)
			return nil
		}, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// CountFoundSecrets returns how many rows match per status, whatever status f asks for.
func CountFoundSecrets(f FoundSecretFilter) (map[string]int, error) {
	c, err := foundSecretDB()
	if err != nil {
		return nil, err
	}
	f.Status = ""
	wsql, args, err := f.where()
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	err = c.query(`SELECT status, COUNT(*) FROM found_secrets WHERE `+wsql+` GROUP BY status`, func(r rowScanner) error {
		var status string
		n := 0
		err := r.Scan(&status, &n)
		out[status] = n
		return err
	}, args...)
	return out, err
}

// FoundSecretPrograms returns the programs that have a row, by name.
func FoundSecretPrograms() ([]string, error) {
	c, err := foundSecretDB()
	if err != nil {
		return nil, err
	}
	out := []string{}
	err = c.query(`SELECT MIN(program) FROM found_secrets WHERE program <> '' GROUP BY LOWER(program) ORDER BY LOWER(program)`, func(r rowScanner) error {
		p := ""
		err := r.Scan(&p)
		out = append(out, p)
		return err
	})
	return out, err
}
