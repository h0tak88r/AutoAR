package db

// Bug-bounty program test credentials: the per-program credential pools a
// platform offers hunters, and the sets this operator's accounts have claimed.
// One row per (platform, program, account, pool) — "every account claims its
// own set" — so a hunter sees which of their accounts holds creds where, and a
// daily sweep can retry claiming pools that were empty or have since refilled.
//
// Secrets (login/password) are stored like platform account tokens already are:
// plaintext in the DB (AutoAR has no at-rest crypto layer), never returned by
// the list API, revealed only through the explicit per-row reveal endpoint.
// raw_json keeps the full upstream payload so the operator sees ground truth
// even when the best-effort per-platform parser misses a field.

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// Credential row statuses.
const (
	CredStatusAvailable = "available"  // pool has stock, not yet claimed by this account
	CredStatusClaimed   = "claimed"    // this account holds a set
	CredStatusPoolEmpty = "pool_empty" // pool exists but is exhausted — retry later
	CredStatusBlocked   = "blocked"    // visible but not claimable (KYC / not accepted / low signal)
	CredStatusError     = "error"      // last probe/claim failed (see last_error)
)

// ProgramCredential is one (program, account, pool) credential record.
type ProgramCredential struct {
	ID            int64  `json:"id"`
	Platform      string `json:"platform"`
	ProgramSlug   string `json:"program_slug"`
	ProgramTitle  string `json:"program_title"`
	AccountID     int64  `json:"account_id"`
	AccountLabel  string `json:"account_label"`
	PoolID        string `json:"pool_id"`
	PoolName      string `json:"pool_name"`
	Status        string `json:"status"`
	Login         string `json:"login,omitempty"`  // redacted by the list API; reveal-only
	Secret        string `json:"secret,omitempty"` // redacted by the list API; reveal-only
	RawJSON       string `json:"-"`                // full upstream payload; reveal-only
	LastError     string `json:"last_error,omitempty"`
	ClaimedAt     int64  `json:"claimed_at,omitempty"`
	LastAttemptAt int64  `json:"last_attempt_at,omitempty"`
	RevokedAt     int64  `json:"revoked_at,omitempty"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

// CredentialWatch is the per-program auto-claim opt-in toggle.
type CredentialWatch struct {
	Platform    string `json:"platform"`
	ProgramSlug string `json:"program_slug"`
	AutoClaim   bool   `json:"auto_claim"`
	CreatedAt   int64  `json:"created_at"`
}

var progCredSchemaPG = []string{
	`CREATE TABLE IF NOT EXISTS program_credentials (
		id BIGSERIAL PRIMARY KEY,
		platform TEXT NOT NULL DEFAULT '',
		program_slug TEXT NOT NULL DEFAULT '',
		program_title TEXT NOT NULL DEFAULT '',
		account_id BIGINT NOT NULL DEFAULT 0,
		account_label TEXT NOT NULL DEFAULT '',
		pool_id TEXT NOT NULL DEFAULT '',
		pool_name TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT '',
		login TEXT NOT NULL DEFAULT '',
		secret TEXT NOT NULL DEFAULT '',
		raw_json TEXT NOT NULL DEFAULT '',
		last_error TEXT NOT NULL DEFAULT '',
		claimed_at BIGINT NOT NULL DEFAULT 0,
		last_attempt_at BIGINT NOT NULL DEFAULT 0,
		revoked_at BIGINT NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_prog_creds_key ON program_credentials(platform, program_slug, account_id, pool_id)`,
	`CREATE TABLE IF NOT EXISTS credential_watch (
		platform TEXT NOT NULL DEFAULT '',
		program_slug TEXT NOT NULL DEFAULT '',
		auto_claim INTEGER NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (platform, program_slug)
	)`,
	`CREATE TABLE IF NOT EXISTS h1_web_sessions (
		account_id BIGINT PRIMARY KEY,
		session_cookie TEXT NOT NULL DEFAULT '',
		csrf_token TEXT NOT NULL DEFAULT '',
		cred_email TEXT NOT NULL DEFAULT '',
		username TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT '',
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
}

// SQLite: INTEGER PRIMARY KEY AUTOINCREMENT; auto_claim stored 0/1 on both
// backends so there's no bool/int scan mismatch between PG and modernc SQLite.
var progCredSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS program_credentials (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		platform TEXT NOT NULL DEFAULT '',
		program_slug TEXT NOT NULL DEFAULT '',
		program_title TEXT NOT NULL DEFAULT '',
		account_id BIGINT NOT NULL DEFAULT 0,
		account_label TEXT NOT NULL DEFAULT '',
		pool_id TEXT NOT NULL DEFAULT '',
		pool_name TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT '',
		login TEXT NOT NULL DEFAULT '',
		secret TEXT NOT NULL DEFAULT '',
		raw_json TEXT NOT NULL DEFAULT '',
		last_error TEXT NOT NULL DEFAULT '',
		claimed_at BIGINT NOT NULL DEFAULT 0,
		last_attempt_at BIGINT NOT NULL DEFAULT 0,
		revoked_at BIGINT NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_prog_creds_key ON program_credentials(platform, program_slug, account_id, pool_id)`,
	`CREATE TABLE IF NOT EXISTS credential_watch (
		platform TEXT NOT NULL DEFAULT '',
		program_slug TEXT NOT NULL DEFAULT '',
		auto_claim INTEGER NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (platform, program_slug)
	)`,
	`CREATE TABLE IF NOT EXISTS h1_web_sessions (
		account_id INTEGER PRIMARY KEY,
		session_cookie TEXT NOT NULL DEFAULT '',
		csrf_token TEXT NOT NULL DEFAULT '',
		cred_email TEXT NOT NULL DEFAULT '',
		username TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT '',
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
}

var (
	progCredMu      sync.Mutex
	progCredReadyOn DB
)

func progCredDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	schema := progCredSchemaPG
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, schema = sqliteTriage{s: d}, progCredSchemaSQLite
	default:
		return nil, errors.New("program credentials: unsupported backend")
	}
	progCredMu.Lock()
	defer progCredMu.Unlock()
	if progCredReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("program credentials schema: %w", err)
			}
		}
		progCredReadyOn = dbInstance
	}
	return c, nil
}

const progCredCols = `id, platform, program_slug, program_title, account_id, account_label, pool_id, pool_name, status, login, secret, raw_json, last_error, claimed_at, last_attempt_at, revoked_at, created_at, updated_at`

func scanProgCred(r rowScanner, pc *ProgramCredential) error {
	return r.Scan(&pc.ID, &pc.Platform, &pc.ProgramSlug, &pc.ProgramTitle, &pc.AccountID, &pc.AccountLabel,
		&pc.PoolID, &pc.PoolName, &pc.Status, &pc.Login, &pc.Secret, &pc.RawJSON, &pc.LastError,
		&pc.ClaimedAt, &pc.LastAttemptAt, &pc.RevokedAt, &pc.CreatedAt, &pc.UpdatedAt)
}

// UpsertProgramCredential inserts or updates the row keyed by
// (platform, program_slug, account_id, pool_id) and returns its id.
func UpsertProgramCredential(pc ProgramCredential) (int64, error) {
	if pc.Platform == "" || pc.ProgramSlug == "" {
		return 0, errors.New("program credential: platform and program_slug required")
	}
	c, err := progCredDB()
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC().Unix()
	pc.UpdatedAt = now
	var id int64
	var existingTitle string
	_ = c.query(`SELECT id, program_title FROM program_credentials WHERE platform=? AND program_slug=? AND account_id=? AND pool_id=?`,
		func(r rowScanner) error { return r.Scan(&id, &existingTitle) },
		pc.Platform, pc.ProgramSlug, pc.AccountID, pc.PoolID)
	// A title-less refresh (the daily sweep only knows slugs) must not wipe a
	// title an earlier full scan recorded.
	if pc.ProgramTitle == "" && existingTitle != "" {
		pc.ProgramTitle = existingTitle
	}
	if id > 0 {
		err = c.exec(`UPDATE program_credentials SET program_title=?, account_label=?, pool_name=?, status=?, login=?, secret=?, raw_json=?, last_error=?, claimed_at=?, last_attempt_at=?, revoked_at=?, updated_at=? WHERE id=?`,
			pc.ProgramTitle, pc.AccountLabel, pc.PoolName, pc.Status, pc.Login, pc.Secret, pc.RawJSON, pc.LastError,
			pc.ClaimedAt, pc.LastAttemptAt, pc.RevokedAt, pc.UpdatedAt, id)
		return id, err
	}
	pc.CreatedAt = now
	err = c.query(`INSERT INTO program_credentials (platform, program_slug, program_title, account_id, account_label, pool_id, pool_name, status, login, secret, raw_json, last_error, claimed_at, last_attempt_at, revoked_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		func(r rowScanner) error { return r.Scan(&id) },
		pc.Platform, pc.ProgramSlug, pc.ProgramTitle, pc.AccountID, pc.AccountLabel, pc.PoolID, pc.PoolName, pc.Status,
		pc.Login, pc.Secret, pc.RawJSON, pc.LastError, pc.ClaimedAt, pc.LastAttemptAt, pc.RevokedAt, pc.CreatedAt, pc.UpdatedAt)
	return id, err
}

// ListProgramCredentials returns rows for a platform ("" = all).
func ListProgramCredentials(platform string) ([]ProgramCredential, error) {
	c, err := progCredDB()
	if err != nil {
		return nil, err
	}
	q := `SELECT ` + progCredCols + ` FROM program_credentials`
	var args []any
	if platform != "" {
		q += ` WHERE platform=?`
		args = append(args, platform)
	}
	q += ` ORDER BY program_slug ASC, account_label ASC, pool_id ASC`
	var out []ProgramCredential
	err = c.query(q, func(r rowScanner) error {
		var pc ProgramCredential
		if err := scanProgCred(r, &pc); err != nil {
			return err
		}
		out = append(out, pc)
		return nil
	}, args...)
	return out, err
}

// GetProgramCredential returns one row by id.
func GetProgramCredential(id int64) (*ProgramCredential, error) {
	c, err := progCredDB()
	if err != nil {
		return nil, err
	}
	var pc *ProgramCredential
	err = c.query(`SELECT `+progCredCols+` FROM program_credentials WHERE id=?`,
		func(r rowScanner) error {
			var v ProgramCredential
			if err := scanProgCred(r, &v); err != nil {
				return err
			}
			pc = &v
			return nil
		}, id)
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, errors.New("credential not found")
	}
	return pc, nil
}

// DeleteProgramCredential removes one row by id.
func DeleteProgramCredential(id int64) error {
	c, err := progCredDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM program_credentials WHERE id=?`, id)
}

// SetCredentialWatch upserts the auto-claim opt-in for a program.
func SetCredentialWatch(platform, slug string, auto bool) error {
	if platform == "" || slug == "" {
		return errors.New("credential watch: platform and program_slug required")
	}
	c, err := progCredDB()
	if err != nil {
		return err
	}
	ai := 0
	if auto {
		ai = 1
	}
	var exists int
	_ = c.query(`SELECT 1 FROM credential_watch WHERE platform=? AND program_slug=?`,
		func(r rowScanner) error { return r.Scan(&exists) }, platform, slug)
	if exists == 1 {
		return c.exec(`UPDATE credential_watch SET auto_claim=? WHERE platform=? AND program_slug=?`, ai, platform, slug)
	}
	return c.exec(`INSERT INTO credential_watch (platform, program_slug, auto_claim, created_at) VALUES (?,?,?,?)`,
		platform, slug, ai, time.Now().UTC().Unix())
}

// ListCredentialWatches returns every watch toggle.
func ListCredentialWatches() ([]CredentialWatch, error) {
	c, err := progCredDB()
	if err != nil {
		return nil, err
	}
	var out []CredentialWatch
	err = c.query(`SELECT platform, program_slug, auto_claim, created_at FROM credential_watch ORDER BY platform, program_slug`,
		func(r rowScanner) error {
			var w CredentialWatch
			var ai int
			if err := r.Scan(&w.Platform, &w.ProgramSlug, &ai, &w.CreatedAt); err != nil {
				return err
			}
			w.AutoClaim = ai != 0
			out = append(out, w)
			return nil
		})
	return out, err
}

// ListAutoClaimPrograms returns only the programs opted in to auto-claim.
func ListAutoClaimPrograms() ([]CredentialWatch, error) {
	all, err := ListCredentialWatches()
	if err != nil {
		return nil, err
	}
	var out []CredentialWatch
	for _, w := range all {
		if w.AutoClaim {
			out = append(out, w)
		}
	}
	return out, nil
}
