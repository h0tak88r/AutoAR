package db

// Browsers linked to hunts: the operator's own Chrome sends a hunt the sign-in of a site
// and the traffic of a tab. Here are the codes that link one, the links, and what each has
// sent, sealed. Codes and tokens are kept as hashes. Whatever ends a link deletes its row,
// and the sign-ins go with it.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	BrowserLinksMax     = 5  // of one hunt
	BrowserLinkSitesMax = 25 // of one link
	// BrowserLinkCodeFor is how long a code can be used, BrowserLinkIdle how long a link
	// lives without use.
	BrowserLinkCodeFor = 10 * time.Minute
	BrowserLinkIdle    = 7 * 24 * time.Hour
	// BrowserPlanFor is how long a browser waits for a hunt that is not started.
	BrowserPlanFor = 24 * time.Hour

	browserCodeLetters = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // without I, L, O, 0 and 1, which look alike
	browserCodeLen     = 8
	browserTokenHead   = "abl_"
)

var (
	ErrBrowserLinksFull     = errors.New("this AutoAi run has all its linked browsers")
	ErrBrowserLinkSitesFull = errors.New("this link has all its sites")
	// ErrBrowserLinkGone means a code or a link that is not there, or not any more.
	ErrBrowserLinkGone = errors.New("no such browser link")
)

// BrowserHunt is the hunt of a code or a link. The engine's numbers start again with a new
// database, so the time the hunt was made at is part of it. A number below zero is one of
// our own, for a hunt that somebody is about to start (BrowserPlan).
type BrowserHunt struct {
	Task    int64
	Created int64 // unix seconds
}

// Planned reports whether the hunt is not started yet.
func (h BrowserHunt) Planned() bool { return h.Task < 0 }

// BrowserPlan is a hunt that somebody is about to start: in the New hunt form a person links
// a browser before there is a hunt. A person has one for each program.
type BrowserPlan struct {
	By       string
	Platform string
	Handle   string
}

// BrowserLink is one linked browser profile.
type BrowserLink struct {
	ID       string
	Hunt     BrowserHunt
	Name     string // what the operator calls it: "attacker", "victim"
	Browser  string
	LinkedBy string // who made the code
	LinkedAt time.Time
	LastSeen time.Time
	Sites    []BrowserLinkSite // the last one sent comes first
}

// ExpiresAt is when the link ends if it is not used again.
func (l BrowserLink) ExpiresAt() time.Time { return l.LastSeen.Add(BrowserLinkIdle) }

// BrowserLinkSite is the sign-in of one site. Only Sealed holds values.
type BrowserLinkSite struct {
	Host          string
	Sealed        string
	Cookies       int
	Authorization bool
	UpdatedAt     time.Time
}

var browserLinkSchema = []string{
	`CREATE TABLE IF NOT EXISTS browser_link_codes (
		task_id BIGINT PRIMARY KEY, -- a new code replaces the unused one
		hunt_created BIGINT NOT NULL,
		code_hash TEXT NOT NULL UNIQUE,
		made_by TEXT NOT NULL,
		expires_at BIGINT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS browser_links (
		id TEXT PRIMARY KEY,
		token_hash TEXT NOT NULL UNIQUE,
		task_id BIGINT NOT NULL,
		hunt_created BIGINT NOT NULL,
		name TEXT NOT NULL,
		browser TEXT NOT NULL,
		linked_by TEXT NOT NULL,
		linked_at BIGINT NOT NULL,
		last_seen BIGINT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS browser_link_sites (
		link TEXT NOT NULL REFERENCES browser_links(id) ON DELETE CASCADE,
		host TEXT NOT NULL,
		sealed TEXT NOT NULL,
		cookies INTEGER NOT NULL,
		has_authorization BOOLEAN NOT NULL,
		hinted BOOLEAN NOT NULL DEFAULT FALSE, -- the hunt was told of it
		updated_at BIGINT NOT NULL,
		PRIMARY KEY (link, host)
	)`,
	`CREATE TABLE IF NOT EXISTS browser_link_plans (
		id BIGSERIAL PRIMARY KEY, -- its links and codes have the task -id
		made_by TEXT NOT NULL,
		platform TEXT NOT NULL,
		handle TEXT NOT NULL,
		made_at BIGINT NOT NULL,
		used_at BIGINT NOT NULL,
		UNIQUE (made_by, platform, handle)
	)`,
}

var (
	browserLinkReady lazyTables
	browserLinkMu    sync.Mutex // the limits count rows, then one is written
)

func browserLinkDB() (*PostgresDB, error) {
	c, err := browserLinkReady.open("browser links", browserLinkSchema)
	if err != nil {
		return nil, err
	}
	return c.(pgTriage).p, nil
}

func browserLinkHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// browserCode is a code as somebody types it, the way it is hashed.
func browserCode(typed string) string {
	return strings.NewReplacer("-", "", " ", "").Replace(strings.ToUpper(typed))
}

// NewBrowserLinkCode makes the code that links one browser to the hunt, and voids the one
// before. by is who asked for it.
func NewBrowserLinkCode(h BrowserHunt, by string, now time.Time) (code string, expires time.Time, err error) {
	p, err := browserLinkDB()
	if err != nil {
		return "", expires, err
	}
	b := make([]byte, browserCodeLen)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(browserCodeLetters))))
		if err != nil {
			return "", expires, err
		}
		b[i] = browserCodeLetters[n.Int64()]
	}
	expires = now.Add(BrowserLinkCodeFor)
	_, err = p.pool.Exec(p.ctx, `INSERT INTO browser_link_codes (task_id, hunt_created, code_hash, made_by, expires_at) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (task_id) DO UPDATE SET hunt_created = EXCLUDED.hunt_created, code_hash = EXCLUDED.code_hash,
			made_by = EXCLUDED.made_by, expires_at = EXCLUDED.expires_at`,
		h.Task, h.Created, browserLinkHash(string(b)), by, expires.Unix())
	if err != nil {
		return "", expires, err
	}
	return string(b[:browserCodeLen/2]) + "-" + string(b[browserCodeLen/2:]), expires, nil
}

// BrowserLinkCodeHunt is the hunt a code is for, without using it up.
func BrowserLinkCodeHunt(code string, now time.Time) (h BrowserHunt, ok bool, err error) {
	p, err := browserLinkDB()
	if err != nil {
		return h, false, err
	}
	err = p.pool.QueryRow(p.ctx, `SELECT task_id, hunt_created FROM browser_link_codes WHERE code_hash = $1 AND expires_at > $2`,
		browserLinkHash(browserCode(code)), now.Unix()).Scan(&h.Task, &h.Created)
	if errors.Is(err, pgx.ErrNoRows) {
		return h, false, nil
	}
	return h, err == nil, err
}

// ClaimBrowserLink uses a code up and links a browser. The token is only ever here in clear.
func ClaimBrowserLink(code, name, browser string, now time.Time) (token string, l BrowserLink, err error) {
	p, err := browserLinkDB()
	if err != nil {
		return "", l, err
	}
	browserLinkMu.Lock()
	defer browserLinkMu.Unlock()
	token = browserTokenHead + rand.Text()
	l = BrowserLink{ID: rand.Text(), Name: name, Browser: browser, LinkedAt: now, LastSeen: now}
	err = pgx.BeginFunc(p.ctx, p.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(p.ctx, `DELETE FROM browser_link_codes WHERE code_hash = $1 AND expires_at > $2 RETURNING task_id, hunt_created, made_by`,
			browserLinkHash(browserCode(code)), now.Unix()).Scan(&l.Hunt.Task, &l.Hunt.Created, &l.LinkedBy)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrBrowserLinkGone
		}
		if err != nil {
			return err
		}
		has := 0
		if err := tx.QueryRow(p.ctx, `SELECT COUNT(*) FROM browser_links WHERE task_id = $1 AND hunt_created = $2 AND last_seen > $3`,
			l.Hunt.Task, l.Hunt.Created, now.Add(-BrowserLinkIdle).Unix()).Scan(&has); err != nil {
			return err
		}
		if has >= BrowserLinksMax {
			return ErrBrowserLinksFull // rolls back: the code still works once one is removed
		}
		_, err = tx.Exec(p.ctx, `INSERT INTO browser_links (id, token_hash, task_id, hunt_created, name, browser, linked_by, linked_at, last_seen)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8)`, l.ID, browserLinkHash(token), l.Hunt.Task, l.Hunt.Created, l.Name, l.Browser, l.LinkedBy, now.Unix())
		return err
	})
	if err != nil {
		return "", BrowserLink{}, err
	}
	return token, l, nil
}

const browserLinkColumns = `id, task_id, hunt_created, name, browser, linked_by, linked_at, last_seen`

func scanBrowserLink(r rowScanner) (l BrowserLink, err error) {
	var linked, seen int64
	err = r.Scan(&l.ID, &l.Hunt.Task, &l.Hunt.Created, &l.Name, &l.Browser, &l.LinkedBy, &linked, &seen)
	l.LinkedAt, l.LastSeen = time.Unix(linked, 0), time.Unix(seen, 0)
	return l, err
}

// UseBrowserLink returns the link of a token and notes that it was used. ok is false for
// any other text and for a link that has ended.
func UseBrowserLink(token string, now time.Time) (l BrowserLink, ok bool, err error) {
	if !strings.HasPrefix(token, browserTokenHead) {
		return l, false, nil
	}
	p, err := browserLinkDB()
	if err != nil {
		return l, false, err
	}
	l, err = scanBrowserLink(p.pool.QueryRow(p.ctx, `UPDATE browser_links SET last_seen = GREATEST(last_seen, $1) WHERE token_hash = $2 AND last_seen > $3 RETURNING `+browserLinkColumns,
		now.Unix(), browserLinkHash(token), now.Add(-BrowserLinkIdle).Unix()))
	if errors.Is(err, pgx.ErrNoRows) {
		return l, false, nil
	}
	return l, err == nil, err
}

// GetBrowserLink returns a link by its id, without its sites.
func GetBrowserLink(id string) (l BrowserLink, ok bool, err error) {
	p, err := browserLinkDB()
	if err != nil {
		return l, false, err
	}
	l, err = scanBrowserLink(p.pool.QueryRow(p.ctx, `SELECT `+browserLinkColumns+` FROM browser_links WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return l, false, nil
	}
	return l, err == nil, err
}

// BrowserLinksOf returns the linked browsers of a hunt with their sites, the oldest first.
func BrowserLinksOf(h BrowserHunt, now time.Time) ([]BrowserLink, error) {
	return browserLinks(`WHERE task_id = $1 AND hunt_created = $2 AND last_seen > $3`, h.Task, h.Created, now.Add(-BrowserLinkIdle).Unix())
}

// BrowserLinks returns every linked browser with its sites.
func BrowserLinks() ([]BrowserLink, error) { return browserLinks("") }

func browserLinks(where string, args ...any) ([]BrowserLink, error) {
	p, err := browserLinkDB()
	if err != nil {
		return nil, err
	}
	rows, err := p.pool.Query(p.ctx, `SELECT `+browserLinkColumns+` FROM browser_links `+where+` ORDER BY linked_at, id`, args...)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (BrowserLink, error) { return scanBrowserLink(r) })
	if err != nil || len(list) == 0 {
		return nil, err
	}
	at, ids := map[string]int{}, make([]string, len(list))
	for i, l := range list {
		at[l.ID], ids[i] = i, l.ID
	}
	sites, err := p.pool.Query(p.ctx, `SELECT link, host, sealed, cookies, has_authorization, updated_at FROM browser_link_sites WHERE link = ANY($1) ORDER BY updated_at DESC, host`, ids)
	if err != nil {
		return nil, err
	}
	defer sites.Close()
	for sites.Next() {
		var link string
		var s BrowserLinkSite
		var updated int64
		if err := sites.Scan(&link, &s.Host, &s.Sealed, &s.Cookies, &s.Authorization, &updated); err != nil {
			return nil, err
		}
		s.UpdatedAt = time.Unix(updated, 0)
		list[at[link]].Sites = append(list[at[link]].Sites, s)
	}
	return list, sites.Err()
}

// SaveBrowserLinkSite stores the sign-in of a site in the place of the one before.
func SaveBrowserLinkSite(link string, s BrowserLinkSite) error {
	p, err := browserLinkDB()
	if err != nil {
		return err
	}
	browserLinkMu.Lock()
	defer browserLinkMu.Unlock()
	others := 0
	if err := p.pool.QueryRow(p.ctx, `SELECT COUNT(*) FROM browser_link_sites WHERE link = $1 AND host <> $2`, link, s.Host).Scan(&others); err != nil {
		return err
	}
	if others >= BrowserLinkSitesMax {
		return ErrBrowserLinkSitesFull
	}
	_, err = p.pool.Exec(p.ctx, `INSERT INTO browser_link_sites (link, host, sealed, cookies, has_authorization, updated_at) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (link, host) DO UPDATE SET sealed = EXCLUDED.sealed, cookies = EXCLUDED.cookies,
			has_authorization = EXCLUDED.has_authorization, updated_at = EXCLUDED.updated_at`,
		link, s.Host, s.Sealed, s.Cookies, s.Authorization, s.UpdatedAt.Unix())
	if e := (*pgconn.PgError)(nil); errors.As(err, &e) && e.Code == "23503" {
		return ErrBrowserLinkGone // disconnected while this was on its way
	}
	return err
}

// TakeBrowserLinkHint reports, once for each site of a link, that the hunt is still to be
// told of it. PutBackBrowserLinkHint is for when that did not work.
func TakeBrowserLinkHint(link, host string) (bool, error) {
	p, err := browserLinkDB()
	if err != nil {
		return false, err
	}
	tag, err := p.pool.Exec(p.ctx, `UPDATE browser_link_sites SET hinted = TRUE WHERE link = $1 AND host = $2 AND NOT hinted`, link, host)
	return tag.RowsAffected() > 0, err
}

func PutBackBrowserLinkHint(link, host string) error {
	return browserLinkExec(`UPDATE browser_link_sites SET hinted = FALSE WHERE link = $1 AND host = $2`, link, host)
}

// DropBrowserLinkSite wipes the sign-in of one site.
func DropBrowserLinkSite(link, host string) error {
	return browserLinkExec(`DELETE FROM browser_link_sites WHERE link = $1 AND host = $2`, link, host)
}

// DropBrowserLink ends a link and wipes what it sent.
func DropBrowserLink(id string) error {
	return browserLinkExec(`DELETE FROM browser_links WHERE id = $1`, id)
}

// EndBrowserLink is DropBrowserLink for a link whose hunt is over or gone. One that has gone
// on to another hunt stays.
func EndBrowserLink(l BrowserLink) error {
	return browserLinkExec(`DELETE FROM browser_links WHERE id = $1 AND task_id = $2 AND hunt_created = $3`, l.ID, l.Hunt.Task, l.Hunt.Created)
}

// DropIdleBrowserLinks ends the links nobody used for BrowserLinkIdle, old codes, and the
// hunts that nobody started with their links.
func DropIdleBrowserLinks(now time.Time) error {
	return errors.Join(browserLinkExec(`DELETE FROM browser_links WHERE last_seen <= $1`, now.Add(-BrowserLinkIdle).Unix()),
		browserLinkExec(`DELETE FROM browser_link_codes WHERE expires_at <= $1`, now.Unix()),
		browserLinkExec(`WITH old AS (DELETE FROM browser_link_plans WHERE used_at <= $1 RETURNING id)
			DELETE FROM browser_links WHERE task_id IN (SELECT -id FROM old)`, now.Add(-BrowserPlanFor).Unix()))
}

// ── Hunts that are not started ───────────────────────────────────────────────

// PlanBrowserHunt returns the plan for a code, a new one when there is none.
func PlanBrowserHunt(b BrowserPlan, now time.Time) (h BrowserHunt, err error) {
	p, err := browserLinkDB()
	if err != nil {
		return h, err
	}
	err = p.pool.QueryRow(p.ctx, `INSERT INTO browser_link_plans (made_by, platform, handle, made_at, used_at) VALUES ($1,$2,$3,$4,$4)
		ON CONFLICT (made_by, platform, handle) DO UPDATE SET used_at = EXCLUDED.used_at RETURNING -id, made_at`,
		b.By, b.Platform, b.Handle, now.Unix()).Scan(&h.Task, &h.Created)
	return h, err
}

// PlannedBrowserHunt returns the plan that is there. ok is false when there is none.
func PlannedBrowserHunt(b BrowserPlan) (h BrowserHunt, ok bool, err error) {
	p, err := browserLinkDB()
	if err != nil {
		return h, false, err
	}
	err = p.pool.QueryRow(p.ctx, `SELECT -id, made_at FROM browser_link_plans WHERE made_by = $1 AND platform = $2 AND handle = $3`,
		b.By, b.Platform, b.Handle).Scan(&h.Task, &h.Created)
	if errors.Is(err, pgx.ErrNoRows) {
		return h, false, nil
	}
	return h, err == nil, err
}

// GetBrowserPlan returns who is about to start the hunt, and on what.
func GetBrowserPlan(h BrowserHunt) (b BrowserPlan, ok bool, err error) {
	p, err := browserLinkDB()
	if err != nil {
		return b, false, err
	}
	err = p.pool.QueryRow(p.ctx, `SELECT made_by, platform, handle FROM browser_link_plans WHERE id = -($1::bigint) AND made_at = $2`,
		h.Task, h.Created).Scan(&b.By, &b.Platform, &b.Handle)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, false, nil
	}
	return b, err == nil, err
}

// StartBrowserHunt gives the links of a plan, and a code that is not used yet, to the hunt
// that was started from it. The plan is over then.
func StartBrowserHunt(plan, hunt BrowserHunt) error {
	p, err := browserLinkDB()
	if err != nil {
		return err
	}
	browserLinkMu.Lock()
	defer browserLinkMu.Unlock()
	return pgx.BeginFunc(p.ctx, p.pool, func(tx pgx.Tx) error {
		for _, q := range []string{
			`UPDATE browser_links SET task_id = $3, hunt_created = $4 WHERE task_id = $1 AND hunt_created = $2`,
			`UPDATE browser_link_codes SET task_id = $3, hunt_created = $4 WHERE task_id = $1 AND hunt_created = $2`,
		} {
			if _, err := tx.Exec(p.ctx, q, plan.Task, plan.Created, hunt.Task, hunt.Created); err != nil {
				return err
			}
		}
		_, err := tx.Exec(p.ctx, `DELETE FROM browser_link_plans WHERE id = -($1::bigint)`, plan.Task)
		return err
	})
}

func browserLinkExec(q string, args ...any) error {
	p, err := browserLinkDB()
	if err != nil {
		return err
	}
	if _, err = p.pool.Exec(p.ctx, q, args...); err != nil {
		return fmt.Errorf("browser links: %w", err)
	}
	return nil
}
