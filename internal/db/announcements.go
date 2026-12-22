package db

// Program announcements from the bug bounty platforms, as plain text, with a
// read mark per dashboard user. The announcements sync owns the rows.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Announcement is one program announcement.
type Announcement struct {
	ID            int64  `json:"id"`
	Platform      string `json:"platform"` // bc
	ExternalID    string `json:"-"`        // the platform's id
	ProgramHandle string `json:"program_handle,omitempty"`
	ProgramName   string `json:"program_name,omitempty"`
	Title         string `json:"title"`
	Body          string `json:"body"` // plain text
	Author        string `json:"author,omitempty"`
	URL           string `json:"url,omitempty"`
	PublishedAt   int64  `json:"published_at,omitempty"`
	FirstSeenAt   int64  `json:"first_seen_at"`
	Read          bool   `json:"read"`
	// Quiet stores a new row as history: no notification, and read for everyone.
	Quiet bool `json:"-"`
}

// AnnouncementCheck is when a program's announcements were last read.
type AnnouncementCheck struct {
	ProgramUpdated string // the program's own "last updated" at that time
	CheckedAt      int64
}

// AnnouncementFilter selects and pages ListAnnouncements.
type AnnouncementFilter struct {
	User     string
	Platform string
	Program  string // handle, or the name of a program without one
	Query    string
	Unread   bool
	Limit    int
	Offset   int
}

// AnnouncementProgram is a program that has announcements.
type AnnouncementProgram struct {
	Platform string `json:"platform"`
	Program  string `json:"program"` // the value AnnouncementFilter.Program takes
	Name     string `json:"name"`
	Count    int    `json:"count"`
}

var announcementTables = []string{
	`CREATE TABLE IF NOT EXISTS program_announcements (
		id %s,
		platform TEXT NOT NULL,
		external_id TEXT NOT NULL,
		alt_id TEXT NOT NULL DEFAULT '',
		program_handle TEXT NOT NULL DEFAULT '',
		program_name TEXT NOT NULL DEFAULT '',
		title TEXT NOT NULL DEFAULT '',
		body TEXT NOT NULL DEFAULT '',
		author TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL DEFAULT '',
		published_at BIGINT NOT NULL DEFAULT 0,
		first_seen_at BIGINT NOT NULL,
		announced INTEGER NOT NULL DEFAULT 0 -- 0 waits for its notification, 1 had it, 2 is history (Quiet)
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_program_announcements_ext ON program_announcements(platform, external_id)`,
	`CREATE INDEX IF NOT EXISTS idx_program_announcements_title ON program_announcements(platform, title)`,
	`CREATE TABLE IF NOT EXISTS program_announcement_reads (
		username TEXT NOT NULL,
		announcement_id BIGINT NOT NULL,
		read_at BIGINT NOT NULL,
		PRIMARY KEY (username, announcement_id)
	)`,
	`CREATE TABLE IF NOT EXISTS program_announcement_checks (
		platform TEXT NOT NULL,
		program_handle TEXT NOT NULL,
		program_updated TEXT NOT NULL DEFAULT '',
		checked_at BIGINT NOT NULL,
		PRIMARY KEY (platform, program_handle)
	)`,
	`CREATE TABLE IF NOT EXISTS program_announcement_state (
		name TEXT PRIMARY KEY,
		value BIGINT NOT NULL
	)`,
}

var (
	announcementsMu      sync.Mutex
	announcementsReadyOn DB
	announcementsSaveMu  sync.Mutex // SaveAnnouncements looks for a row, then writes it
)

func announcementsDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	idType := "BIGSERIAL PRIMARY KEY"
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, idType = sqliteTriage{s: d}, "INTEGER PRIMARY KEY AUTOINCREMENT"
	default:
		return nil, errors.New("announcements: unsupported backend")
	}
	announcementsMu.Lock()
	defer announcementsMu.Unlock()
	if announcementsReadyOn != dbInstance {
		for i, q := range announcementTables {
			if i == 0 {
				q = fmt.Sprintf(q, idType)
			}
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("announcements schema: %w", err)
			}
		}
		announcementsReadyOn = dbInstance
	}
	return c, nil
}

const announcementCols = `a.id, a.platform, a.external_id, a.program_handle, a.program_name, a.title, a.body, a.author, a.url, a.published_at, a.first_seen_at`

func (a *Announcement) dest() []any {
	return []any{&a.ID, &a.Platform, &a.ExternalID, &a.ProgramHandle, &a.ProgramName, &a.Title, &a.Body, &a.Author, &a.URL, &a.PublishedAt, &a.FirstSeenAt}
}

// announcementText drops what a text column or a page must not get: invalid
// UTF-8 and NUL (Postgres refuses both), and other control characters.
func announcementText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	return truncateRunes(strings.TrimSpace(s), limit)
}

func announcementLine(s string, limit int) string {
	return announcementText(strings.Join(strings.Fields(s), " "), limit)
}

// sameAnnouncementTime allows a minute between two sources, and a whole day
// when one of them gave only the date.
func sameAnnouncementTime(a, b int64) bool {
	if a == 0 || b == 0 {
		return false
	}
	if d := a - b; d >= -60 && d <= 60 {
		return true
	}
	const day = 86400
	return (a%day == 0 || b%day == 0) && a/day == b/day
}

func sameAnnouncementProgram(a, b Announcement) bool {
	if a.ProgramHandle != "" && strings.EqualFold(a.ProgramHandle, b.ProgramHandle) {
		return true
	}
	return strings.EqualFold(a.ProgramName, b.ProgramName) && (a.ProgramName != "" || (a.ProgramHandle == "" && b.ProgramHandle == ""))
}

// SaveAnnouncements stores what a platform shows now and returns how many are
// new. The same announcement read twice is one row: the same id, or the same
// program, title and time under another id (kept as the row's second id).
func SaveAnnouncements(rows []Announcement) (int, error) {
	c, err := announcementsDB()
	if err != nil {
		return 0, err
	}
	announcementsSaveMu.Lock()
	defer announcementsSaveMu.Unlock()
	added := 0
	for _, a := range rows {
		a.Platform = strings.TrimSpace(a.Platform)
		a.ExternalID = announcementLine(a.ExternalID, 200)
		a.ProgramHandle = announcementLine(a.ProgramHandle, 200)
		a.ProgramName = announcementLine(a.ProgramName, 200)
		a.Title = announcementLine(a.Title, 500)
		a.Body = announcementText(a.Body, 20000)
		a.Author = announcementLine(a.Author, 200)
		a.URL = announcementLine(a.URL, 1000)
		if a.PublishedAt < 0 {
			a.PublishedAt = 0
		}
		if a.Platform == "" || (a.Title == "" && a.Body == "") {
			continue
		}
		if a.Title == "" {
			a.Title = "Untitled"
		}
		if a.ExternalID == "" {
			h := sha256.Sum256([]byte(a.ProgramHandle + "\x00" + a.ProgramName + "\x00" + a.Title + "\x00" + strconv.FormatInt(a.PublishedAt, 10)))
			a.ExternalID = "h:" + hex.EncodeToString(h[:12])
		}

		var byID, byTitle *Announcement
		var titleAlt string
		if err := c.query(`SELECT `+announcementCols+`, a.alt_id FROM program_announcements a
			WHERE a.platform = ? AND (a.external_id = ? OR a.alt_id = ? OR a.title = ?) ORDER BY a.id`,
			func(r rowScanner) error {
				var cur Announcement
				var alt string
				if err := r.Scan(append(cur.dest(), &alt)...); err != nil {
					return err
				}
				if cur.ExternalID == a.ExternalID || alt == a.ExternalID {
					if byID == nil || cur.ExternalID == a.ExternalID {
						byID = &cur
					}
				} else if byTitle == nil && cur.Title == a.Title && sameAnnouncementProgram(cur, a) && sameAnnouncementTime(cur.PublishedAt, a.PublishedAt) {
					byTitle, titleAlt = &cur, alt
				}
				return nil
			}, a.Platform, a.ExternalID, a.ExternalID, a.Title); err != nil {
			return added, err
		}

		switch {
		case byID != nil && byID.ExternalID != a.ExternalID:
			// The other source of a known row: the first one keeps it up to date.
		case byID != nil:
			// An edit on the platform. A known program or date is never erased.
			if a.PublishedAt == 0 {
				a.PublishedAt = byID.PublishedAt
			}
			if byID.ProgramHandle != "" || byID.ProgramName != "" {
				a.ProgramHandle, a.ProgramName, a.URL = byID.ProgramHandle, byID.ProgramName, byID.URL
			}
			if a.Title == byID.Title && a.Body == byID.Body && a.Author == byID.Author && a.PublishedAt == byID.PublishedAt &&
				a.ProgramHandle == byID.ProgramHandle && a.ProgramName == byID.ProgramName && a.URL == byID.URL {
				continue
			}
			if err := c.exec(`UPDATE program_announcements SET program_handle = ?, program_name = ?, title = ?, body = ?, author = ?, url = ?, published_at = ? WHERE id = ?`,
				a.ProgramHandle, a.ProgramName, a.Title, a.Body, a.Author, a.URL, a.PublishedAt, byID.ID); err != nil {
				return added, err
			}
		case byTitle != nil:
			if titleAlt == "" {
				if err := c.exec(`UPDATE program_announcements SET alt_id = ? WHERE id = ?`, a.ExternalID, byTitle.ID); err != nil {
					return added, err
				}
			}
		default:
			announced := 0
			if a.Quiet {
				announced = 2
			}
			if err := c.exec(`INSERT INTO program_announcements (platform, external_id, program_handle, program_name, title, body, author, url, published_at, first_seen_at, announced)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				a.Platform, a.ExternalID, a.ProgramHandle, a.ProgramName, a.Title, a.Body, a.Author, a.URL, a.PublishedAt, time.Now().UTC().Unix(), announced); err != nil {
				return added, err
			}
			added++
		}
	}
	return added, nil
}

// PendingAnnouncements returns the new announcements nobody was told about
// yet, oldest first.
func PendingAnnouncements() ([]Announcement, error) {
	c, err := announcementsDB()
	if err != nil {
		return nil, err
	}
	var out []Announcement
	err = c.query(`SELECT `+announcementCols+` FROM program_announcements a WHERE a.announced = 0 ORDER BY a.published_at, a.id`,
		func(r rowScanner) error {
			var a Announcement
			if err := r.Scan(a.dest()...); err != nil {
				return err
			}
			out = append(out, a)
			return nil
		})
	return out, err
}

// MarkAnnouncementsAnnounced takes ids off PendingAnnouncements.
func MarkAnnouncementsAnnounced(ids []int64) error {
	c, err := announcementsDB()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := c.exec(`UPDATE program_announcements SET announced = 1 WHERE id = ?`, id); err != nil {
			return err
		}
	}
	return nil
}

const announcementUnread = `a.announced <> 2 AND NOT EXISTS (SELECT 1 FROM program_announcement_reads r WHERE r.announcement_id = a.id AND r.username = ?)`

// ListAnnouncements returns one page, newest first, and how many match.
func ListAnnouncements(f AnnouncementFilter) ([]Announcement, int, error) {
	c, err := announcementsDB()
	if err != nil {
		return nil, 0, err
	}
	where := []string{"1 = 1"}
	var args []any
	if f.Platform != "" {
		where, args = append(where, "a.platform = ?"), append(args, f.Platform)
	}
	if f.Program != "" {
		where = append(where, "(a.program_handle = ? OR (a.program_handle = '' AND a.program_name = ?))")
		args = append(args, f.Program, f.Program)
	}
	for _, w := range strings.Fields(strings.ToLower(announcementLine(f.Query, 200))) {
		like := "%" + likeEscape(w) + "%"
		where = append(where, `(LOWER(a.title) LIKE ? ESCAPE '!' OR LOWER(a.body) LIKE ? ESCAPE '!' OR LOWER(a.program_name) LIKE ? ESCAPE '!' OR LOWER(a.program_handle) LIKE ? ESCAPE '!')`)
		args = append(args, like, like, like, like)
	}
	if f.Unread {
		where, args = append(where, announcementUnread), append(args, f.User)
	}
	cond := strings.Join(where, " AND ")
	total := 0
	if err := c.query(`SELECT COUNT(*) FROM program_announcements a WHERE `+cond, func(r rowScanner) error { return r.Scan(&total) }, args...); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	var out []Announcement
	err = c.query(`SELECT `+announcementCols+`, CASE WHEN `+announcementUnread+` THEN 0 ELSE 1 END FROM program_announcements a WHERE `+cond+`
		ORDER BY CASE WHEN a.published_at > 0 THEN a.published_at ELSE a.first_seen_at END DESC, a.id DESC LIMIT ? OFFSET ?`,
		func(r rowScanner) error {
			var a Announcement
			var read int64
			if err := r.Scan(append(a.dest(), &read)...); err != nil {
				return err
			}
			a.Read = read != 0
			out = append(out, a)
			return nil
		}, append(append([]any{f.User}, args...), f.Limit, f.Offset)...)
	return out, total, err
}

// CountUnreadAnnouncements is how many announcements user has not read.
func CountUnreadAnnouncements(user string) (int, error) {
	c, err := announcementsDB()
	if err != nil {
		return 0, err
	}
	n := 0
	err = c.query(`SELECT COUNT(*) FROM program_announcements a WHERE `+announcementUnread, func(r rowScanner) error { return r.Scan(&n) }, user)
	return n, err
}

// ListAnnouncementPrograms returns the programs that have announcements, by name.
func ListAnnouncementPrograms() ([]AnnouncementProgram, error) {
	c, err := announcementsDB()
	if err != nil {
		return nil, err
	}
	var out []AnnouncementProgram
	err = c.query(`SELECT platform, program, MAX(program_name), COUNT(*) FROM (
			SELECT platform, program_name, CASE WHEN program_handle <> '' THEN program_handle ELSE program_name END AS program FROM program_announcements
		) p WHERE program <> '' GROUP BY platform, program ORDER BY LOWER(MAX(program_name)), program`,
		func(r rowScanner) error {
			var p AnnouncementProgram
			if err := r.Scan(&p.Platform, &p.Program, &p.Name, &p.Count); err != nil {
				return err
			}
			if p.Name == "" {
				p.Name = p.Program
			}
			out = append(out, p)
			return nil
		})
	return out, err
}

// NewestAnnouncement returns the highest announcement id, 0 without any.
func NewestAnnouncement() (int64, error) {
	c, err := announcementsDB()
	if err != nil {
		return 0, err
	}
	var id int64
	err = c.query(`SELECT COALESCE(MAX(id), 0) FROM program_announcements`, func(r rowScanner) error { return r.Scan(&id) })
	return id, err
}

// MarkAnnouncementsRead marks ids read for user; all marks every one, up to id
// upTo when that is not 0.
func MarkAnnouncementsRead(user string, ids []int64, all bool, upTo int64) error {
	c, err := announcementsDB()
	if err != nil {
		return err
	}
	const q = `INSERT INTO program_announcement_reads (username, announcement_id, read_at)
		SELECT CAST(? AS TEXT), a.id, CAST(? AS BIGINT) FROM program_announcements a WHERE %s ON CONFLICT (username, announcement_id) DO NOTHING`
	now := time.Now().UTC().Unix()
	if all && upTo > 0 {
		return c.exec(fmt.Sprintf(q, "a.id <= ?"), user, now, upTo)
	}
	if all {
		return c.exec(fmt.Sprintf(q, "1 = 1"), user, now)
	}
	for _, id := range ids {
		if err := c.exec(fmt.Sprintf(q, "a.id = ?"), user, now, id); err != nil {
			return err
		}
	}
	return nil
}

// AnnouncementChecks returns the last check of each program of a platform.
func AnnouncementChecks(platform string) (map[string]AnnouncementCheck, error) {
	c, err := announcementsDB()
	if err != nil {
		return nil, err
	}
	out := map[string]AnnouncementCheck{}
	err = c.query(`SELECT program_handle, program_updated, checked_at FROM program_announcement_checks WHERE platform = ?`,
		func(r rowScanner) error {
			var h string
			var k AnnouncementCheck
			if err := r.Scan(&h, &k.ProgramUpdated, &k.CheckedAt); err != nil {
				return err
			}
			out[h] = k
			return nil
		}, platform)
	return out, err
}

// SetAnnouncementCheck records a program's check.
func SetAnnouncementCheck(platform, handle string, k AnnouncementCheck) error {
	c, err := announcementsDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO program_announcement_checks (platform, program_handle, program_updated, checked_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (platform, program_handle) DO UPDATE SET program_updated = excluded.program_updated, checked_at = excluded.checked_at`,
		platform, handle, k.ProgramUpdated, k.CheckedAt)
}

// AnnouncementState reads one of the sync's own values (0 when never set).
func AnnouncementState(name string) (int64, error) {
	c, err := announcementsDB()
	if err != nil {
		return 0, err
	}
	var v int64
	err = c.query(`SELECT value FROM program_announcement_state WHERE name = ?`, func(r rowScanner) error { return r.Scan(&v) }, name)
	return v, err
}

// SetAnnouncementState stores one of the sync's own values.
func SetAnnouncementState(name string, v int64) error {
	c, err := announcementsDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO program_announcement_state (name, value) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value`, name, v)
}
