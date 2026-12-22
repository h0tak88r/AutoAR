package db

// In-app "platform notifications": a small durable feed shown in the dashboard
// bell. Reminders (and future events) write here so a due item is seen on next
// login, not only on Discord. Global to the operator (not per-user).

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

var notifSchemaPG = []string{
	`CREATE TABLE IF NOT EXISTS notifications (
		id BIGSERIAL PRIMARY KEY,
		kind TEXT NOT NULL DEFAULT '',
		title TEXT NOT NULL,
		body TEXT NOT NULL DEFAULT '',
		link TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL,
		read_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_notifications_created ON notifications(created_at DESC)`,
}
var notifSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS notifications (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		kind TEXT NOT NULL DEFAULT '',
		title TEXT NOT NULL,
		body TEXT NOT NULL DEFAULT '',
		link TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL,
		read_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_notifications_created ON notifications(created_at DESC)`,
}

var (
	notifMu      sync.Mutex
	notifReadyOn DB
)

func notifDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	schema := notifSchemaPG
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, schema = sqliteTriage{s: d}, notifSchemaSQLite
	default:
		return nil, errors.New("notifications: unsupported backend")
	}
	notifMu.Lock()
	defer notifMu.Unlock()
	if notifReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("notifications schema: %w", err)
			}
		}
		notifReadyOn = dbInstance
	}
	return c, nil
}

// Notification is one in-app alert in the dashboard bell.
type Notification struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	Body      string `json:"body,omitempty"`
	Link      string `json:"link,omitempty"`
	CreatedAt int64  `json:"created_at"`
	ReadAt    int64  `json:"read_at,omitempty"`
}

// CreateNotification adds one notification (de-duplication is the caller's job).
func CreateNotification(n Notification) error {
	c, err := notifDB()
	if err != nil {
		return err
	}
	if n.CreatedAt == 0 {
		n.CreatedAt = time.Now().UTC().Unix()
	}
	return c.exec(`INSERT INTO notifications (kind, title, body, link, created_at, read_at) VALUES (?,?,?,?,?,0)`,
		n.Kind, n.Title, n.Body, n.Link, n.CreatedAt)
}

// NotificationView is the feed as one reader sees it: a notice with a hidden
// kind or link is not listed, not counted and not marked. The zero value is the
// whole feed.
type NotificationView struct {
	HideKinds []string
	HideLinks []string
}

func (v NotificationView) where() (string, []any) {
	cond, args := "1=1", []any{}
	for _, h := range []struct {
		col    string
		values []string
	}{{"kind", v.HideKinds}, {"link", v.HideLinks}} {
		if len(h.values) == 0 {
			continue
		}
		cond += " AND " + h.col + " NOT IN (" + strings.TrimSuffix(strings.Repeat("?,", len(h.values)), ",") + ")"
		for _, s := range h.values {
			args = append(args, s)
		}
	}
	return cond, args
}

// List returns the newest notifications and the unread count.
func (v NotificationView) List(limit int) ([]Notification, int, error) {
	c, err := notifDB()
	if err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	cond, args := v.where()
	out := []Notification{}
	if err := c.query(`SELECT id, kind, title, body, link, created_at, read_at FROM notifications WHERE `+cond+` ORDER BY created_at DESC, id DESC LIMIT ?`,
		func(r rowScanner) error {
			var n Notification
			if err := r.Scan(&n.ID, &n.Kind, &n.Title, &n.Body, &n.Link, &n.CreatedAt, &n.ReadAt); err != nil {
				return err
			}
			out = append(out, n)
			return nil
		}, append(slices.Clone(args), limit)...); err != nil {
		return nil, 0, err
	}
	var unread int
	_ = c.query(`SELECT COUNT(*) FROM notifications WHERE read_at = 0 AND `+cond, func(r rowScanner) error {
		return r.Scan(&unread)
	}, args...)
	return out, unread, nil
}

// MarkRead marks one notification read and reports whether there is one.
func (v NotificationView) MarkRead(id int64) (found bool, err error) {
	c, err := notifDB()
	if err != nil {
		return false, err
	}
	cond, args := v.where()
	if err := c.query(`SELECT id FROM notifications WHERE id = ? AND `+cond, func(r rowScanner) error {
		found = true
		return r.Scan(&id)
	}, append([]any{id}, args...)...); err != nil || !found {
		return false, err
	}
	return true, c.exec(`UPDATE notifications SET read_at = ? WHERE id = ? AND read_at = 0`, time.Now().UTC().Unix(), id)
}

// MarkAllRead marks every unread notification read.
func (v NotificationView) MarkAllRead() error {
	c, err := notifDB()
	if err != nil {
		return err
	}
	cond, args := v.where()
	return c.exec(`UPDATE notifications SET read_at = ? WHERE read_at = 0 AND `+cond, append([]any{time.Now().UTC().Unix()}, args...)...)
}

// ListNotifications returns the newest notifications and the unread count.
func ListNotifications(limit int) ([]Notification, int, error) {
	return NotificationView{}.List(limit)
}

// NotificationLinks returns the different links with an id in them.
func NotificationLinks() (links []string, err error) {
	c, err := notifDB()
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT DISTINCT link FROM notifications WHERE link LIKE '%id=%' OR link LIKE '%findings/%'`, func(r rowScanner) error {
		var l string
		if err := r.Scan(&l); err != nil {
			return err
		}
		links = append(links, l)
		return nil
	})
	return links, err
}

// PruneNotifications keeps only the newest `keep` rows.
func PruneNotifications(keep int) error {
	c, err := notifDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM notifications WHERE id NOT IN (SELECT id FROM notifications ORDER BY created_at DESC, id DESC LIMIT ?)`, keep)
}
