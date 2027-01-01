package db

// In-app "platform notifications": a small durable feed shown in the dashboard
// bell. Reminders (and future events) write here so a due item is seen on next
// login, not only on Discord. One feed for everybody: NotificationView is what one
// reader sees of it, and what that reader has read.

import (
	"slices"
	"strings"
	"time"
)

var notifSchema = []string{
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
	`ALTER TABLE notifications ADD COLUMN IF NOT EXISTS report TEXT NOT NULL DEFAULT ''`,
	`CREATE TABLE IF NOT EXISTS notification_reads (
		notification_id BIGINT NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
		reader TEXT NOT NULL,
		read_at BIGINT NOT NULL,
		PRIMARY KEY (notification_id, reader)
	)`,
}
var notifReady lazyTables

func notifDB() (triageConn, error) { return notifReady.open("notifications", notifSchema) }

// Notification is one in-app alert in the dashboard bell.
type Notification struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	Body      string `json:"body,omitempty"`
	Link      string `json:"link,omitempty"`
	CreatedAt int64  `json:"created_at"`
	ReadAt    int64  `json:"read_at,omitempty"`
	// Report is the report on a platform that this is news of (SubmissionKey).
	Report string `json:"-"`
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
	return c.exec(`INSERT INTO notifications (kind, title, body, link, created_at, read_at, report) VALUES (?,?,?,?,?,0,?)`,
		n.Kind, n.Title, n.Body, n.Link, n.CreatedAt, n.Report)
}

// NotificationView is the feed as one reader sees it: a notice with a hidden
// kind or link, or about a hidden report, is not listed, not counted and not marked.
// The zero value is the whole feed.
type NotificationView struct {
	HideKinds   []string
	HideLinks   []string
	HideReports []string // SubmissionKey; "" is the news from before reports were kept with it
	// Reader is whose read marks these are. Without one, a mark counts for everybody.
	Reader string
}

// notifReadAt is when the reader of the one argument read a notice, 0 for not yet.
const notifReadAt = `CASE WHEN read_at > 0 THEN read_at ELSE COALESCE((SELECT r.read_at FROM notification_reads r WHERE r.notification_id = notifications.id AND r.reader = ?), 0) END`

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
	if n := len(v.HideReports); n > 0 {
		cond += " AND NOT (kind = ? AND report IN (" + strings.TrimSuffix(strings.Repeat("?,", n), ",") + "))"
		args = append(args, SubmissionNotifKind)
		for _, s := range v.HideReports {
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
	if err := c.query(`SELECT id, kind, title, body, link, created_at, `+notifReadAt+`, report FROM notifications WHERE `+cond+` ORDER BY created_at DESC, id DESC LIMIT ?`,
		func(r rowScanner) error {
			var n Notification
			if err := r.Scan(&n.ID, &n.Kind, &n.Title, &n.Body, &n.Link, &n.CreatedAt, &n.ReadAt, &n.Report); err != nil {
				return err
			}
			out = append(out, n)
			return nil
		}, slices.Concat([]any{v.Reader}, args, []any{limit})...); err != nil {
		return nil, 0, err
	}
	var unread int
	_ = c.query(`SELECT COUNT(*) FROM notifications WHERE `+notifReadAt+` = 0 AND `+cond, func(r rowScanner) error {
		return r.Scan(&unread)
	}, append([]any{v.Reader}, args...)...)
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
	return true, v.mark(c, "id = ?", id)
}

// mark sets the reader's mark on the notices that cond finds.
func (v NotificationView) mark(c triageConn, cond string, args ...any) error {
	now := time.Now().UTC().Unix()
	if v.Reader == "" {
		return c.exec(`UPDATE notifications SET read_at = ? WHERE read_at = 0 AND `+cond, append([]any{now}, args...)...)
	}
	return c.exec(`INSERT INTO notification_reads (notification_id, reader, read_at)
		SELECT id, CAST(? AS TEXT), CAST(? AS BIGINT) FROM notifications WHERE read_at = 0 AND `+cond+`
		ON CONFLICT (notification_id, reader) DO NOTHING`, append([]any{v.Reader, now}, args...)...)
}

// MarkAllRead marks every unread notification read.
func (v NotificationView) MarkAllRead() error {
	c, err := notifDB()
	if err != nil {
		return err
	}
	cond, args := v.where()
	return v.mark(c, cond, args...)
}

// SubmissionNotifKind is the kind of the news about a report on a platform.
const SubmissionNotifKind = "submission"

// ReportPeople are the usernames on a report: who sent it, whose account AutoAR reads it
// with, and the others.
type ReportPeople struct {
	Reporter, Me string
	People       []string
}

// NotificationReports are the people of every report that there is news of, by its
// SubmissionKey. Nobody is known for one that AutoAR has no longer.
func NotificationReports() (map[string]ReportPeople, error) {
	if _, err := platformSubmissionsDB(); err != nil {
		return nil, err
	}
	c, err := notifDB()
	if err != nil {
		return nil, err
	}
	out := map[string]ReportPeople{}
	return out, c.query(`SELECT n.report, COALESCE(s.reporter, ''), COALESCE(s.me, ''), COALESCE(s.people, '')
		FROM (SELECT DISTINCT report FROM notifications WHERE kind = ?) n LEFT JOIN platform_submissions s ON s.platform || ':' || s.report_id = n.report`,
		func(r rowScanner) error {
			var key, people string
			var p ReportPeople
			if err := r.Scan(&key, &p.Reporter, &p.Me, &people); err != nil {
				return err
			}
			p.People = splitNames(people)
			out[key] = p
			return nil
		}, SubmissionNotifKind)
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
