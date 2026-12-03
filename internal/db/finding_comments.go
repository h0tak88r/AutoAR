package db

// Finding comments: a per-finding discussion thread. Unlike the single
// free-text notes field (one value, overwritten), comments accumulate — each
// carries its author and time, so a finding keeps a running record of what was
// observed: retests, a program's reply, an escalation attempt.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// FindingComment is one entry on a finding's thread.
type FindingComment struct {
	ID        int64  `json:"id"`
	FindingID int64  `json:"finding_id"`
	Author    string `json:"author"`
	Body      string `json:"body"`
	CreatedAt int64  `json:"created_at"`
}

var findingCommentSchema = []string{
	`CREATE TABLE IF NOT EXISTS finding_comments (
		id BIGSERIAL PRIMARY KEY,
		finding_id BIGINT NOT NULL,
		author TEXT NOT NULL DEFAULT '',
		body TEXT NOT NULL,
		created_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_finding_comments_fid ON finding_comments(finding_id)`,
}

// sqlite has no BIGSERIAL: INTEGER PRIMARY KEY autoincrements equivalently.
var findingCommentSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS finding_comments (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		finding_id BIGINT NOT NULL,
		author TEXT NOT NULL DEFAULT '',
		body TEXT NOT NULL,
		created_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_finding_comments_fid ON finding_comments(finding_id)`,
}

var (
	fcMu      sync.Mutex
	fcReadyOn DB
)

func findingCommentDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	_, isPG := dbInstance.(*PostgresDB)
	schema := findingCommentSchema
	if !isPG {
		schema = findingCommentSchemaSQLite
	}
	var c triageConn
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c = sqliteTriage{s: d}
	default:
		return nil, errors.New("finding comments: unsupported backend")
	}
	fcMu.Lock()
	defer fcMu.Unlock()
	if fcReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("finding comments schema: %w", err)
			}
		}
		fcReadyOn = dbInstance
	}
	return c, nil
}

const fcCols = `id, finding_id, author, body, created_at`

// AddFindingComment appends a comment to a finding's thread and returns it with
// its new id. Author and body are trimmed; empty body is rejected.
func AddFindingComment(findingID int64, author, body string) (*FindingComment, error) {
	if findingID <= 0 {
		return nil, errors.New("finding comment: finding_id required")
	}
	body = strings.TrimSpace(body)
	if body == "" {
		return nil, errors.New("finding comment: body required")
	}
	c, err := findingCommentDB()
	if err != nil {
		return nil, err
	}
	fc := &FindingComment{
		FindingID: findingID,
		Author:    truncateRunes(strings.TrimSpace(author), 120),
		Body:      truncateRunes(body, 8000),
		CreatedAt: time.Now().UTC().Unix(),
	}
	// RETURNING id works as a result query on both Postgres and modernc SQLite.
	err = c.query(`INSERT INTO finding_comments (finding_id, author, body, created_at) VALUES (?,?,?,?) RETURNING id`,
		func(r rowScanner) error { return r.Scan(&fc.ID) },
		fc.FindingID, fc.Author, fc.Body, fc.CreatedAt)
	if err != nil {
		return nil, err
	}
	return fc, nil
}

// ListFindingComments returns a finding's comments, oldest first.
func ListFindingComments(findingID int64) ([]*FindingComment, error) {
	c, err := findingCommentDB()
	if err != nil {
		return nil, err
	}
	var out []*FindingComment
	err = c.query(`SELECT `+fcCols+` FROM finding_comments WHERE finding_id = ? ORDER BY created_at ASC, id ASC`,
		func(r rowScanner) error {
			var fc FindingComment
			if err := r.Scan(&fc.ID, &fc.FindingID, &fc.Author, &fc.Body, &fc.CreatedAt); err != nil {
				return err
			}
			out = append(out, &fc)
			return nil
		}, findingID)
	return out, err
}

// CountFindingComments returns the comment count per finding for the given ids
// (ids with no comments are absent from the map).
func CountFindingComments(ids []int64) (map[int64]int, error) {
	out := map[int64]int{}
	if len(ids) == 0 {
		return out, nil
	}
	c, err := findingCommentDB()
	if err != nil {
		return nil, err
	}
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
	}
	err = c.query(`SELECT finding_id, COUNT(*) FROM finding_comments WHERE finding_id IN (`+
		strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")+`) GROUP BY finding_id`,
		func(r rowScanner) error {
			var fid int64
			var n int
			if err := r.Scan(&fid, &n); err != nil {
				return err
			}
			out[fid] = n
			return nil
		}, args...)
	return out, err
}

// DeleteFindingComment removes one comment, scoped to its finding so a mismatched
// (finding, comment) pair deletes nothing.
func DeleteFindingComment(findingID, id int64) error {
	if findingID <= 0 || id <= 0 {
		return errors.New("finding comment: finding_id and id required")
	}
	c, err := findingCommentDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM finding_comments WHERE id = ? AND finding_id = ?`, id, findingID)
}
