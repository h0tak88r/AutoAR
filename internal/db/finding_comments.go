package db

// Finding comments: a per-finding discussion thread. Unlike the single
// free-text notes field (one value, overwritten), comments accumulate — each
// carries its author and time, so a finding keeps a running record of what was
// observed: retests, a program's reply, an escalation attempt.

import (
	"errors"
	"slices"
	"strings"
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

var fcReady lazyTables

func findingCommentDB() (triageConn, error) {
	return fcReady.open("finding comments", findingCommentSchema)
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

// FindingCommentCounts says how many comments each finding has; one without any is not
// in the answer.
func FindingCommentCounts(ids []int64) (map[int64]int, error) {
	out := map[int64]int{}
	if len(ids) == 0 {
		return out, nil
	}
	c, err := findingCommentDB()
	if err != nil {
		return nil, err
	}
	for part := range slices.Chunk(ids, 500) {
		args := make([]any, len(part))
		for i, id := range part {
			args[i] = id
		}
		q := `SELECT finding_id, COUNT(*) FROM finding_comments WHERE finding_id IN (?` + strings.Repeat(",?", len(args)-1) + `) GROUP BY finding_id`
		if err := c.query(q, func(r rowScanner) error {
			var id int64
			var n int
			err := r.Scan(&id, &n)
			out[id] = n
			return err
		}, args...); err != nil {
			return nil, err
		}
	}
	return out, nil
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
