package db

import (
	"context"
	"strings"
)

// MoveDuplicates changes the finding that closed duplicates point to: from and to
// are the starts of their notes.
func (d *DB) MoveDuplicates(ctx context.Context, from, to string) error {
	_, err := d.ExecContext(ctx, `UPDATE findings SET verification_note=$2||substr(verification_note,length($1)+1), report=$2||substr(report,length($1)+1)
WHERE verification_status='false_positive' AND starts_with(verification_note,$1) AND starts_with(report,$1)`, from, to)
	return err
}

var severityRank = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

// CoversFinding reports whether a new finding of this severity about the same
// place adds nothing to finding id. It adds something when it is rated higher, or
// when finding id was judged and is not proven.
func (s *ExplorationStore) CoversFinding(id int64, severity string) bool {
	var old, status string
	var judged bool
	if err := s.db.QueryRow(`SELECT severity,verification_status,report<>'' FROM findings WHERE id=$1`, id).Scan(&old, &status, &judged); err != nil {
		return true
	}
	rank := func(s string) int { return severityRank[strings.ToLower(strings.TrimSpace(s))] }
	return rank(severity) <= rank(old) && (!judged || status == VerificationVerified)
}
