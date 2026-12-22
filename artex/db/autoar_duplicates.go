package db

import (
	"context"
	"database/sql"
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
// when finding id was judged and is not proven. One closed as a duplicate stands
// for the finding it was closed for.
func (s *ExplorationStore) CoversFinding(id int64, severity string) bool {
	rank := func(s string) int { return severityRank[strings.ToLower(strings.TrimSpace(s))] }
	known := 0
	for range 5 {
		var old, status string
		var judged bool
		var of sql.NullInt64
		if err := s.db.QueryRow(`SELECT severity,verification_status,report<>'',
  CASE WHEN verification_status='false_positive' AND status='pending' THEN substring(verification_note FROM '^Duplicate: of finding ([0-9]{1,18})\. ')::bigint END
FROM findings WHERE id=$1`, id).Scan(&old, &status, &judged, &of); err != nil {
			return true
		}
		known = max(known, rank(old))
		if !of.Valid {
			return rank(severity) <= known && (!judged || status == VerificationVerified)
		}
		id = of.Int64
	}
	return true
}
