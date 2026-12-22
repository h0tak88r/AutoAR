package traffic

import "database/sql"

// TrimTo deletes the oldest exchanges until the bodies of the rest add up to at
// most limit bytes. On disk text takes about four times that: the body and its
// full-text index. The file size is no measure, because the space of deleted rows
// comes back later. Evidence bound to findings stays, as in DeleteOlderThan.
func (t *Traffic) TrimTo(limit int64) (int64, error) {
	var cutoff sql.NullInt64
	if err := t.db.QueryRow(`SELECT max(ts) FROM (
SELECT ts, sum(COALESCE(req_len,0)+COALESCE(resp_len,0)) OVER (ORDER BY ts DESC) AS total FROM exchanges) WHERE total>?`, limit).Scan(&cutoff); err != nil || !cutoff.Valid {
		return 0, err
	}
	return t.DeleteOlderThan(cutoff.Int64 + 1)
}
