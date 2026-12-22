package db

import "strings"

// FindingIDByTitleHost finds an existing finding with the same title on the
// same host, so a batch pasted twice does not double up.
//
// Title + host is the identity a hand-written finding actually has: FKey is the
// scanner hit's key and is empty on everything entered by hand, so it cannot
// serve here. The comparison is case-insensitive on both because the same
// finding re-pasted from a report rarely keeps its exact casing. excludePrivate
// leaves out the findings from private scans (for a member). Returns 0 when there
// is no match.
func FindingIDByTitleHost(title, host string, excludePrivate bool) (int64, error) {
	title = strings.ToLower(strings.TrimSpace(title))
	if title == "" {
		return 0, nil
	}
	c, _, err := findingDB()
	if err != nil {
		return 0, err
	}
	private := ""
	if excludePrivate {
		if _, err := privateScansDB(); err != nil {
			return 0, err
		}
		private = ` AND NOT (` + privateScanFindingsCond + `)`
	}
	var id int64
	err = c.query(`SELECT f.id FROM findings f
		WHERE LOWER(f.title) = ? AND LOWER(COALESCE(f.host,'')) = ?`+private+`
		ORDER BY f.id LIMIT 1`, func(r rowScanner) error {
		return r.Scan(&id)
	}, title, strings.ToLower(strings.TrimSpace(host)))
	if err != nil {
		return 0, err
	}
	return id, nil
}
