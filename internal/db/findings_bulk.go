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

// FindingGroupIDs returns the not-yet-judged findings of the same module,
// template and host as likeID, from any path. A seed without a template stays
// alone. Findings already judged by a person or with a report are left out.
func FindingGroupIDs(likeID int64, excludePrivate bool) ([]int64, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	private := ""
	if excludePrivate {
		if _, err := privateScansDB(); err != nil {
			return nil, err
		}
		private = ` AND NOT (` + privateScanFindingsCond + `)`
	}
	var module, templateID, host string
	found := false
	if err := c.query(`SELECT COALESCE(f.module,''), COALESCE(f.template_id,''), COALESCE(f.host,'')
		FROM findings f WHERE f.id = ?`+private+` LIMIT 1`, func(r rowScanner) error {
		found = true
		return r.Scan(&module, &templateID, &host)
	}, likeID); err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrFindingNotFound
	}
	module = strings.TrimSpace(module)
	templateID = strings.TrimSpace(templateID)
	host = strings.TrimSpace(host)
	query := `SELECT f.id` + findingFrom + `WHERE (` + findingUnjudgedCond + `) AND f.id = ?` + private + ` ORDER BY f.id`
	args := []any{likeID}
	if module != "" && templateID != "" && host != "" {
		query = `SELECT f.id` + findingFrom + `WHERE (` + findingUnjudgedCond + `) AND LOWER(f.module) = LOWER(?) AND LOWER(f.template_id) = LOWER(?) AND LOWER(COALESCE(f.host,'')) = LOWER(?)` + private + ` ORDER BY f.id`
		args = []any{module, templateID, host}
	}
	ids := []int64{}
	if err := c.query(query, func(r rowScanner) error {
		var id int64
		if err := r.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
		return nil
	}, args...); err != nil {
		return nil, err
	}
	return ids, nil
}
