package db

import "strings"

// FindingRef is the short form of a finding that other features link to (a
// Tasks engagement lists the findings it produced): enough to show what the
// finding is and where it stands, without its evidence or report.
type FindingRef struct {
	ID       int64  `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"` // effective: the model's when it has one
	Host     string `json:"host"`
	Program  string `json:"program"`
	Platform string `json:"platform"`
	Stage    string `json:"stage"` // one of FindingStages
}

// FindingRefs returns the findings among ids that still exist, keyed by id.
// Unknown ids are simply absent from the map.
func FindingRefs(ids []int64) (map[int64]FindingRef, error) {
	out := map[int64]FindingRef{}
	if len(ids) == 0 {
		return out, nil
	}
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	const chunk = 500
	for start := 0; start < len(ids); start += chunk {
		part := ids[start:min(start+chunk, len(ids))]
		args := make([]any, len(part))
		for i, id := range part {
			args[i] = id
		}
		q := `SELECT f.id, f.title, COALESCE(NULLIF(t.ai_severity, ''), f.severity), f.host, f.program, f.platform, ` +
			findingStageExpr() + findingFrom + `WHERE f.id IN (` + strings.TrimSuffix(strings.Repeat("?,", len(part)), ",") + `)`
		err := c.query(q, func(r rowScanner) error {
			var fr FindingRef
			if err := r.Scan(&fr.ID, &fr.Title, &fr.Severity, &fr.Host, &fr.Program, &fr.Platform, &fr.Stage); err != nil {
				return err
			}
			out[fr.ID] = fr
			return nil
		}, args...)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
