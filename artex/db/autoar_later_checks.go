package db

import (
	"context"
	"time"
)

// LaterCheck is a fact a worker recorded while it followed up a finding: the proof
// a lead missed, or what else the bug opens.
type LaterCheck struct {
	ID                                 int64 // of the fact
	Seen                               bool  // the report of the finding was written with it
	Outcome, Summary, Detail, Evidence string
}

// laterChecks are the facts c of the ended directions i that build on finding f:
// the direction derives from its node, or it names the finding and showed something.
// A clean check that only mentions a finding is about something else.
const laterChecks = `FROM exploration_nodes n
	JOIN exploration_nodes i ON i.exploration_id = n.exploration_id AND i.kind = 'intent' AND i.id > n.id AND i.state IN ('done', 'blocked', 'exhausted', 'stopped')
	JOIN exploration_edges y ON y.exploration_id = n.exploration_id AND y.src_id = i.id AND y.rel = 'yields'
	JOIN exploration_nodes c ON c.id = y.dst_id AND c.kind = 'fact' AND NOT c.payload ? 'subtype' AND COALESCE(c.payload->>'outcome', '') <> 'blocked'
	WHERE n.id = f.node_id
	  AND (EXISTS (SELECT 1 FROM exploration_edges e WHERE e.exploration_id = n.exploration_id AND e.src_id = n.id AND e.dst_id = i.id AND e.rel = 'derived_from')
	    OR c.payload->>'outcome' = 'verified' AND i.payload->>'summary' ~* ('\m(node #?' || n.id || '|finding(_id)?[ =#:]+' || f.id || ')\M'))`

// LaterChecks returns the newest later checks of a finding, oldest first.
func (d *DB) LaterChecks(ctx context.Context, findingID int64, limit int) ([]LaterCheck, error) {
	rows, err := d.QueryContext(ctx, `SELECT * FROM (SELECT DISTINCT k.id, k.id <= f.checks_seen, k.outcome, k.summary, k.detail, k.evidence FROM findings f CROSS JOIN LATERAL (
		SELECT c.id, COALESCE(c.payload->>'outcome', '') outcome, COALESCE(c.payload->>'summary', '') summary, COALESCE(c.payload->>'detail', '') detail, COALESCE(c.payload->>'evidence', '') evidence
		`+laterChecks+`) k WHERE f.id = $1 ORDER BY k.id DESC LIMIT $2) l ORDER BY id`, findingID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LaterCheck
	for rows.Next() {
		var c LaterCheck
		if err := rows.Scan(&c.ID, &c.Seen, &c.Outcome, &c.Summary, &c.Detail, &c.Evidence); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// FindingsWithLaterChecks returns the open findings since from whose report was
// written before the newest later check, with the id of that check. A proven
// finding only waits for one that shows something.
func (d *DB) FindingsWithLaterChecks(from time.Time) ([]*DBFinding, map[int64]int64, error) {
	rows, err := d.Query(`SELECT f.id, k.newest FROM findings f CROSS JOIN LATERAL (SELECT max(c.id) AS newest `+laterChecks+`
		  AND c.id > f.checks_seen AND (f.verification_status <> 'verified' OR c.payload->>'outcome' = 'verified')) k
		WHERE f.created_at >= $1 AND f.node_id IS NOT NULL AND COALESCE(f.report, '') <> '' AND f.verification_status <> 'false_positive'
		  AND COALESCE(f.status, 'pending') IN ('pending', 'in_progress', 'confirmed') AND k.newest IS NOT NULL
		ORDER BY f.id LIMIT 100`, from)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	newestOf, ids := map[int64]int64{}, []int64{}
	for rows.Next() {
		var id, check int64
		if err := rows.Scan(&id, &check); err != nil {
			return nil, nil, err
		}
		newestOf[id], ids = check, append(ids, id)
	}
	if err := rows.Err(); err != nil || len(ids) == 0 {
		return nil, newestOf, err
	}
	list, err := d.Query(`SELECT `+findingSelectCols+` FROM findings f JOIN tasks t ON f.task_id = t.id WHERE f.id = ANY($1::bigint[]) ORDER BY f.id`, ids)
	if err != nil {
		return nil, nil, err
	}
	defer list.Close()
	out, err := scanFindings(list)
	return out, newestOf, err
}

// SetChecksSeen notes the newest later check the report of a finding was written with.
func (d *DB) SetChecksSeen(findingID, check int64) error {
	_, err := d.Exec(`UPDATE findings SET checks_seen = GREATEST(checks_seen, $2) WHERE id = $1`, findingID, check)
	return err
}

// KeepFindingReport says that the report of a finding holds for this version of its
// evidence and for the later checks up to check.
func (d *DB) KeepFindingReport(findingID, version, check int64) error {
	if err := d.SetChecksSeen(findingID, check); err != nil {
		return err
	}
	_, err := d.Exec(`UPDATE findings SET report_evidence_version = $2 WHERE id = $1 AND evidence_version = $2`, findingID, version)
	return err
}
