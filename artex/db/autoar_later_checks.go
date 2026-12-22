package db

import (
	"context"
	"time"
)

// LaterCheck is a fact a worker recorded while it followed up a finding: the proof
// a lead missed, or what else the bug opens. Or the retest that reproduced a lead.
type LaterCheck struct {
	ID                                 int64 // of the fact, or of the retest and then negative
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

// laterRetests are the retests r that reproduced finding f while its report is the
// one of a lead.
const laterRetests = `FROM finding_retests r WHERE r.finding_id = f.id AND f.report_lead AND r.status = 'completed' AND r.verdict = 'reproduced'`

// LaterChecks returns the later checks of a finding, oldest first.
func (d *DB) LaterChecks(ctx context.Context, findingID int64) ([]LaterCheck, error) {
	rows, err := d.QueryContext(ctx, `SELECT k.id, k.seen, k.outcome, k.summary, k.detail, k.evidence FROM findings f CROSS JOIN LATERAL (
		SELECT DISTINCT c.id, c.id <= f.checks_seen OR c.id = ANY(f.checks_shown) AS seen, c.created_at AS at, COALESCE(c.payload->>'outcome', '') AS outcome,
		  COALESCE(c.payload->>'summary', '') AS summary, COALESCE(c.payload->>'detail', '') AS detail, COALESCE(c.payload->>'evidence', '') AS evidence
		`+laterChecks+`
		UNION ALL
		SELECT -r.id, -r.id = ANY(f.checks_shown), r.finished_at, 'verified', 'A retest reproduced it. ' || r.summary, r.evidence, '' `+laterRetests+`) k
		WHERE f.id = $1 ORDER BY k.at, k.id`, findingID)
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

// FindingsWithLaterChecks returns the open findings with a later check since from
// that their report was written without, and one such check of each. A proven
// finding only waits for one that shows something.
func (d *DB) FindingsWithLaterChecks(from time.Time) ([]*DBFinding, map[int64]int64, error) {
	rows, err := d.Query(`SELECT f.id, k.newest FROM findings f CROSS JOIN LATERAL (SELECT max(x.id) AS newest FROM (
		  SELECT c.id `+laterChecks+`
		    AND c.id > f.checks_seen AND c.id <> ALL(f.checks_shown) AND GREATEST(c.created_at, i.completed_at) >= $1
		    AND (f.verification_status <> 'verified' OR c.payload->>'outcome' = 'verified')
		  UNION ALL
		  SELECT -r.id `+laterRetests+` AND -r.id <> ALL(f.checks_shown) AND r.finished_at >= $1) x) k
		WHERE f.node_id IS NOT NULL AND COALESCE(f.report, '') <> '' AND f.verification_status <> 'false_positive'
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

// SetChecksShown notes the later checks the report of a finding was written with.
func (d *DB) SetChecksShown(findingID int64, checks []int64) error {
	if len(checks) == 0 {
		return nil
	}
	_, err := d.Exec(`UPDATE findings SET checks_shown = ARRAY(SELECT DISTINCT unnest(checks_shown || $2::bigint[]) ORDER BY 1) WHERE id = $1`, findingID, checks)
	return err
}

// KeepFindingReport says that the report of a finding holds for this version of its
// evidence and for these later checks.
func (d *DB) KeepFindingReport(findingID, version int64, checks []int64) error {
	if err := d.SetChecksShown(findingID, checks); err != nil {
		return err
	}
	_, err := d.Exec(`UPDATE findings SET report_evidence_version = $2 WHERE id = $1 AND evidence_version = $2`, findingID, version)
	return err
}
