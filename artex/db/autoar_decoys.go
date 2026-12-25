package db

import "context"

// DecoyDoubt starts the note of a finding that is not verified because its proof looks like bait.
// AutoAR knows it by this (internal/api/hunt_engine_sync.go).
const DecoyDoubt = "The proof is suspected to be a decoy: "

// FindingVerdict is what the check of its proof says about a finding.
type FindingVerdict struct {
	FindingID, EvidenceVersion int64
	Status, Note               string
}

// FindingsToRecheck returns the findings of a task that have traffic, are not closed and
// whose proof was checked, or can be.
func (d *DB) FindingsToRecheck(ctx context.Context, taskID int64) ([]FindingVerdict, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, evidence_version, verification_status, verification_note FROM findings f
WHERE task_id=$1 AND verification_status IN ('verified','unverified') AND status IN ('pending','in_progress','confirmed','resolved')
  AND EXISTS (SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id=f.id) ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingVerdict
	for rows.Next() {
		var v FindingVerdict
		if err := rows.Scan(&v.FindingID, &v.EvidenceVersion, &v.Status, &v.Note); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ChangeVerdict replaces a verdict unless the finding got another one, or other evidence, meanwhile.
func (d *DB) ChangeVerdict(ctx context.Context, was FindingVerdict, status, note string) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE findings SET verification_status=$5, verification_note=$6
WHERE id=$1 AND evidence_version=$2 AND verification_status=$3 AND verification_note=$4`,
		was.FindingID, was.EvidenceVersion, was.Status, was.Note, status, note)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
