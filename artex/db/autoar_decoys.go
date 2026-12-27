package db

import (
	"context"
	"strconv"
)

// DecoyDoubt starts the note of a finding whose proof looks like bait, verified or not. AutoAR
// knows it by this (internal/api/hunt_engine_sync.go).
const DecoyDoubt = "The proof is suspected to be a decoy: "

// WriteShown is the note of an unverified finding whose proof shows a change with exact quotes.
// AutoAR knows it by this too.
const WriteShown = "POE L2 below L3: the proof shows the change, with its exact words"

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

// decoyLookDue is the setting of a task that is over and whose findings were not looked at for the
// last time yet. The id of the task follows.
const decoyLookDue = "autoar_decoy_look_due:"

// SetDecoyLookDue keeps the last look at a task's findings for the next start of the server, until
// it is done.
func (d *DB) SetDecoyLookDue(taskID int64, due bool) error {
	key := decoyLookDue + strconv.FormatInt(taskID, 10)
	if due {
		return d.SetSetting(key, "1")
	}
	_, err := d.Exec(`DELETE FROM settings WHERE key=$1`, key)
	return err
}

// DecoyLooksDue returns the tasks whose last look a stop of the server cut off.
func (d *DB) DecoyLooksDue() ([]int64, error) {
	rows, err := d.Query(`SELECT substr(key, length($1)+1)::bigint FROM settings WHERE starts_with(key, $1) ORDER BY 1`, decoyLookDue)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
