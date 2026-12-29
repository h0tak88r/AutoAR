package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// A clean-room retest is a retest the server starts itself when a finding has
// passed the evidence check and would become verified: a session that is given
// the exchange to reproduce and nothing of the report reproduces it, and only
// then is the finding marked verified (server/clean_room.go). It is an ordinary
// row of finding_retests whose snapshot also holds the record below.

// CleanRoomPassed is the outcome of a clean-room retest that confirmed its
// finding. Any other outcome is the reason why it did not.
const CleanRoomPassed = "passed"

// CleanRoomSuperseded is the outcome of a run that a later report overtook. It
// says nothing about the finding.
const CleanRoomSuperseded = "a later report did not pass the evidence check"

// CleanRoomMessage opens the session. It names no finding.
const CleanRoomMessage = "Please reproduce one HTTP exchange in isolation. First call get_finding_retest_context: it returns the exchange, what its response must show, and the rules of this session. Then send it yourself, run a control, and finally call record_finding_retest_result to save the conclusion."

const cleanRoomNotes = "Started by the server: clean-room re-verification before the finding is marked verified."

// CleanRoomRecord is what the promotion of a finding depends on: the version of
// the evidence that passed the check, the level that was declared, and the
// quotes that were found in the bound responses.
type CleanRoomRecord struct {
	EvidenceVersion int64    `json:"evidence_version"`
	PoELevel        int      `json:"poe_level"`
	Quotes          []string `json:"quotes"`
	Outcome         string   `json:"outcome,omitempty"`
}

// CleanRoomRun is one clean-room retest of a finding.
type CleanRoomRun struct {
	RetestID int64
	Status   string
	Record   CleanRoomRecord
}

func withCleanRoomRecord(snapshot []byte, record CleanRoomRecord) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(snapshot, &fields); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	fields["clean_room"] = jsonbClean(raw)
	return json.Marshal(fields)
}

// CleanRoom returns the record of a clean-room retest, nil for any other. The
// snapshot must be loaded (FindingRetestForConversation).
func (r *FindingRetest) CleanRoom() *CleanRoomRecord {
	var snapshot struct {
		CleanRoom *CleanRoomRecord `json:"clean_room"`
	}
	if r == nil || json.Unmarshal(r.Snapshot, &snapshot) != nil {
		return nil
	}
	return snapshot.CleanRoom
}

// Active reports whether the retest has not ended.
func (r *FindingRetest) Active() bool { return r.Status == "pending" || r.Status == "running" }

// CreateCleanRoomRetest is CreateFindingRetest for a clean-room retest.
func (d *DB) CreateCleanRoomRetest(ctx context.Context, findingID int64, record CleanRoomRecord) (*FindingRetest, *Conversation, bool, error) {
	return d.createFindingRetest(ctx, findingID, cleanRoomNotes, &record)
}

// CleanRoomRuns lists the clean-room retests of a finding, newest first.
func (d *DB) CleanRoomRuns(ctx context.Context, findingID int64) ([]CleanRoomRun, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,status,snapshot->'clean_room' FROM finding_retests
		WHERE finding_id=$1 AND jsonb_typeof(snapshot->'clean_room')='object' ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CleanRoomRun
	for rows.Next() {
		var run CleanRoomRun
		var raw []byte
		if err := rows.Scan(&run.RetestID, &run.Status, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &run.Record); err != nil {
			return nil, err
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

// SupersedeCleanRoom keeps any unsettled clean-room retest of the finding
// (active, or finished but not yet settled) from promoting it: a later report
// did not pass the evidence check. Already-settled historical outcomes are
// preserved.
func (d *DB) SupersedeCleanRoom(ctx context.Context, findingID int64) error {
	_, err := d.ExecContext(ctx, `UPDATE finding_retests SET snapshot=jsonb_set(snapshot,'{clean_room,outcome}',to_jsonb($2::text))
		WHERE finding_id=$1 AND jsonb_typeof(snapshot->'clean_room')='object' AND COALESCE(snapshot->'clean_room'->>'outcome','')=''`, findingID, CleanRoomSuperseded)
	return err
}

// ErrEvidenceVersionMismatch is returned by ApplyReportVerification when a
// concurrent traffic edit changed findings.evidence_version between
// verification assessment and acquiring the finding lock.
var ErrEvidenceVersionMismatch = errors.New("finding evidence version changed during verification assessment")

// ApplyReportVerificationResult is the committed outcome of
// ApplyReportVerification. When a clean-room retest had to be started,
// ReservedRetest and ReservedConv are populated from the same transaction that
// committed the hold, so any later report save sees and can supersede the
// pending retest before its worker goroutine even begins.
type ApplyReportVerificationResult struct {
	Status          string
	Note            string
	EvidenceVersion int64
	ReservedRetest  *FindingRetest
	ReservedConv    *Conversation
	Held            bool
}

// ApplyReportVerification records the verification result of a saved report
// atomically against the finding's current clean-room retest state. It locks
// the finding row and then its clean-room retests (matching SettleCleanRoom's
// lock order), so:
//   - when expectedVersion is non-nil and does not match the locked finding's
//     current evidence_version, it returns ErrEvidenceVersionMismatch without
//     writing, so a stale assessment can never be tagged with a newer version;
//   - a failing evidence check supersedes any active or completed-but-unsettled
//     clean-room run in the same transaction as writing unverified;
//   - a passing evidence check evaluates decideCleanRoom against the locked
//     finding and retest rows, reserving any new clean-room retest row inside
//     the same transaction before releasing the lock;
//   - RSI lessons for the finding's task are synchronized in the same
//     READ COMMITTED transaction under the per-task lesson advisory lock (taken
//     after the finding/retest row locks), so downgrading verification withdraws
//     stale machine-verified evidence atomically and concurrent report saves on
//     sibling findings cannot restore withdrawn evidence from a stale snapshot.
func (d *DB) ApplyReportVerification(ctx context.Context, findingID int64, expectedVersion *int64, status string, poe int, note string, decideCleanRoom func(finding *DBFinding, runs []CleanRoomRun) (status, note string, reserve *CleanRoomRecord)) (*ApplyReportVerificationResult, error) {
	if !ValidVerificationStatus(status) {
		return nil, fmt.Errorf("invalid verification status %q", status)
	}
	if poe < 0 || poe > 4 {
		return nil, fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var current DBFinding
	err = tx.QueryRowContext(ctx, `SELECT id,severity,evidence_version,verification_status,verification_note FROM findings WHERE id=$1 FOR UPDATE`, findingID).
		Scan(&current.ID, &current.Severity, &current.EvidenceVersion, &current.VerificationStatus, &current.VerificationNote)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	}
	if err != nil {
		return nil, err
	}
	if expectedVersion != nil && current.EvidenceVersion != *expectedVersion {
		return nil, ErrEvidenceVersionMismatch
	}
	out := &ApplyReportVerificationResult{
		Status:          status,
		Note:            note,
		EvidenceVersion: current.EvidenceVersion,
	}
	if status != VerificationVerified {
		if _, err := tx.ExecContext(ctx, `UPDATE finding_retests SET snapshot=jsonb_set(snapshot,'{clean_room,outcome}',to_jsonb($2::text))
			WHERE finding_id=$1 AND jsonb_typeof(snapshot->'clean_room')='object' AND COALESCE(snapshot->'clean_room'->>'outcome','')=''`, findingID, CleanRoomSuperseded); err != nil {
			return nil, err
		}
	} else if decideCleanRoom != nil {
		rows, err := tx.QueryContext(ctx, `SELECT id,status,snapshot->'clean_room' FROM finding_retests
			WHERE finding_id=$1 AND jsonb_typeof(snapshot->'clean_room')='object' ORDER BY id DESC FOR UPDATE`, findingID)
		if err != nil {
			return nil, err
		}
		var runs []CleanRoomRun
		for rows.Next() {
			var run CleanRoomRun
			var raw []byte
			if err := rows.Scan(&run.RetestID, &run.Status, &raw); err != nil {
				rows.Close()
				return nil, err
			}
			if err := json.Unmarshal(raw, &run.Record); err != nil {
				rows.Close()
				return nil, err
			}
			runs = append(runs, run)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
		var reserve *CleanRoomRecord
		out.Status, out.Note, reserve = decideCleanRoom(&current, runs)
		if !ValidVerificationStatus(out.Status) {
			return nil, fmt.Errorf("invalid verification status %q", out.Status)
		}
		if out.Status == VerificationUnverified {
			out.Held = true
		}
		if out.Status != VerificationVerified {
			if _, err := tx.ExecContext(ctx, `UPDATE finding_retests SET snapshot=jsonb_set(snapshot,'{clean_room,outcome}',to_jsonb($2::text))
				WHERE finding_id=$1 AND jsonb_typeof(snapshot->'clean_room')='object' AND COALESCE(snapshot->'clean_room'->>'outcome','')=''`, findingID, CleanRoomSuperseded); err != nil {
				return nil, err
			}
		}
		if reserve != nil {
			retest, conv, created, err := createFindingRetestTx(ctx, tx, findingID, cleanRoomNotes, reserve)
			if err != nil {
				return nil, err
			}
			if created {
				out.ReservedRetest = retest
				out.ReservedConv = conv
				out.Note = fmt.Sprintf("clean-room re-verification requested (retest #%d)", retest.ID)
			} else {
				out.Note = fmt.Sprintf("clean-room re-verification not started: retest #%d of this finding has not ended; save the report again after it", retest.ID)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET verification_status=$2, poe_level=$3, verification_note=$4 WHERE id=$1`,
		findingID, out.Status, poe, out.Note); err != nil {
		return nil, err
	}
	if err := syncLessonsForFindingTx(ctx, tx, findingID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// SetFindingVerificationNoteIfUnverified updates the verification note and POE
// level only while the finding is still unverified, so a clean-room startup
// note cannot overwrite a concurrent settlement that already promoted it.
func (d *DB) SetFindingVerificationNoteIfUnverified(findingID int64, poe int, note string) (bool, error) {
	if poe < 0 || poe > 4 {
		return false, fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	res, err := d.Exec(`UPDATE findings SET poe_level=$2, verification_note=$3 WHERE id=$1 AND verification_status=$4`,
		findingID, poe, note, VerificationUnverified)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// SettleCleanRoom ends a finished clean-room retest once. With passed, the
// finding becomes verified, unless it changed since the check: its evidence is
// another version, or it was closed. Otherwise the finding stays unverified and
// its note says why. detail is that reason, or what a passed run could not
// check. A finding whose verification is anything but unverified is left alone.
func (d *DB) SettleCleanRoom(ctx context.Context, retestID int64, passed bool, detail string) (bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var findingID, version int64
	var status string
	err = tx.QueryRowContext(ctx, `SELECT f.id,f.evidence_version,f.status FROM findings f
		WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, retestID).Scan(&findingID, &version, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // Finding or retest deleted.
	}
	if err != nil {
		return false, err
	}
	var raw []byte
	var active bool
	if err := tx.QueryRowContext(ctx, `SELECT snapshot->'clean_room',status IN ('pending','running') FROM finding_retests WHERE id=$1 FOR UPDATE`, retestID).Scan(&raw, &active); err != nil {
		return false, err
	}
	var record CleanRoomRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return false, err
	}
	if active {
		return false, errors.New("the retest has not ended")
	}
	if record.Outcome != "" {
		return false, nil // Settled already, or superseded: the later report wrote the note.
	}
	switch {
	case !passed:
	case version != record.EvidenceVersion:
		passed, detail = false, "the evidence of the finding changed during the run; save the report again to start another"
	case FindingStatusInvalidatesGoal(status) || status == FindingFixed || status == FindingResolved:
		passed, detail = false, "the finding was closed during the run"
	}
	verification, outcome := VerificationUnverified, truncateRunes(utf8Clean(detail), retestNoteSummaryRunes)
	note := fmt.Sprintf("clean-room retest #%d did not confirm the finding: %s", retestID, outcome)
	if passed {
		verification, note = VerificationVerified, fmt.Sprintf("confirmed by clean-room retest #%d", retestID)
		if outcome != "" {
			note += " (" + outcome + ")"
		}
		outcome = CleanRoomPassed
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_retests SET snapshot=jsonb_set(snapshot,'{clean_room,outcome}',to_jsonb($2::text)) WHERE id=$1`, retestID, outcome); err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE findings SET verification_status=$2,verification_note=$3,poe_level=$4 WHERE id=$1 AND verification_status=$5`,
		findingID, verification, note, record.PoELevel, VerificationUnverified)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return passed && n == 1, tx.Commit()
}

// noteInterruptedCleanRooms settles the clean-room retests a restart stopped, so
// that their findings say why they are still unverified.
func (d *DB) noteInterruptedCleanRooms() error {
	return settleStoppedCleanRooms(d, "the server restarted during the run; save the report again to start another", nil)
}

// settleStoppedCleanRooms records reason as the outcome of the stopped clean-room
// retests that have none, and in the note of their findings. A nil ids covers all.
func settleStoppedCleanRooms(tx interface {
	Exec(query string, args ...any) (sql.Result, error)
}, reason string, ids []int64) error {
	_, err := tx.Exec(`WITH stopped AS (
		UPDATE finding_retests SET snapshot=jsonb_set(snapshot,'{clean_room,outcome}',to_jsonb($1::text))
		WHERE status='stopped' AND ($2::bigint[] IS NULL OR id=ANY($2::bigint[])) AND jsonb_typeof(snapshot->'clean_room')='object' AND COALESCE(snapshot->'clean_room'->>'outcome','')=''
		RETURNING id,finding_id,snapshot->'clean_room'->>'outcome' AS outcome)
	UPDATE findings f SET verification_note='clean-room retest #'||s.id||' did not confirm the finding: '||s.outcome
	FROM stopped s WHERE f.id=s.finding_id AND f.verification_status='unverified'`, reason, ids)
	return err
}
