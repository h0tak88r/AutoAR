package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const FindingRetestAgentKey = "retester"

// retestNoteSummaryRunes caps the retest summary copied into verification_note.
const retestNoteSummaryRunes = 200

// truncateRunes returns s trimmed to at most n runes, with an ellipsis when cut.
func truncateRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// maxNegativeControlRunes bounds the control appended to the retest evidence.
const maxNegativeControlRunes = 4000

// ErrRetestNegativeControlRequired rejects a conclusive verdict that has no
// control check behind it. The message is returned to the retest agent, so it
// says how to proceed.
var ErrRetestNegativeControlRequired = errors.New("negative_control is required for a reproduced or fixed verdict: run the equivalent benign/baseline check and record the request or command with its observed output; if no control could be run, record the verdict as inconclusive and state why")

var ErrRetestNotRunning = errors.New("this retest has ended or has not started; please start a new retest from the finding details")

// FindingRetest is an immutable historical test once its conversation turn ends.
// Snapshot is only loaded for the agent, never sent with the history list.
type FindingRetest struct {
	ID             int64           `json:"id"`
	FindingID      int64           `json:"finding_id"`
	ConversationID *int64          `json:"conversation_id"`
	Status         string          `json:"status"`
	Verdict        string          `json:"verdict"`
	Notes          string          `json:"notes"`
	Snapshot       json.RawMessage `json:"snapshot,omitempty"`
	Summary        string          `json:"summary"`
	Evidence       string          `json:"evidence"`
	Error          string          `json:"error"`
	CreatedAt      time.Time       `json:"created_at"`
	StartedAt      *time.Time      `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at"`
	WaitsFor       []string        `json:"waits_for,omitempty"` // retestsWaitFor
}

const retestCols = `id, finding_id, conversation_id, status, verdict, notes, summary, evidence, error, created_at, started_at, finished_at`

// ActiveFindingRetest is the small status payload polled by the findings list.
// Finding IDs use the same string representation as the findings API.
type ActiveFindingRetest struct {
	ID             int64    `json:"id"`
	FindingID      int64    `json:"finding_id,string"`
	ConversationID int64    `json:"conversation_id"`
	Status         string   `json:"status"`
	WaitsFor       []string `json:"waits_for,omitempty"` // retestsWaitFor
}

// retestsWaitFor is what running retests ask a person to approve, by conversation:
// the host and port, or the tool a rule asks about.
func (d *DB) retestsWaitFor(ctx context.Context) (map[int64][]string, error) {
	rows, err := d.QueryContext(ctx, `SELECT r.conversation_id, COALESCE(regexp_replace(p.target_key, ':0$', ''), 'the tool ' || p.tool_name)
FROM finding_retests r JOIN intercept_pending p ON p.conversation_id=r.conversation_id AND p.status='pending'
WHERE r.status='running' ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]string{}
	for rows.Next() {
		var id int64
		var what string
		if err := rows.Scan(&id, &what); err != nil {
			return nil, err
		}
		out[id] = append(out[id], what)
	}
	return out, rows.Err()
}

func (d *DB) ListActiveFindingRetests(ctx context.Context) ([]ActiveFindingRetest, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, conversation_id, status FROM finding_retests
	WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ActiveFindingRetest{}
	for rows.Next() {
		var item ActiveFindingRetest
		if err := rows.Scan(&item.ID, &item.FindingID, &item.ConversationID, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil || len(items) == 0 {
		return items, err
	}
	waits, err := d.retestsWaitFor(ctx)
	for i := range items {
		items[i].WaitsFor = waits[items[i].ConversationID]
	}
	return items, err
}

func scanRetest(row interface{ Scan(...any) error }) (*FindingRetest, error) {
	r := &FindingRetest{}
	err := row.Scan(&r.ID, &r.FindingID, &r.ConversationID, &r.Status, &r.Verdict, &r.Notes,
		&r.Summary, &r.Evidence, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// CreateFindingRetest atomically snapshots the source, creates its conversation
// and persists the first message. A finding row lock deduplicates simultaneous
// clicks across clients; an existing active run is returned without dispatching.
func (d *DB) CreateFindingRetest(ctx context.Context, findingID int64, notes string) (*FindingRetest, *Conversation, bool, error) {
	return d.createFindingRetest(ctx, findingID, notes, nil)
}

// createFindingRetest creates a clean-room retest (db/clean_room.go) when room
// is set.
func (d *DB) createFindingRetest(ctx context.Context, findingID int64, notes string, room *CleanRoomRecord) (*FindingRetest, *Conversation, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback()
	r, c, created, err := createFindingRetestTx(ctx, tx, findingID, notes, room)
	if err != nil || !created {
		return r, c, created, err
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, false, err
	}
	return r, c, true, nil
}

// createFindingRetestTx snapshots the source, creates its conversation and
// persists the initial message inside an existing transaction. It locks the
// finding row FOR UPDATE so concurrent callers deduplicate cleanly.
func createFindingRetestTx(ctx context.Context, tx *sql.Tx, findingID int64, notes string, room *CleanRoomRecord) (*FindingRetest, *Conversation, bool, error) {
	var title string
	var snapshot []byte
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
	jsonb_build_object('finding', to_jsonb(f)-'checks_seen', -- a column of v7.0.0 that nobody fills any more
	 'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id])), '[]'::jsonb),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID).Scan(&title, &snapshot)
	if err != nil {
		return nil, nil, false, err
	}
	r, err := scanRetest(tx.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
	if err != nil {
		return nil, nil, false, err
	}
	if r != nil {
		return r, nil, false, nil
	}
	// Keep the title within the same limit as ordinary conversations.
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	// The retest conversation takes the target gate and the Turbo mode of the finding's
	// task. Without the task there is no scope either, so every target needs an approval.
	// Pins are never copied: ScopeTargetPins reads those of the task.
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title,target_gate,turbo) VALUES ($1,$2,
	COALESCE((SELECT t.target_gate FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$3), true),
	COALESCE((SELECT t.turbo FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$3), false)) RETURNING `+convCols,
		FindingRetestAgentKey, fmt.Sprintf("Retest #%d · %s", findingID, title), findingID))
	if err != nil {
		return nil, nil, false, err
	}
	if room != nil {
		if snapshot, err = withCleanRoomRecord(snapshot, *room); err != nil {
			return nil, nil, false, err
		}
	}
	r, err = scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot) VALUES ($1,$2,$3,$4) RETURNING `+retestCols,
		findingID, c.ID, strings.TrimSpace(notes), snapshot))
	if err != nil {
		return nil, nil, false, err
	}
	msg := r.InitialMessage()
	if room != nil {
		msg = CleanRoomMessage
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, FindingRetestAgentKey, fmt.Sprintf("Please retest vulnerability #%d", findingID), msg)
	if err != nil {
		return nil, nil, false, err
	}
	return r, &c, true, nil
}

func (r *FindingRetest) InitialMessage() string {
	msg := fmt.Sprintf("Please retest vulnerability #%d. First call get_finding_retest_context to read the original evidence and constraints associated with this conversation, then perform targeted verification, and finally call record_finding_retest_result to save the conclusion.", r.FindingID)
	if r.Notes != "" {
		msg += "\n\nAdditional notes for this retest:\n" + r.Notes
	}
	return msg
}

func (d *DB) ListFindingRetests(findingID int64) ([]*FindingRetest, error) {
	rows, err := d.Query(`SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingRetest{}
	for rows.Next() {
		r, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, r := range out {
		if r.Status == "running" && r.ConversationID != nil {
			waits, err := d.retestsWaitFor(context.Background())
			if err != nil {
				return nil, err
			}
			r.WaitsFor = waits[*r.ConversationID]
		}
	}
	return out, nil
}

func (d *DB) FindingRetestForConversation(ctx context.Context, conversationID int64) (*FindingRetest, error) {
	r, err := scanRetest(d.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE conversation_id=$1`, conversationID))
	if err != nil || r == nil {
		return r, err
	}
	err = d.QueryRowContext(ctx, `SELECT snapshot FROM finding_retests WHERE id=$1`, r.ID).Scan(&r.Snapshot)
	return r, err
}

// FailPendingRetestForConversation seals a conversation's unfinished retest when
// the runner could not even load it — the retest ID is unknown on that path, so
// the conversation ID is the only handle. Without it a transient read error
// leaves the row 'pending' forever: the findings list keeps showing "retesting"
// and every later retest launch is deduped against a run that is not happening,
// with only a process restart (RecoverFindingRetests) able to clear it.
func (d *DB) FailPendingRetestForConversation(conversationID int64, reason string) error {
	_, err := d.Exec(`UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND status IN ('pending','running')`, conversationID, reason)
	return err
}

func (d *DB) StartFindingRetest(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordFindingRetestResult never accepts a finding ID: ownership comes from the
// runtime conversation. Identical retries are safe; a second verdict is refused.
// A reproduced or fixed verdict needs a negative control, which is stored as a
// section of the evidence. Only its presence is checked, not its content.
func (d *DB) RecordFindingRetestResult(ctx context.Context, conversationID int64, verdict, summary, evidence, negativeControl string) error {
	if verdict != "reproduced" && verdict != "fixed" && verdict != "inconclusive" {
		return errors.New("verdict must be reproduced / fixed / inconclusive")
	}
	summary, evidence = strings.TrimSpace(summary), strings.TrimSpace(evidence)
	if summary == "" || evidence == "" {
		return errors.New("summary and evidence must not be empty; when the result cannot be confirmed, describe the actual checks and the blocking reason")
	}
	negativeControl = strings.TrimSpace(negativeControl)
	if negativeControl == "" && verdict != "inconclusive" {
		return ErrRetestNegativeControlRequired
	}
	if len([]rune(negativeControl)) > maxNegativeControlRunes {
		return fmt.Errorf("negative_control exceeds maximum length of %d characters", maxNegativeControlRunes)
	}
	if negativeControl != "" {
		evidence += "\n\n### Equivalent negative control\n" + negativeControl
	}
	if len(summary) > 16000 || len(evidence) > 128000 {
		return errors.New("retest conclusion is too long (summary ≤ 16KB, evidence ≤ 128KB)")
	}
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4
	WHERE conversation_id=$1 AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))`, conversationID, verdict, summary, evidence)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrRetestNotRunning
	}
	return nil
}

// FinishFindingRetest seals the result. Cancellation/failure takes precedence
// over a staged verdict so an interrupted test cannot appear successfully fixed.
// Only a newly completed fixed verdict updates triage, in the same transaction.
func (d *DB) FinishFindingRetest(id int64, status, reason string) error {
	if status != "completed" && status != "failed" && status != "stopped" {
		return errors.New("invalid terminal retest status")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock the finding before the retest, matching creation and cascading deletion.
	var findingID int64
	err = tx.QueryRow(`SELECT f.id FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, id).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // Finding/retest already deleted.
	}
	if err != nil {
		return err
	}
	var finalStatus, verdict, summary string
	err = tx.QueryRow(`UPDATE finding_retests SET
	status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
	error=CASE WHEN $2='completed' AND verdict='' THEN 'Agent did not save the retest conclusion; please review the conversation and retest again' ELSE $3 END,
	finished_at=now() WHERE id=$1 AND status IN ('pending','running') RETURNING status,verdict,summary`, id, status, reason).Scan(&finalStatus, &verdict, &summary)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // A replay must not overwrite a later manual triage decision.
	}
	if err != nil {
		return err
	}
	// A completed reproduced/fixed retest is not S1 proof and must not move
	// verification. The retest record carries no bound proof traffic, no POE
	// level and no verbatim evidence quotes, so the S1 gate in
	// assessFindingVerification cannot run on it: a verdict plus a short
	// summary is not a receipt. Verification stays with update_finding_report,
	// which is the only path that runs the gate. The verdict stays recorded in
	// finding_retests; when the finding is not already verified the note
	// records why the status did not move. An inconclusive, failed or stopped
	// retest never downgrades anything. The human disposition (status) is not
	// touched here.
	if finalStatus == "completed" && (verdict == "reproduced" || verdict == "fixed") {
		note := fmt.Sprintf("retest #%d: %s (%s); verification unchanged: a retest verdict alone is not S1 proof (no bound proof traffic, POE level or verbatim quote recorded), verify with update_finding_report", id, verdict, truncateRunes(summary, retestNoteSummaryRunes))
		if _, err := tx.Exec(`UPDATE findings SET verification_note=$2
			WHERE id=$1 AND verification_status IN ('unverified','not_assessed','blocked') AND NOT starts_with(verification_note, $3)`, findingID, note, DecoyDoubt); err != nil {
			return err
		}
	}
	if finalStatus == "completed" && verdict == "fixed" {
		// Go through the notifying version, sharing the same semantics as a
		// manual status change on the details page.
		//
		// This used to be a bare UPDATE: when a retest verdict was "Fixed" the
		// status did change, but channels configured with on_status_change never
		// got a push — the status changed silently in the UI and operators only
		// found out by opening the platform. The status update and the push
		// event must be persisted together; SetFindingStatusTx internally
		// handles details like "do not register when the status is unchanged".
		// context.Background() is used: this whole function is the old ctx-free
		// style (d.Begin()/tx.QueryRow/tx.Exec) with no cancellation signal to
		// pass; bolting on a ctx parameter would drag in server-side call sites
		// and several tests, beyond the scope of this change.
		if _, _, _, _, err := setFindingStatusTx(context.Background(), tx, findingID, FindingFixed, d.decoyTrafficChecker()); err != nil {
			return err
		}
	}
	if finalStatus == "completed" {
		if err := syncLessonsForFindingTx(context.Background(), tx, findingID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (d *DB) RecoverFindingRetests() error {
	if _, err := d.Exec(`UPDATE finding_retests SET status='stopped', error='Server restarted; the retest was interrupted, please start it again', finished_at=now() WHERE status IN ('pending','running')`); err != nil {
		return err
	}
	if err := d.noteInterruptedCleanRooms(); err != nil {
		return err
	}
	return d.CloseRetestRequests(0)
}

// CloseRetestRequests denies, for the system, what a retest still asks a person to
// approve when nobody waits for it any more: the open requests of its conversation,
// or with 0 those of every retest.
func (d *DB) CloseRetestRequests(conversationID int64) error {
	const reason = "the retest that asked for this has ended; nothing was approved"
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT id, target_key IS NOT NULL FROM intercept_pending WHERE status='pending'
AND (conversation_id=$1 OR $1=0 AND conversation_id IN (SELECT conversation_id FROM finding_retests)) ORDER BY id FOR UPDATE`, conversationID)
	if err != nil {
		return err
	}
	defer rows.Close()
	target := map[int64]bool{}
	for rows.Next() {
		var id int64
		var isTarget bool
		if err := rows.Scan(&id, &isTarget); err != nil {
			return err
		}
		target[id] = isTarget
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for id, isTarget := range target {
		if isTarget {
			err = systemDenyTargetRequest(tx, id, reason)
		} else {
			_, err = resolveIntercept(tx, id, "denied", "deny", reason, "system", "", "")
		}
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RetestSourceTask is the task whose finding the conversation retests, or 0 for
// any other conversation.
func (d *DB) RetestSourceTask(conversationID int64) (int64, error) {
	return d.RetestSourceTaskContext(context.Background(), conversationID)
}

// RetestSourceTaskContext is RetestSourceTask honoring ctx.
func (d *DB) RetestSourceTaskContext(ctx context.Context, conversationID int64) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx, `SELECT COALESCE(f.task_id,0) FROM finding_retests r JOIN findings f ON f.id=r.finding_id
WHERE r.conversation_id=$1 ORDER BY r.id DESC LIMIT 1`, conversationID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}
