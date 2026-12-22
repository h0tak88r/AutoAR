package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// PatchFinding is all or nothing: an error in its last step must also undo the
// fields, the node mirror and the notification event written before it.
func TestPatchFindingRollsBackEveryFieldOnError(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()

	task, err := d.CreateTaskWithOptions("patch-finding", "test patch finding", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	rec, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "test",
		VulnClass: "sqli", Name: "original", Severity: "high", Summary: "summary",
	})
	if err != nil {
		t.Fatal(err)
	}
	fid := rec.FindingID
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, fid)
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, fid)
		_, _ = d.DeleteFinding(fid)
	})

	type state struct {
		row, node string
		events    int
	}
	read := func() (s state) {
		t.Helper()
		if err := d.QueryRow(`SELECT concat_ws('|', f.status, f.report_state, f.severity, f.name, f.vulnclass),
				n.payload::text, (SELECT count(*) FROM notification_events e WHERE e.finding_id=f.id)
			FROM findings f JOIN exploration_nodes n ON n.id=f.node_id WHERE f.id=$1`, fid).Scan(&s.row, &s.node, &s.events); err != nil {
			t.Fatal(err)
		}
		return s
	}
	str := func(s string) *string { return &s }
	patch := FindingPatch{
		Status: str(FindingConfirmed), ReportState: str(FindingReportSubmitted),
		Severity: str("low"), Name: str("renamed"), VulnClass: str("xss"),
	}

	before := read()
	injected := errors.New("injected lesson failure")
	prevHook := lessonSyncTxTestHook
	t.Cleanup(func() { lessonSyncTxTestHook = prevHook })
	lessonSyncTxTestHook = func(context.Context, *sql.Tx, int64) error { return injected }
	if _, _, notified, err := d.PatchFinding(ctx, fid, patch); !errors.Is(err, injected) || notified {
		t.Fatalf("PatchFinding: notified=%v err=%v, want the injected error", notified, err)
	}
	lessonSyncTxTestHook = prevHook
	if after := read(); after != before {
		t.Fatalf("failed patch left changes behind:\nbefore %+v\nafter  %+v", before, after)
	}

	from, found, notified, err := d.PatchFinding(ctx, fid, patch)
	if err != nil || !found || !notified || from != FindingPending {
		t.Fatalf("PatchFinding = %q, %v, %v, %v; want pending, true, true, nil", from, found, notified, err)
	}
	after := read()
	if want := "confirmed|submitted|low|renamed|xss"; after.row != want {
		t.Errorf("finding row = %q, want %q", after.row, want)
	}
	if after.events != before.events+1 {
		t.Errorf("notification events = %d, want %d", after.events, before.events+1)
	}
	var node sql.NullString
	if err := d.QueryRow(`SELECT concat_ws('|', n.payload->>'status', n.payload->>'report_state', n.payload->>'severity', n.payload->>'name', n.payload->>'vulnclass')
		FROM exploration_nodes n JOIN findings f ON f.node_id=n.id WHERE f.id=$1`, fid).Scan(&node); err != nil {
		t.Fatal(err)
	}
	if node.String != after.row {
		t.Errorf("node payload = %q, want the finding row %q", node.String, after.row)
	}

	// The event describes the finding as saved, not as it was before the patch.
	var raw []byte
	if err := d.QueryRow(`SELECT snapshot FROM notification_events WHERE finding_id=$1 AND kind=$2`, fid, notify.EventFindingStatusChanged).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var snap notify.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Severity != "low" || snap.Name != "renamed" || snap.VulnClass != "xss" {
		t.Errorf("event snapshot has old values: %+v", snap)
	}

	// Sending the same report stage again repairs a node copy that is behind.
	if _, err := d.Exec(`UPDATE exploration_nodes SET payload=payload-'report_state' WHERE id=(SELECT node_id FROM findings WHERE id=$1)`, fid); err != nil {
		t.Fatal(err)
	}

	// A patch without a status does not wait for the evidence lock.
	err = d.WithEvidenceTx(ctx, func(*sql.Tx) error {
		short, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, _, _, err := d.PatchFinding(short, fid, FindingPatch{ReportState: patch.ReportState})
		return err
	})
	if err != nil {
		t.Errorf("patch while the evidence lock is held: %v", err)
	}
	if got := read(); got != after {
		t.Errorf("same report stage did not repair the node:\ngot  %+v\nwant %+v", got, after)
	}

	if _, found, _, err := d.PatchFinding(ctx, 999999999, patch); err != nil || found {
		t.Errorf("PatchFinding(unknown id): found=%v err=%v, want false, nil", found, err)
	}
}
