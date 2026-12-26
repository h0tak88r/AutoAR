package db

import (
	"strings"
	"testing"
)

func TestArchiveRestoreKeepsRetests(t *testing.T) {
	d := openTargetDB(t)
	task := targetTask(t, d, TaskCreateOptions{})
	fid, err := d.AddFinding(task.ID, 0, "xss", "stored xss", "high", "sum", "ev", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	rt, _, _, err := d.CreateFindingRetest(t.Context(), fid, "check the fix")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(rt.ID, "stopped", "operator stopped"); err != nil {
		t.Fatal(err)
	}
	// This one is still active when the task is archived.
	active, _, _, err := d.CreateCleanRoomRetest(t.Context(), fid, CleanRoomRecord{})
	if err != nil {
		t.Fatal(err)
	}
	before, err := d.ListFindingRetests(fid)
	if err != nil || len(before) != 2 {
		t.Fatalf("before: %d retests, %v", len(before), err)
	}
	if _, err := d.Exec(`DELETE FROM conversations WHERE id=(SELECT conversation_id FROM finding_retests WHERE id=$1)`, rt.ID); err != nil {
		t.Fatal(err)
	}
	id, snap, records := archiveTargetTask(t, d, task.ID)
	if _, err := d.QueueTaskArchiveRestore(id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchiveWithLLMRecords(id, snap, 0, records); err != nil {
		t.Fatal(err)
	}
	if f, err := d.GetFinding(fid); err != nil || f == nil {
		t.Fatalf("finding not restored: %v %v", f, err)
	}
	runs, err := d.CleanRoomRuns(t.Context(), fid)
	if err != nil || len(runs) != 1 || !strings.Contains(runs[0].Record.Outcome, "archived during the run") {
		t.Fatalf("clean-room runs = %+v, %v", runs, err)
	}
	after, err := d.ListFindingRetests(fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 2 {
		t.Fatalf("after archive+restore: %d retests, want 2 (history lost)", len(after))
	}
	for _, r := range after {
		if r.Status != "stopped" || r.ID == active.ID && r.Error == "" || r.ID == rt.ID && r.Notes != "check the fix" {
			t.Errorf("restored retest = %+v", r)
		}
	}
}
