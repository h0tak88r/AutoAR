package db

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// A CVSS edit must not be acknowledged after the archive snapshot captured
// the finding: compaction deletes the live rows and restore would bring back
// the snapshot's vector, silently discarding the acknowledged edit (or
// resurrecting a cleared one). Like evidence writes, a CVSS patch is
// rejected while the task has a non-failed archive; a failed archive keeps
// the live rows authoritative, so the edit is allowed again.
func TestPatchFindingCVSSRejectedWhileTaskArchiving(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()

	const oldVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	const newVector = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"

	task, err := d.CreateTaskWithOptions("cvss-archive", "cvss archive guard", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	rec, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "test",
		VulnClass: "sqli", Name: "original", Severity: "high", Summary: "summary",
		CVSSVector: oldVector,
	})
	if err != nil {
		t.Fatal(err)
	}
	fid := rec.FindingID
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(snapshot.Tables["findings"], []byte(oldVector)) {
		t.Fatalf("snapshot findings do not carry the old vector: %s", snapshot.Tables["findings"])
	}

	str := func(s string) *string { return &s }
	// Setting a new vector, and clearing the old one, are both rejected
	// instead of acknowledged-then-discarded. A combined patch rolls back
	// whole: the severity must not change either.
	for _, patch := range []FindingPatch{
		{CVSSVector: str(newVector), Severity: str("low")},
		{CVSSVector: str("")},
	} {
		if _, found, _, err := d.PatchFinding(ctx, fid, patch); !errors.Is(err, ErrTaskArchiveState) || !found {
			t.Fatalf("PatchFinding during archive: found=%v err=%v, want true, ErrTaskArchiveState", found, err)
		}
	}
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v %v", f, err)
	}
	if f.CVSSVector != oldVector || f.Severity != "high" {
		t.Fatalf("rejected patch changed the finding: cvss=%q severity=%q", f.CVSSVector, f.Severity)
	}
	var nodeVector string
	if err := d.QueryRow(`SELECT COALESCE(n.payload->>'cvss_vector','')
		FROM exploration_nodes n JOIN findings f ON f.node_id=n.id WHERE f.id=$1`, fid).Scan(&nodeVector); err != nil {
		t.Fatal(err)
	}
	if nodeVector != oldVector {
		t.Fatalf("node payload cvss_vector = %q, want %q", nodeVector, oldVector)
	}

	// Compaction now deletes the live rows; the snapshot it publishes is
	// the version the operator last saw acknowledged.
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/cvss-archive-test.tar.zst", "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	if f, err := d.GetFinding(fid); err != nil || f != nil {
		t.Fatalf("live finding after compaction: %+v, %v", f, err)
	}

	// A failed archive leaves the live rows authoritative: the same edit
	// is allowed again (and a retry re-snapshots it).
	task2, err := d.CreateTaskWithOptions("cvss-archive-failed", "cvss archive guard", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task2.ID)
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task2.ID)
		_ = d.DeleteTask(task2.ID)
	})
	rec2, err := d.Exploration(task2.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID: task2.ID, ExplorationID: task2.ExplorationID, Worker: "test",
		VulnClass: "xss", Name: "second", Severity: "medium", Summary: "summary",
		CVSSVector: oldVector,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task2.ID, true); err != nil {
		t.Fatal(err)
	}
	archive2, err := d.QueueTaskArchive(task2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, archive2.ID, ArchiveFailed); err != nil {
		t.Fatal(err)
	}
	if _, found, _, err := d.PatchFinding(ctx, rec2.FindingID, FindingPatch{CVSSVector: str(newVector)}); err != nil || !found {
		t.Fatalf("PatchFinding after failed archive: found=%v err=%v, want true, nil", found, err)
	}
	if f, err := d.GetFinding(rec2.FindingID); err != nil || f == nil || f.CVSSVector != newVector {
		t.Fatalf("finding after failed-archive patch: %+v, %v", f, err)
	}
}
