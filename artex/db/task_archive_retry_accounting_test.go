package db

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func archiveTestWarnings(t *testing.T, item *TaskArchive) []string {
	t.Helper()
	var out []string
	if len(item.Warnings) > 0 {
		if err := json.Unmarshal(item.Warnings, &out); err != nil {
			t.Fatalf("warnings %s: %v", item.Warnings, err)
		}
	}
	return out
}

// A warning describes the attempt that produced it. A retry starts a new
// attempt, so the operator must not see the previous attempt's cleanup warnings
// attached to a run that never produced them.
func TestArchiveRetryClearsStaleWarnings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := context.Background()
	task, err := d.CreateTaskWithContext(ctx, "retry warnings", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchive(task.ID); err != nil {
		t.Fatal(err)
	}
	job, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || job == nil {
		t.Fatalf("claim: %+v err=%v", job, err)
	}
	if err := d.AppendTaskArchiveWarning(job.ID, "cleaning the exclusive traffic hot store failed"); err != nil {
		t.Fatal(err)
	}
	if err := d.FailTaskArchiveJob(job.ID, Archiving, errors.New("upload failed")); err != nil {
		t.Fatal(err)
	}
	retried, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := archiveTestWarnings(t, retried); len(got) != 0 {
		t.Fatalf("a retried archive kept the previous attempt's warnings: %v", got)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil {
		t.Fatalf("claim after retry: %+v err=%v", claimed, err)
	}
	if got := archiveTestWarnings(t, claimed); len(got) != 0 {
		t.Fatalf("the claimed retry kept the previous attempt's warnings: %v", got)
	}
}

// The same staleness applies one step earlier: a restore or a delete queued
// against a ready archive must not inherit the archive's own warnings.
func TestRestoreAndDeleteRequeueClearStaleWarnings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithContext(context.Background(), "requeue warnings", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	job, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	markReady := func() {
		if _, err := d.Exec(`UPDATE task_archives SET state=$2, phase='', progress=100, error='',
warnings=jsonb_build_array('archive completed, but cleaning the exclusive traffic hot store failed')
WHERE id=$1`, job.ID, ArchiveReady); err != nil {
			t.Fatal(err)
		}
	}
	markReady()
	restoring, err := d.QueueTaskArchiveRestore(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := archiveTestWarnings(t, restoring); len(got) != 0 {
		t.Fatalf("a queued restore kept the archive's warnings: %v", got)
	}
	markReady()
	deleting, err := d.QueueTaskArchiveDelete(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := archiveTestWarnings(t, deleting); len(got) != 0 {
		t.Fatalf("a queued delete kept the archive's warnings: %v", got)
	}
}

// A worker that reaches a progress step after the job finished must not relabel
// the finished job with a running phase.
func TestLateProgressDoesNotOverwriteAFinishedJob(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := context.Background()
	task, err := d.CreateTaskWithContext(ctx, "late progress", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchive(task.ID); err != nil {
		t.Fatal(err)
	}
	job, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || job == nil {
		t.Fatalf("claim: %+v err=%v", job, err)
	}
	// A running job does record its progress.
	if err := d.UpdateTaskArchiveProgress(job.ID, "compact_traffic", 68); err != nil {
		t.Fatal(err)
	}
	running, err := d.GetTaskArchive(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if running.Phase != "compact_traffic" || running.Progress != 68 {
		t.Fatalf("progress on a running job was dropped: %+v", running)
	}
	if err := d.FailTaskArchiveJob(job.ID, Archiving, errors.New("upload failed")); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateTaskArchiveProgress(job.ID, "upload_and_verify", 65); err != nil {
		t.Fatal(err)
	}
	failed, err := d.GetTaskArchive(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if failed.Phase != "failed" {
		t.Fatalf("a late progress write relabelled a failed job as %q", failed.Phase)
	}
	if failed.State != ArchiveFailed {
		t.Fatalf("late progress changed the job state to %q", failed.State)
	}
}
