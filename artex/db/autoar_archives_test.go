package db

import "testing"

// A paused hunt keeps the status "running" in its row. Its archive says what the list of
// hunts said about it.
func TestArchiveSaysAPausedHuntWasPaused(t *testing.T) {
	d, err := Open(scratchDSN(t, "archive_status"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for status, want := range map[string]string{"running": "paused", "created": "paused", "done": "done", "failed": "failed", "timeout": "timeout"} {
		task, err := d.CreateTaskWithOptions("hunt", "goal", TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE tasks SET status=$2, paused=true WHERE id=$1`, task.ID, status); err != nil {
			t.Fatal(err)
		}
		job, err := d.QueueTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.OriginalStatus != want {
			t.Errorf("queued archive of a %s hunt says %q, want %q", status, job.OriginalStatus, want)
		}
		if item, err := d.GetTaskArchive(job.ID); err != nil || item == nil || item.OriginalStatus != want {
			t.Errorf("archive of a %s hunt = %+v %v, want %q", status, item, err, want)
		}
	}
}
