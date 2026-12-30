package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// parkedTask returns a task with a one hour limit that ran for 50 minutes and
// was paused that long ago, so ten minutes of its budget are left.
func parkedTask(t *testing.T, m *Manager, ago time.Duration) (*Task, int64) {
	t.Helper()
	task, err := m.CreateTask("paused budget", "keep the remaining time", nil, 3600, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, id)
		_ = m.pg.DeleteTask(id)
	})
	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET status='running' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET paused_at=now()-make_interval(secs=>$2),
 first_run_at=now()-make_interval(secs=>$2)-interval '50 minutes',
 deadline_at=now()-make_interval(secs=>$2)+interval '10 minutes' WHERE id=$1`, id, ago.Seconds()); err != nil {
		t.Fatal(err)
	}
	return task, id
}

func budgetLeft(t *testing.T, d *db.DB, id int64) time.Duration {
	t.Helper()
	var secs float64
	if err := d.QueryRow(`SELECT extract(epoch FROM deadline_at-now())::float8 FROM tasks WHERE id=$1`, id).Scan(&secs); err != nil {
		t.Fatal(err)
	}
	return time.Duration(secs * float64(time.Second)).Round(time.Second)
}

func resumeParked(t *testing.T, m *Manager, id string) {
	t.Helper()
	if err := m.ApplyTaskAdmission(id, "running", "running", false, "resume", false, false, true); err != nil {
		t.Fatal(err)
	}
}

// Extending a paused task adds the extension only, not the time it was paused.
func TestExtendPausedTaskAddsOnlyTheExtension(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	task, id := parkedTask(t, s.m, 10*time.Hour)

	req := httptest.NewRequest("POST", "/api/tasks/"+task.ID+"/extend", strings.NewReader(`{"seconds":900}`))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.extendTaskHandler(rec, req)
	if rec.Code != 200 {
		t.Fatalf("extend = %d %s", rec.Code, rec.Body)
	}
	resumeParked(t, s.m, task.ID)
	if left := budgetLeft(t, s.m.pg, id); (left - 25*time.Minute).Abs() > 30*time.Second {
		t.Fatalf("10m were left when the task was paused, +15m was added: time left after resume = %s, want 25m", left)
	}
}

// The time a paused task spends in the archive does not count as running time
// that has to be given back.
func TestArchiveRestoreKeepsPausedBudget(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	d := s.m.pg
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	// Paused four minutes ago, so the archive stores six minutes.
	task, id := parkedTask(t, s.m, 4*time.Minute)
	archive, err := d.QueueTaskArchive(id)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("archive claim = %+v, %v", claimed, err)
	}
	var records bytes.Buffer
	snapshot, err := d.SnapshotTaskArchiveWithLLMRecords(id, &records)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/paused-budget.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	// Ten days in cold storage: move the archived times back instead of waiting.
	// The row that stays behind gets another pause time, which must not count.
	if _, err := d.Exec(`UPDATE tasks SET paused_at=paused_at-interval '20 days' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(snapshot.Tables["tasks"], &rows); err != nil || len(rows) != 1 {
		t.Fatalf("archived task rows = %d, %v", len(rows), err)
	}
	for _, col := range []string{"first_run_at", "paused_at", "deadline_at"} {
		at, err := time.Parse(time.RFC3339Nano, fmt.Sprint(rows[0][col]))
		if err != nil {
			t.Fatalf("archived %s: %v", col, err)
		}
		rows[0][col] = at.AddDate(0, 0, -10)
	}
	if snapshot.Tables["tasks"], err = json.Marshal(rows); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	job, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || job == nil || job.ID != archive.ID {
		t.Fatalf("restore claim = %+v, %v", job, err)
	}
	if _, err := d.RestoreTaskArchiveWithLLMRecords(archive.ID, snapshot, job.RemainingTimeoutSeconds, &records); err != nil {
		t.Fatal(err)
	}
	resumeParked(t, s.m, task.ID)
	if left := budgetLeft(t, d, id); (left - 10*time.Minute).Abs() > 30*time.Second {
		t.Fatalf("10m were left when the task was paused: time left after archive, restore and resume = %s, want 10m", left)
	}
}
