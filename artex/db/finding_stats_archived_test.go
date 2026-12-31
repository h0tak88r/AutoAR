package db

import "testing"

// Archived tasks that only have findings in cold archives must still appear in
// the findings page task filter, next to live tasks, without duplicates.
func TestMergeArchivedFindingTaskOptions(t *testing.T) {
	t.Parallel()
	live := []FindingTaskOption{
		{ID: 2, Name: "live", Description: "live task", Count: 1},
		{ID: 3, Description: "deleted live task", Count: 2},
	}
	archived := []FindingTaskOption{
		{ID: 9, Name: "cold", Description: "archived task", Count: 4},
		{ID: 2, Name: "dup", Description: "must not be added again", Count: 7},
		{ID: 10, Name: "empty", Description: "no archived findings", Count: 0},
	}
	got := mergeArchivedFindingTaskOptions(live, archived)
	want := []FindingTaskOption{
		{ID: 2, Name: "live", Description: "live task", Count: 1},
		{ID: 3, Description: "deleted live task", Count: 2},
		{ID: 9, Name: "cold", Description: "archived task", Count: 4},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d options (%+v), want %d (%+v)", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("option %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// FindingStatsForCompany reads archived task options from the archive row so a
// task whose findings live only in a cold archive still reaches the filter.
func TestFindingStatsIncludesArchivedTaskOptions(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("finding stats archive fixture", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM tasks WHERE id=$1`, task.ID) })
	if _, err := d.Exec(`INSERT INTO task_archives(task_id,task_name,task_description,aggregate_stats)
VALUES ($1,$2,$3,$4::jsonb)`, task.ID, "cold task", "cold description", `{"finding_stats":{"total":3}}`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET archived_at=now(), deleted_at=now() WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	st, err := d.FindingStatsForCompany("")
	if err != nil {
		t.Fatal(err)
	}
	for _, opt := range st.Tasks {
		if opt.ID != task.ID {
			continue
		}
		if opt.Name != "cold task" || opt.Description != "cold description" || opt.Count != 3 {
			t.Fatalf("archived task option = %+v, want name cold task, description cold description, count 3", opt)
		}
		return
	}
	t.Fatalf("archived task %d is missing from the task filter options: %+v", task.ID, st.Tasks)
}
