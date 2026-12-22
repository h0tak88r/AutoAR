package db

import (
	"slices"
	"testing"
)

// AutoAR 7.1.0 and 7.1.1 switched the Dreamer on for every hunt, nobody chose it. Up to
// now it looked only at running hunts, so a finished one cost nothing any more. The
// upgrade must not start model calls for the hunts that had finished before it. Whoever
// wants them switches the Dreamer on again in that hunt.
func TestUpgradeStartsNoDreamerOnFinishedHunts(t *testing.T) {
	dsn := scratchDSN(t, "dreamer_finished")
	d, task := dreamerUpgradeTask(t, dsn, 50) // the last migration before ARTEX of 22 December
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// What server.brainstorm of v7.1.0 did when the hunt was made, its work, and its end.
	exec(`INSERT INTO task_dreamer_state(task_id,enabled) VALUES($1,true)`, task.ID)
	exec(`INSERT INTO activity(exploration_id,worker,kind,detail) SELECT $1,'worker-1','text','note '||n FROM generate_series(1,2000) n`, task.ExplorationID)
	exec(`UPDATE tasks SET status='done' WHERE id=$1`, task.ID)
	d.Close()

	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	due, err := d.DreamerDueTaskIDs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(due, task.ID) {
		t.Errorf("hunt %d finished before the upgrade and is due for the Dreamer", task.ID)
	}
	passes := 0
	for range DreamerDailyPassLimit + 1 {
		c, err := d.ClaimDreamerPass(t.Context(), task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if c == nil {
			break
		}
		passes++
		exec(`UPDATE task_dreamer_state SET next_at=now(),lease_until=NULL,lease_token='' WHERE task_id=$1`, task.ID) // five minutes later
	}
	if passes != 0 {
		t.Errorf("%d model calls on the first day for a hunt that had finished before the upgrade", passes)
	}

	// The switch is still theirs to use.
	if err := d.SetDreamerEnabled(t.Context(), task.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(t.Context(), task.ID, true); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE task_dreamer_state SET next_at=now(),lease_until=NULL,budget_day=CURRENT_DATE-1 WHERE task_id=$1`, task.ID)
	if c, err := d.ClaimDreamerPass(t.Context(), task.ID); err != nil || c == nil {
		t.Errorf("switched on by a person after the upgrade: %v %v", c, err)
	}
}
