package db

import (
	"testing"
	"time"
)

// Activation stamps follow condition transitions: set when a condition
// becomes active on an enabled trigger, kept across unrelated edits, cleared
// on disable, and restamped on re-enable. A condition switched on later gets
// its own later stamp, and a tool-name change restamps the tool condition.
func TestTriggerActivationStamps(t *testing.T) {
	d, err := Open(scratchDSN(t, "trigger_stamps"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	tr, err := d.CreateTrigger(&AgentTrigger{
		AgentKey: "agent", Enabled: true, OnTaskCreate: true,
		TaskCreateMessage: "created",
	})
	if err != nil {
		t.Fatal(err)
	}
	if tr.TaskCreateEnabledAt == nil {
		t.Fatal("task-create stamp is nil for a condition created active")
	}
	if tr.FindingEnabledAt != nil || tr.ToolCallEnabledAt != nil {
		t.Fatalf("inactive conditions stamped: finding=%v tool=%v", tr.FindingEnabledAt, tr.ToolCallEnabledAt)
	}
	created := *tr.TaskCreateEnabledAt

	reload := func() *AgentTrigger {
		t.Helper()
		trs, err := d.ListTriggersFor("agent")
		if err != nil || len(trs) != 1 {
			t.Fatalf("ListTriggersFor = %v, %v", trs, err)
		}
		return trs[0]
	}
	update := func(mut func(*AgentTrigger)) *AgentTrigger {
		t.Helper()
		cur := reload()
		mut(cur)
		if err := d.UpdateTrigger(cur); err != nil {
			t.Fatal(err)
		}
		return reload()
	}

	// An unrelated edit keeps the stamp.
	got := update(func(cur *AgentTrigger) { cur.TaskCreateMessage = "edited" })
	if got.TaskCreateEnabledAt == nil || !got.TaskCreateEnabledAt.Equal(created) {
		t.Fatalf("stamp after message edit = %v, want %v", got.TaskCreateEnabledAt, created)
	}

	// Switching a second condition on stamps only that condition.
	time.Sleep(10 * time.Millisecond)
	got = update(func(cur *AgentTrigger) {
		cur.OnFinding = true
		cur.OnToolCall = true
		cur.ToolNames = []string{"WebFetch"}
	})
	if got.FindingEnabledAt == nil || !got.FindingEnabledAt.After(created) {
		t.Fatalf("finding stamp = %v, want after %v", got.FindingEnabledAt, created)
	}
	if got.ToolCallEnabledAt == nil {
		t.Fatal("tool-call stamp is nil after switching the condition on")
	}
	toolStamp := *got.ToolCallEnabledAt
	if !got.TaskCreateEnabledAt.Equal(created) {
		t.Fatalf("task-create stamp moved to %v, want %v", got.TaskCreateEnabledAt, created)
	}

	// Changing the selected tools restamps the tool condition.
	time.Sleep(10 * time.Millisecond)
	got = update(func(cur *AgentTrigger) { cur.ToolNames = []string{"WebFetch", "Bash"} })
	if got.ToolCallEnabledAt == nil || !got.ToolCallEnabledAt.After(toolStamp) {
		t.Fatalf("tool-call stamp after tool change = %v, want after %v", got.ToolCallEnabledAt, toolStamp)
	}

	// Disabling clears every stamp; re-enabling restamps active conditions.
	got = update(func(cur *AgentTrigger) { cur.Enabled = false })
	if got.TaskCreateEnabledAt != nil || got.FindingEnabledAt != nil || got.ToolCallEnabledAt != nil {
		t.Fatalf("stamps after disable: task=%v finding=%v tool=%v, want all nil",
			got.TaskCreateEnabledAt, got.FindingEnabledAt, got.ToolCallEnabledAt)
	}
	before := time.Now()
	got = update(func(cur *AgentTrigger) { cur.Enabled = true })
	if got.TaskCreateEnabledAt == nil || got.TaskCreateEnabledAt.Before(before.Add(-time.Second)) {
		t.Fatalf("task-create stamp after re-enable = %v, want a fresh stamp", got.TaskCreateEnabledAt)
	}
	if got.GoalEnabledAt != nil || got.TaskTimeoutEnabledAt != nil {
		t.Fatalf("inactive conditions stamped on re-enable: goal=%v timeout=%v", got.GoalEnabledAt, got.TaskTimeoutEnabledAt)
	}

	// A trigger created disabled carries no stamps until it is enabled.
	off, err := d.CreateTrigger(&AgentTrigger{
		AgentKey: "agent", Enabled: false, OnGoalMet: true, GoalMessage: "met",
	})
	if err != nil {
		t.Fatal(err)
	}
	if off.GoalEnabledAt != nil {
		t.Fatalf("goal stamp = %v for a trigger created disabled, want nil", off.GoalEnabledAt)
	}
	off.Enabled = true
	if err := d.UpdateTrigger(off); err != nil {
		t.Fatal(err)
	}
	trs, err := d.ListTriggersFor("agent")
	if err != nil || len(trs) != 2 {
		t.Fatalf("ListTriggersFor = %v, %v", trs, err)
	}
	if trs[1].GoalEnabledAt == nil {
		t.Fatal("goal stamp is nil after enabling a trigger created disabled")
	}
}

// A task created and committed while an enabling update is blocked on the
// trigger row lock was created while the trigger was still disabled, so it
// must not become eligible once the update lands. The activation stamp has
// to be captured after the lock is acquired: a stamp taken at transaction
// start (now()) predates the wait and the task, and the scheduler's
// at-or-after check would then fire for it.
func TestTriggerActivationStampAfterRowLockWait(t *testing.T) {
	dsn := scratchDSN(t, "trigger_lock_wait")
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tr, err := d.CreateTrigger(&AgentTrigger{
		AgentKey: "agent", Enabled: false, OnTaskCreate: true,
		TaskCreateMessage: "created",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Hold the trigger row lock so the enabling update blocks on it. The
	// update runs on its own single-connection pool so the test can observe
	// its backend waiting, which also proves its transaction has started.
	blocker, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err := blocker.Exec(`SELECT id FROM agent_triggers WHERE id=$1 FOR UPDATE`, tr.ID); err != nil {
		t.Fatal(err)
	}

	updater, updaterPID := openSingleConnectionTestDB(t, dsn)
	enable := *tr
	enable.Enabled = true
	done := make(chan error, 1)
	go func() { done <- updater.UpdateTrigger(&enable) }()
	if err := waitForBackendBlock(d, updaterPID, done); err != nil {
		t.Fatal(err)
	}

	// The trigger is still disabled in committed state while the update
	// waits. A task created and committed now predates activation.
	task, err := d.CreateTask("created while trigger disabled", "must not fire the trigger", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	if err := blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := waitForMutationResult(done); err != nil {
		t.Fatalf("enabling update: %v", err)
	}

	trs, err := d.ListTriggersFor("agent")
	if err != nil || len(trs) != 1 {
		t.Fatalf("ListTriggersFor = %v, %v", trs, err)
	}
	stamp := trs[0].TaskCreateEnabledAt
	if stamp == nil {
		t.Fatal("task-create stamp is nil after enabling")
	}
	if !stamp.After(task.CreatedAt) {
		t.Fatalf("task-create stamp = %v, want after task created at %v while the trigger was disabled", stamp, task.CreatedAt)
	}

	// The scheduler compares the event time against the stamp, so the task
	// event must read as occurring before activation.
	events, err := d.NewTasksSince(0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.TaskID == task.ID {
			found = true
			if !e.OccurredAt.Before(*stamp) {
				t.Fatalf("task event occurred at %v, want before activation stamp %v", e.OccurredAt, stamp)
			}
		}
	}
	if !found {
		t.Fatalf("task %d missing from NewTasksSince events %v", task.ID, events)
	}
}
