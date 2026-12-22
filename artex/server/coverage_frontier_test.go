package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// runPlannerLoop starts the planner loop of task and stops it when the test ends.
func (f *targetScopeFixture) runPlannerLoop(t *testing.T, task *Task) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.e.plannerLoop(ctx, task)
	}()
	t.Cleanup(func() {
		stop()
		<-done
	})
}

// newTaskWithMetGoal creates a task whose only goal is already met, the state
// prove_goal leaves behind when it closes the last goal of a task.
func (f *targetScopeFixture) newTaskWithMetGoal(t *testing.T, opts db.TaskCreateOptions) *Task {
	t.Helper()
	created, err := f.m.CreateTaskWithOptions("coverage stop rule probe", "probe goal", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	task, ok := f.m.Task(created.ID)
	if !ok {
		t.Fatal("task not found after creation")
	}
	goal, err := task.Store.AddGoal(map[string]any{"summary": "probe goal"}, "seed")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(goal, "met"); err != nil {
		t.Fatal(err)
	}
	return task
}

// A coverage-mode task whose goals are all met stays open while its frontier
// has uncovered cells: the planner loop plans for them instead of settling the
// task done. Once every cell is covered or waived, the same loop settles it.
func TestCoverageModeOpenFrontierKeepsTaskOpen(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTaskWithMetGoal(t, db.TaskCreateOptions{TaskMode: db.TaskModeCoverage})
	taskID := mustTaskID(t, task.ID)
	as := f.m.Assets()
	orders := db.CoverageEntry{Surface: "https://app.example.test/orders", RiskArea: "idor_bola", Outcome: db.OutcomeNeedsFollowUp}
	search := db.CoverageEntry{Surface: "https://app.example.test/search", RiskArea: "injection", Outcome: db.OutcomeNeedsFollowUp}
	for _, cell := range []db.CoverageEntry{orders, search} {
		if err := as.RecordCoverage(taskID, cell); err != nil {
			t.Fatal(err)
		}
	}

	probe := newScopeProbeProvider()
	f.usePlanner(probe)
	f.runPlannerLoop(t, task)
	task.Notify()
	waitUntil(t, "a planning round or a settled task", func() bool {
		return probe.turn.Load() > 0 || isTerminalStatus(f.m.TaskStatus(task.ID))
	})
	if st := f.m.TaskStatus(task.ID); isTerminalStatus(st) {
		t.Fatalf("task settled %q with 2 uncovered frontier cells", st)
	}
	waitUntil(t, "the planning round to finish", func() bool { return f.e.inflightCount(task.ID) == 0 })

	// One cell covered with evidence, the other waived by an operator: the
	// frontier is closed and the task settles.
	orders.Outcome, orders.Evidence = db.OutcomeNoIssueFound, "fact 1"
	if err := as.RecordCoverage(taskID, orders); err != nil {
		t.Fatal(err)
	}
	if rep, err := as.CoverageFrontierSummary(taskID, 1); err != nil || rep.OpenCount != 1 {
		t.Fatalf("after covering one cell: report=%+v err=%v, want 1 uncovered cell", rep, err)
	}
	waived, err := as.WaiveFrontierCells(taskID, []db.FrontierKey{{Surface: search.Surface, RiskArea: search.RiskArea}}, "accepted by the operator", "tester")
	if err != nil || waived != 1 {
		t.Fatalf("waive the last cell: waived=%d err=%v", waived, err)
	}
	task.Notify()
	waitUntil(t, "the covered task to settle done", func() bool { return f.m.TaskStatus(task.ID) == "done" })
}

// Goal mode keeps its behavior: a task with no open goal and no active intent
// settles done without a planning round, whatever its coverage ledger says.
func TestGoalModeNoOpenGoalStillSettlesDone(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTaskWithMetGoal(t, db.TaskCreateOptions{})
	followUp := db.CoverageEntry{Surface: "https://app.example.test/orders", RiskArea: "idor_bola", Outcome: db.OutcomeNeedsFollowUp}
	if err := f.m.Assets().RecordCoverage(mustTaskID(t, task.ID), followUp); err != nil {
		t.Fatal(err)
	}

	probe := newScopeProbeProvider()
	f.usePlanner(probe)
	f.runPlannerLoop(t, task)
	task.Notify()
	waitUntil(t, "the goal-mode task to settle done", func() bool { return f.m.TaskStatus(task.ID) == "done" })
	if n := probe.turn.Load(); n != 0 {
		t.Fatalf("goal mode ran %d model calls for a task with no open goal, want 0", n)
	}
}
