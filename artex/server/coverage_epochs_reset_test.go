package server

import (
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestResetSettledRunClearsCachedPlannerFrontierGate(t *testing.T) {
	t.Parallel()
	p := &agent.Planner{}
	s := &Server{
		taskAgents: map[string]*taskAgentBundle{
			"42": {pl: p},
		},
	}
	e := NewEngine(nil)
	e.SetFrontierGateResetter(s.resetTaskFrontierGate)

	// Calling reset for an uncached task must not panic or create a bundle.
	e.resetSettledRun("99")
	if _, exists := s.taskAgents["99"]; exists {
		t.Fatal("resetTaskFrontierGate must not construct a bundle for an uncached task")
	}

	var resetID string
	e.SetFrontierGateResetter(func(taskID string) {
		resetID = taskID
		s.resetTaskFrontierGate(taskID)
	})
	e.resetSettledRun("42")
	if resetID != "42" {
		t.Fatalf("expected resetSettledRun to invoke frontier gate resetter for task 42, got %q", resetID)
	}
}

// ApplyTaskAdmission atomically deletes persisted coverage epochs on terminal ->
// running revivals and keeps them on non-revive admissions.
func TestApplyTaskAdmissionResetsCoverageEpochsAtomicallyPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	m, pg := s.m, s.m.pg
	task, err := m.CreateTask("epoch revive", "revive clears persisted epochs atomically", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(id) })

	epochKey := "coverage.epochs." + task.ID
	seedEpoch := func() {
		t.Helper()
		if _, err := pg.Exec(`INSERT INTO settings(key, value) VALUES($1, '{"bounds":[1,2,3,4],"inputs":"x"}') ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, epochKey); err != nil {
			t.Fatal(err)
		}
	}
	epochCount := func() int {
		t.Helper()
		var n int
		if err := pg.QueryRow(`SELECT COUNT(*) FROM settings WHERE key=$1`, epochKey).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if _, err := pg.Exec(`UPDATE tasks SET status='running' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	seedEpoch()

	// Non-revive admission (running -> running) keeps the active epoch row.
	if err := m.ApplyTaskAdmission(task.ID, "running", "running", false, "resume", false, false, false); err != nil {
		t.Fatal(err)
	}
	if n := epochCount(); n != 1 {
		t.Fatalf("non-revive admission cleared coverage epochs: count=%d", n)
	}

	// Mark task done and revive via ApplyTaskAdmission: epochs must be cleared atomically.
	if won, err := m.SetTaskStatusGuarded(task.ID, "done", ""); err != nil || !won {
		t.Fatalf("set done won=%v err=%v", won, err)
	}
	if err := m.ApplyTaskAdmission(task.ID, "done", "running", false, "resume", false, false, false); err != nil {
		t.Fatal(err)
	}
	if n := epochCount(); n != 0 {
		t.Fatalf("revive admission left stale coverage epochs: count=%d", n)
	}
}
