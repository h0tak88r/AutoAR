package db

import (
	"testing"
	"time"
)

func TestHuntRecoverSQLite(t *testing.T) {
	huntStoreSQLite(t)
	huntRecoverContract(t)
	huntColumnsUpgrade(t)
}

func TestHuntRecoverPostgres(t *testing.T) {
	huntRunsPostgres(t)
	huntRecoverContract(t)
	huntColumnsUpgrade(t)
}

func TestHuntCoverageRunSQLite(t *testing.T) {
	huntStoreSQLite(t)
	huntCoverageRunContract(t)
}

func TestHuntCoverageRunPostgres(t *testing.T) {
	huntStorePostgres(t)
	huntCoverageRunContract(t)
}

func huntRecoverContract(t *testing.T) {
	t.Helper()
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	st := func(s string) *string { return &s }
	mk := func(status string) (*HuntRun, *HuntNode) {
		t.Helper()
		run, err := CreateRun(HuntRun{Target: "app.example.com"})
		ck(err)
		n, err := AddNode(HuntNode{RunID: run.ID, Kind: NodeIntent, Title: "check"})
		ck(err)
		_, err = ClaimNextIntent(run.ID, "w1")
		ck(err)
		ck(SetRunStatus(run.ID, status))
		return run, n
	}
	want := func(id, status, reason string) {
		t.Helper()
		if r, _ := GetRun(id); r == nil || r.Status != status || r.StatusReason != reason {
			t.Fatalf("run = %+v, want %s / %q", r, status, reason)
		}
	}

	dead, intent := mk(RunRunning)
	paused, orphan := mk(RunPaused) // paused, but its intent was left behind
	done, _ := mk(RunDone)

	// Without resuming: paused with the reason, nothing to continue.
	n, wait, err := RecoverInterruptedRuns(false)
	ck(err)
	if n != 1 || len(wait) != 0 {
		t.Fatalf("recovered %d, waiting %d, want 1 and 0", n, len(wait))
	}
	want(dead.ID, RunPaused, RunReasonRestart)
	want(paused.ID, RunPaused, "")
	want(done.ID, RunDone, "")
	for _, id := range []string{intent.ID, orphan.ID} {
		if h, _ := GetNode(id); h.Status != NodeQueued || h.Worker != "" {
			t.Errorf("intent not back in the queue: %+v", h)
		}
	}
	if ok, err := ClaimAutoResume(dead.ID); ok || err != nil {
		t.Fatalf("a run that does not wait was resumed: %v %v", ok, err)
	}

	// Resuming: at most 3 times in a row without progress.
	for i := 1; i <= 3; i++ {
		ck(SetRunStatus(dead.ID, RunRunning))
		_, wait, err = RecoverInterruptedRuns(true)
		ck(err)
		if len(wait) != 1 || wait[0].ID != dead.ID {
			t.Fatalf("waiting = %+v", wait)
		}
		want(dead.ID, RunPaused, RunReasonRestartResumes)
		// New queued intents are not progress.
		_, err = AddNode(HuntNode{RunID: dead.ID, Kind: NodeIntent, Title: "planned again"})
		ck(err)
		if ok, err := ClaimAutoResume(dead.ID); !ok || err != nil {
			t.Fatalf("resume %d refused: %v", i, err)
		}
	}
	// A run marked by an earlier boot that never got to it is still found.
	if _, wait, _ = RecoverInterruptedRuns(true); len(wait) != 1 {
		t.Fatal("a run still waiting from the last boot was forgotten")
	}
	if ok, _ := ClaimAutoResume(dead.ID); ok {
		t.Fatal("resumed a fourth time without progress")
	}
	want(dead.ID, RunPaused, RunReasonRestartGivenUp)

	// A run that did nothing for a long time is paused, not started again.
	old, stale := mk(RunRunning)
	c, err := huntRunsDB()
	ck(err)
	weekAgo := time.Now().Add(-7 * 24 * time.Hour).Unix()
	ck(c.exec(`UPDATE hunt_runs SET updated_at = ? WHERE id = ?`, weekAgo, old.ID))
	ck(c.exec(`UPDATE hunt_nodes SET updated_at = ? WHERE run_id = ?`, weekAgo, old.ID))
	n, wait, err = RecoverInterruptedRuns(true)
	ck(err)
	if n != 1 || len(wait) != 0 {
		t.Fatalf("recovered %d, waiting %+v, want only the week-old run and none", n, wait)
	}
	want(old.ID, RunPaused, RunReasonRestart)
	if h, _ := GetNode(stale.ID); h.Status != NodeQueued {
		t.Errorf("intent of the old run not back in the queue: %+v", h)
	}
	// A long check counts as work, though the run itself was not touched since.
	busy, _ := mk(RunRunning)
	ck(c.exec(`UPDATE hunt_runs SET updated_at = ? WHERE id = ?`, weekAgo, busy.ID))
	if _, wait, _ = RecoverInterruptedRuns(true); len(wait) != 1 || wait[0].ID != busy.ID {
		t.Fatalf("a run with a check in progress does not continue: %+v", wait)
	}
	ck(SetRunStatus(busy.ID, RunPaused))

	// A finished check is progress and starts the count again; so does a person.
	ck(UpdateNode(intent.ID, HuntNodeEdit{Status: st(NodeDone)}))
	ck(SetRunStatusReason(dead.ID, RunPaused, RunReasonRestartResumes))
	if ok, _ := ClaimAutoResume(dead.ID); !ok {
		t.Fatal("refused although a check was finished")
	}
	for range 2 {
		_, _ = ClaimAutoResume(dead.ID)
	}
	ck(ResetAutoResumes(dead.ID))
	if ok, _ := ClaimAutoResume(dead.ID); !ok {
		t.Fatal("refused after a person started it")
	}

	// Stop on a run nobody executes; stopping also cancels a waiting resume.
	if ok, err := ReleaseRun(dead.ID); !ok || err != nil {
		t.Fatalf("waiting run not stopped: %v", err)
	}
	want(dead.ID, RunPaused, "")
	if ok, _ := ClaimAutoResume(dead.ID); ok {
		t.Fatal("a stopped run resumed by itself")
	}
	if ok, _ := ReleaseRun(done.ID); ok {
		t.Error("a finished run was stopped")
	}
	want(done.ID, RunDone, "")
	if ok, err := ReleaseRun("no-such-run"); ok || err != nil {
		t.Errorf("unknown run: %v %v", ok, err)
	}

	// Models: unknown stays unknown, old fixed labels are marked.
	for model, w := range map[string][2]string{
		"":                                     {ModelUnknown, ""},
		ModelNone:                              {ModelNone, ""},
		"acme/real-1":                          {"acme/real-1", ""},
		"deepseek-ai/DeepSeek-V4.1-Flash-1214": {"deepseek-ai/DeepSeek-V4.1-Flash-1214", ModelNoteConfigured},
	} {
		h, err := AddNode(HuntNode{RunID: done.ID, Kind: NodeFact, Title: "f", Model: model})
		ck(err)
		got, _ := GetNode(h.ID)
		if h.Model != w[0] || got.Model != w[0] || got.ModelNote != w[1] {
			t.Errorf("model %q → %q / %q, want %v", model, got.Model, got.ModelNote, w)
		}
	}
	ck(UpdateNode(intent.ID, HuntNodeEdit{ValidatorModel: st("acme/judge")}))
	if h, _ := GetNode(intent.ID); h.ValidatorModel != "acme/judge" {
		t.Errorf("validator model = %q", h.ValidatorModel)
	}
}

// A database from before the new columns keeps working.
func huntColumnsUpgrade(t *testing.T) {
	t.Helper()
	run, err := CreateRun(HuntRun{Target: "old.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := huntRunsDB()
	if err != nil {
		t.Fatal(err)
	}
	for _, col := range []string{"hunt_runs DROP COLUMN status_reason", "hunt_runs DROP COLUMN auto_resumes",
		"hunt_runs DROP COLUMN auto_resume_mark", "hunt_nodes DROP COLUMN validator_model"} {
		if err := c.exec("ALTER TABLE " + col); err != nil {
			t.Fatal(err)
		}
	}
	huntRunsReadyOn = nil // as after a restart with the new version
	if r, err := GetRun(run.ID); err != nil || r == nil || r.StatusReason != "" {
		t.Fatalf("old run unreadable: %+v %v", r, err)
	}
	if _, err := AddNode(HuntNode{RunID: run.ID, Kind: NodeGoal, Title: "g"}); err != nil {
		t.Fatal(err)
	}
}

func huntCoverageRunContract(t *testing.T) {
	t.Helper()
	rec := func(area, result, runID string) *HuntCoverage {
		t.Helper()
		h, _, err := RecordHuntCoverage(HuntCoverage{Host: "api.example.com", Area: area, Class: "idor", Result: result, RunID: runID})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	ofRun := func(id string) map[string]bool {
		t.Helper()
		rows, total, err := ListHuntCoverage(HuntCoverageFilter{RunID: id})
		if err != nil || total != len(rows) {
			t.Fatalf("list: %d rows, total %d, %v", len(rows), total, err)
		}
		out := map[string]bool{}
		for _, r := range rows {
			out[r.Area] = true
		}
		return out
	}
	rec("/a", CoverageClean, "")
	rec("/b", CoverageClean, "run-1")
	rec("/c", CoverageFinding, "")
	if got := ofRun("run-1"); len(got) != 1 || !got["/b"] {
		t.Fatalf("run-1 = %v", got)
	}
	// Tagging needs the same stored result.
	for area, result := range map[string]string{"/a": CoverageClean, "/c": CoverageClean} {
		if err := TagHuntCoverage("run-1", "api.example.com", area, "idor", result); err != nil {
			t.Fatal(err)
		}
	}
	if got := ofRun("run-1"); len(got) != 2 || !got["/a"] || got["/c"] {
		t.Fatalf("run-1 after tagging = %v", got)
	}
	// Who recorded the current result owns the cell.
	rec("/b", CoverageFinding, "run-2")
	if got := ofRun("run-1"); got["/b"] {
		t.Error("a cell another run recorded over is still run-1's")
	}
	// A weaker result that is not stored does not change the owner.
	rec("/b", CoveragePartial, "run-1")
	if got := ofRun("run-2"); !got["/b"] {
		t.Error("a result that was not stored took the cell over")
	}
	if err := TagHuntCoverage(" ", "h", "a", "c", CoverageClean); err == nil {
		t.Error("tagged without a run id")
	}

	// A table from before the column.
	c, err := huntCoverageDB()
	if err != nil {
		t.Fatal(err)
	}
	_ = c.exec(`DROP INDEX IF EXISTS idx_hunt_coverage_run`)
	if err := c.exec(`ALTER TABLE hunt_coverage DROP COLUMN run_id`); err != nil {
		t.Fatal(err)
	}
	huntCoverageReadyOn = nil
	if rows, _, err := ListHuntCoverage(HuntCoverageFilter{}); err != nil || len(rows) != 3 || rows[0].RunID != "" {
		t.Fatalf("old table: %d rows, %v", len(rows), err)
	}
}
