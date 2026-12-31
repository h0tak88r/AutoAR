package db

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestDreamerBackgroundMigrationUpgradeReplayAndReopen(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "dreamer_background_upgrade")
	d, task := dreamerUpgradeTask(t, dsn, 33)
	t.Cleanup(func() {
		if d != nil {
			d.Close()
		}
	})
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","text":"KEPT"}`, task.ID))
	if ok, err := d.SaveDreamerBatch(t.Context(), task.ID, strings.Repeat("a", 64), payload); err != nil || !ok {
		t.Fatal("save before background upgrade", ok, err)
	}
	d.Close()
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	state, err := d.DreamerSettings(t.Context(), task.ID)
	if err != nil || state.Enabled {
		t.Fatal("background upgrade must default off", state, err)
	}
	if err := d.SetDreamerEnabled(t.Context(), task.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET cursor_id=17,passes_today=3,input_tokens=11,output_tokens=13 WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_dreamer_activity(task_id,activity_id) VALUES ($1,17)`, task.ID); err != nil {
		t.Fatal(err)
	}
	replayDreamerDDL(t, d, "0034_dreamer_background.sql")
	replayDreamerDDL(t, d, "0063_upstream_0050_dreamer_created_lease.sql")
	if _, err := d.Exec(`DELETE FROM schema_migrations WHERE version >= 34`); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d, err = Open(dsn)
	if err != nil {
		t.Fatal("re-enter background migration", err)
	}
	assertReopenIsNoop(t, dsn, assertEmbeddedApplied(t, d))
	state, err = d.DreamerSettings(t.Context(), task.ID)
	if err != nil || !state.Enabled || state.Cursor != 17 || state.PassesToday != 3 || state.InputTokens != 11 || state.OutputTokens != 13 {
		t.Fatal("reopen lost settings, progress or usage", state, err)
	}
	var activity int64
	if err := d.QueryRow(`SELECT activity_id FROM task_dreamer_activity WHERE task_id=$1`, task.ID).Scan(&activity); err != nil || activity != 17 {
		t.Fatal("reopen lost processed activity", activity, err)
	}
	rows, _, err := d.DreamerBatches(t.Context(), task.ID, 0, 10)
	if err != nil || len(rows) != 1 || string(rows[0].Payload) != string(payload) {
		t.Fatal("background upgrade lost the candidate", rows, err)
	}
}

func dreamerTestTask(t *testing.T) (*DB, *Task) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask(t.Name(), "review records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	return d, task
}

func TestDreamerSettingsAndPauseFence(t *testing.T) {
	for _, status := range []string{"running", "created", "done"} {
		t.Run(status, func(t *testing.T) { checkDreamerSettingsAndPauseFence(t, status) })
	}
}

func checkDreamerSettingsAndPauseFence(t *testing.T, status string) {
	t.Helper()
	d, task := dreamerTestTask(t)
	other, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	ctx := t.Context()
	if status != "created" {
		if err := d.SetStatus(task.ID, status); err != nil {
			t.Fatal(err)
		}
	}
	// PostgreSQL accepts infinity, but it cannot be scanned into time.Time.
	// A failed response read must roll back the opt-in.
	if _, err := d.Exec(`INSERT INTO task_dreamer_state(task_id,last_run_at) VALUES ($1,'infinity')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err == nil {
		t.Fatal("expected settings response read to fail")
	}
	var enabled bool
	if err := other.QueryRow(`SELECT enabled FROM task_dreamer_state WHERE task_id=$1`, task.ID).Scan(&enabled); err != nil || enabled {
		t.Fatal("failed save committed the opt-in", enabled, err)
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET last_run_at=NULL WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		toggle func(int64, bool) error
	}{
		{"same setting", nil},
		{"pause and resume", other.SetPaused},
		{"queue and resume", other.SetQueued},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var revision int64
			if err := d.QueryRow(`UPDATE task_dreamer_state SET lease_token='old',lease_until=now()+interval '1 minute',
passes_today=3,last_error='previous' WHERE task_id=$1 RETURNING revision`, task.ID).Scan(&revision); err != nil {
				t.Fatal(err)
			}
			if tc.toggle == nil {
				if err := other.SetDreamerEnabled(ctx, task.ID, true); err != nil {
					t.Fatal(err)
				}
			} else {
				// No local cancellation or polling between these two commits.
				for _, value := range []bool{true, false} {
					if err := tc.toggle(task.ID, value); err != nil {
						t.Fatal(err)
					}
				}
			}
			var token string
			var live bool
			if err := d.QueryRow(`SELECT lease_token,lease_until IS NOT NULL FROM task_dreamer_state WHERE task_id=$1`, task.ID).Scan(&token, &live); err != nil {
				t.Fatal(err)
			}
			state, err := d.DreamerSettings(ctx, task.ID)
			if err != nil || !state.Enabled || state.PassesToday != 3 || state.LastError != "previous" {
				t.Fatal("settings or budget changed", state, err)
			}
			if tc.toggle == nil {
				if state.Revision != revision || token != "old" || !live {
					t.Fatal("identical PUT revoked a live lease")
				}
			} else if state.Revision <= revision || token != "" || live {
				t.Fatal("stale lease survived a lifecycle transition")
			} else {
				old := DreamerClaim{TaskID: task.ID, Revision: revision, Token: "old", InputTokens: 7, OutputTokens: 9}
				if ok, err := d.PublishDreamerPass(ctx, old, 21, "", nil, nil); err != nil || ok {
					t.Fatal("stale update accepted", ok, err)
				}
				if err := d.FinishDreamerAttempt(ctx, old, "canceled"); err != nil {
					t.Fatal(err)
				}
				after, err := d.DreamerSettings(ctx, task.ID)
				if err != nil || after.Cursor != 0 || after.LastError != "previous" || after.InputTokens != state.InputTokens+7 || after.OutputTokens != state.OutputTokens+9 {
					t.Fatal("late accounting changed state or lost usage", after, err)
				}
			}
		})
	}
}

func TestDreamerLeaseBudgetAndPublication(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := context.Background()
	record, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "3 records omitted"})
	if err != nil {
		t.Fatal(err)
	}
	state, err := d.DreamerSettings(ctx, task.ID)
	if err != nil || state.Enabled {
		t.Fatal("default must be off", state, err)
	}
	if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c != nil {
		t.Fatal("disabled task claimed", c, err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"paused", "queued", "failed", "timeout"} {
		switch kind {
		case "paused":
			d.SetPaused(task.ID, true)
		case "queued":
			d.SetQueued(task.ID, true)
		default:
			d.SetStatus(task.ID, kind)
		}
		if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c != nil {
			t.Fatalf("%s task claimed: %+v %v", kind, c, err)
		}
		d.SetPaused(task.ID, false)
		d.SetQueued(task.ID, false)
		d.SetStatus(task.ID, "running")
	}
	var wg sync.WaitGroup
	claims := make(chan *DreamerClaim, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := d.ClaimDreamerPass(ctx, task.ID)
			if err != nil {
				t.Error(err)
			}
			if c != nil {
				claims <- c
			}
		}()
	}
	wg.Wait()
	close(claims)
	if len(claims) != 1 {
		t.Fatalf("expected one lease, got %d", len(claims))
	}
	claim := <-claims
	if err := d.SetDreamerEnabled(ctx, task.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[]}`, task.ID))
	if ok, err := d.PublishDreamerPass(ctx, *claim, record, strings.Repeat("a", 64), payload, nil); err != nil || ok {
		t.Fatal("stale opt-in generation published", ok, err)
	}
	if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c != nil {
		t.Fatal("toggle bypassed five-minute interval", c, err)
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	claim, err = d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	claim.ActivityIDs = []int64{record}
	claim.InputTokens, claim.OutputTokens = 11, 13
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if ok, err := d.PublishDreamerPass(canceled, *claim, record, strings.Repeat("a", 64), payload, nil); err == nil || ok {
		t.Fatal("canceled pass published", ok, err)
	}
	if ok, err := d.PublishDreamerPass(ctx, *claim, record, strings.Repeat("a", 64), payload, nil); err != nil || !ok {
		t.Fatal("active pass failed", ok, err)
	}
	state, err = d.DreamerSettings(ctx, task.ID)
	if err != nil || state.Cursor != record || state.LastRunAt == nil || state.InputTokens != 11 || state.OutputTokens != 13 {
		t.Fatal("cursor or usage not committed with artifact", state, err)
	}
	rows, _, err := d.DreamerBatches(ctx, task.ID, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	if err := d.FinishDreamerAttempt(ctx, *claim, "commit_unknown"); err == nil {
		t.Fatal("ambiguous commit charged an already settled lease")
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute',passes_today=48 WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "new record"}); err != nil {
		t.Fatal(err)
	}
	if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c != nil {
		t.Fatal("daily budget bypassed", c, err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c != nil {
		t.Fatal("toggle reset the daily budget", c, err)
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET budget_day=CURRENT_DATE-1 WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c == nil {
		t.Fatal("next day did not reset quota", c, err)
	}
	state, err = d.DreamerSettings(ctx, task.ID)
	if err != nil || state.InputTokens != 11 || state.OutputTokens != 13 || state.PassesToday != 1 {
		t.Fatal("wrong separate usage ledger", state, err)
	}
}

func TestDreamerCompletedTaskPass(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := context.Background()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	due, err := d.DreamerDueTaskIDs(ctx)
	if err != nil || slices.Contains(due, task.ID) {
		t.Fatal("completed task without activity was due", due, err)
	}
	record, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "completed task record"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "failed"); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || slices.Contains(due, task.ID) {
		t.Fatal("failed task was due", due, err)
	}
	if err := d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	due, err = d.DreamerDueTaskIDs(ctx)
	if err != nil || !slices.Contains(due, task.ID) {
		t.Fatal("completed task with activity was not due", due, err)
	}
	claim, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal("completed task was not claimed", claim, err)
	}
	claim.ActivityIDs = []int64{record}
	claim.InputTokens, claim.OutputTokens = 5, 6
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[]}`, task.ID))
	if ok, err := d.PublishDreamerPass(ctx, *claim, record, strings.Repeat("c", 64), payload, nil); err != nil || !ok {
		t.Fatal("completed task publication", ok, err)
	}
	state, err := d.DreamerSettings(ctx, task.ID)
	if err != nil || state.Cursor != record || state.InputTokens != 5 || state.OutputTokens != 6 {
		t.Fatal("completed task cursor or usage not committed", state, err)
	}
	rows, _, err := d.DreamerBatches(ctx, task.ID, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatal("completed task batch", rows, err)
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || slices.Contains(due, task.ID) {
		t.Fatal("consumed activity left completed task due", due, err)
	}
}

func TestDreamerCompletedTaskLifecycleInvalidatesLease(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := t.Context()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		leave func() error
	}{
		{"queue", func() error { return d.SetQueued(task.ID, true) }},
		{"pause", func() error { return d.SetPaused(task.ID, true) }},
		{"revive", func() error { return d.SetStatus(task.ID, "running") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := d.SetStatus(task.ID, "done"); err != nil {
				t.Fatal(err)
			}
			if err := d.SetPaused(task.ID, false); err != nil {
				t.Fatal(err)
			}
			if err := d.SetQueued(task.ID, false); err != nil {
				t.Fatal(err)
			}
			var revision int64
			if err := d.QueryRow(`UPDATE task_dreamer_state SET lease_token='old',lease_until=now()+interval '1 minute',
passes_today=3,last_error='previous' WHERE task_id=$1 RETURNING revision`, task.ID).Scan(&revision); err != nil {
				t.Fatal(err)
			}
			if err := tc.leave(); err != nil {
				t.Fatal(err)
			}
			var token string
			var live bool
			if err := d.QueryRow(`SELECT lease_token,lease_until IS NOT NULL FROM task_dreamer_state WHERE task_id=$1`, task.ID).Scan(&token, &live); err != nil {
				t.Fatal(err)
			}
			state, err := d.DreamerSettings(ctx, task.ID)
			if err != nil || state.Revision <= revision || token != "" || live {
				t.Fatal("stale completed-task lease survived lifecycle transition", state, token, live, err)
			}
		})
	}
}

func TestDreamerIgnoresActivityUnderDreamerOriginIntent(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := t.Context()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	dreamerIntent, err := d.Exploration(task.ExplorationID).AddNode(KindIntent, map[string]any{"summary": "dreamer direction"}, 5, "done", "dreamer", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", NodeID: &dreamerIntent, Summary: "worker response to dreamer direction"}); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || slices.Contains(due, task.ID) {
		t.Fatal("task with only dreamer-intent feedback was due", due, err)
	}
	if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim != nil {
		t.Fatal("task with only dreamer-intent feedback was claimed", claim, err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "independent task activity"}); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || !slices.Contains(due, task.ID) {
		t.Fatal("task with independent activity was not due", due, err)
	}
	if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim == nil {
		t.Fatal("task with independent activity was not claimed", claim, err)
	}
}

func TestDreamerCreatedRunningTaskEligibility(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := t.Context()
	// A normal task keeps persisted status "created" for its whole active life.
	var status string
	var paused, queued bool
	if err := d.QueryRow(`SELECT status,paused,queued FROM tasks WHERE id=$1`, task.ID).Scan(&status, &paused, &queued); err != nil {
		t.Fatal(err)
	}
	if status != "created" || paused || queued {
		t.Fatalf("fixture is not a normally-running task: status=%q paused=%v queued=%v", status, paused, queued)
	}
	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("dreamer-created-%d", task.ID), Format: "openai",
		BaseURL: "https://models.example/v1", Model: "fixture-model", APIKey: "fixture-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteProfile(profileID) })
	if err := d.ReplaceTaskLLMProfiles(task.ID, []int64{profileID}, profileID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	// Replayed output alone must not make a created task due or charge a pass.
	replay := Activity{Kind: "tool_result", Tool: "ExecuteExtraTool", Metadata: json.RawMessage(`{"inner_tool":"list_facts"}`)}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(replay); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || slices.Contains(due, task.ID) {
		t.Error("created task with only replay activity was due", due, err)
	}
	if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim != nil {
		t.Error("created task with only replay activity was claimed", err)
	}
	if state, err := d.DreamerSettings(ctx, task.ID); err != nil || state.PassesToday != 0 {
		t.Fatal("replay consumed the daily budget", state.PassesToday, err)
	}
	record, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "3 records omitted"})
	if err != nil {
		t.Fatal(err)
	}
	for _, inactive := range []struct {
		name string
		set  func(bool) error
	}{
		{"paused", func(v bool) error { return d.SetPaused(task.ID, v) }},
		{"queued", func(v bool) error { return d.SetQueued(task.ID, v) }},
	} {
		if err := inactive.set(true); err != nil {
			t.Fatal(err)
		}
		if due, err := d.DreamerDueTaskIDs(ctx); err != nil || slices.Contains(due, task.ID) {
			t.Fatalf("%s created task was due: %v %v", inactive.name, due, err)
		}
		if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim != nil {
			t.Fatalf("%s created task was claimed: %+v %v", inactive.name, claim, err)
		}
		if err := inactive.set(false); err != nil {
			t.Fatal(err)
		}
	}
	due, err := d.DreamerDueTaskIDs(ctx)
	if err != nil || !slices.Contains(due, task.ID) {
		t.Fatal("created task with activity was not due", due, err)
	}
	profile, _, err := d.DreamerModel(ctx, task.ID)
	if err != nil || profile == nil || profile.ID != profileID {
		t.Fatal("created task did not expose its model", profile, err)
	}
	claim, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal("created task was not eligible for a background pass", claim, err)
	}
	claim.ActivityIDs = []int64{record}
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[]}`, task.ID))
	if ok, err := d.PublishDreamerPass(ctx, *claim, record, strings.Repeat("c", 64), payload, nil); err != nil || !ok {
		t.Fatal("created task publication", ok, err)
	}
	state, err := d.DreamerSettings(ctx, task.ID)
	if err != nil || state.Cursor != record {
		t.Fatal("created task cursor not committed", state, err)
	}
}

func TestDreamerCreatedTaskLifecycleInvalidatesLease(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := t.Context()
	var triggerDef string
	if err := d.QueryRow(`SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname='invalidate_dreamer_lease' AND NOT tgisinternal`).Scan(&triggerDef); err != nil ||
		!strings.Contains(triggerDef, "'created'") {
		t.Fatal("dreamer lease trigger does not cover created tasks", triggerDef, err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		leave func() error
	}{
		{"queue", func() error { return d.SetQueued(task.ID, true) }},
		{"pause", func() error { return d.SetPaused(task.ID, true) }},
		{"complete", func() error { return d.SetStatus(task.ID, "done") }},
		{"failed", func() error { return d.SetStatus(task.ID, "failed") }},
		{"timeout", func() error { return d.SetStatus(task.ID, "timeout") }},
		{"promote", func() error { return d.SetStatus(task.ID, "running") }},
		{"archive", func() error {
			_, err := d.Exec(`UPDATE tasks SET archived_at=now() WHERE id=$1`, task.ID)
			return err
		}},
		{"delete", func() error {
			_, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, task.ID)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := d.Exec(`UPDATE tasks SET archived_at=NULL,deleted_at=NULL WHERE id=$1`, task.ID); err != nil {
				t.Fatal(err)
			}
			if err := d.SetPaused(task.ID, false); err != nil {
				t.Fatal(err)
			}
			if err := d.SetQueued(task.ID, false); err != nil {
				t.Fatal(err)
			}
			if err := d.SetStatus(task.ID, "created"); err != nil {
				t.Fatal(err)
			}
			var revision int64
			if err := d.QueryRow(`UPDATE task_dreamer_state SET lease_token='old',lease_until=now()+interval '1 minute',
passes_today=3,last_error='previous' WHERE task_id=$1 RETURNING revision`, task.ID).Scan(&revision); err != nil {
				t.Fatal(err)
			}
			if err := tc.leave(); err != nil {
				t.Fatal(err)
			}
			var token string
			var live bool
			var gotRevision int64
			if err := d.QueryRow(`SELECT revision,lease_token,lease_until IS NOT NULL FROM task_dreamer_state WHERE task_id=$1`, task.ID).Scan(&gotRevision, &token, &live); err != nil {
				t.Fatal(err)
			}
			if gotRevision <= revision || token != "" || live {
				t.Fatal("stale created-task lease survived lifecycle transition", gotRevision, token, live)
			}
			old := DreamerClaim{TaskID: task.ID, Revision: revision, Token: "old"}
			if ok, err := d.PublishDreamerPass(ctx, old, 21, "", nil, nil); err != nil || ok {
				t.Fatal("stale created-task publication", ok, err)
			}
		})
	}
}

// Exercise both changes to the locked task and archive requests, which only
// insert a separate row while holding the same lock as QueueTaskArchive.
func TestDreamerClaimSerializesWithLifecycleTransition(t *testing.T) {
	for _, tc := range []struct{ status, transition string }{
		{"created", "paused"}, {"created", "queued"},
		{"running", "paused"}, {"running", "queued"},
		{"done", "paused"}, {"done", "queued"},
		{"done", "archive_claim"}, {"done", "archive_publish"}, {"done", "lease_expiry"},
	} {
		t.Run(tc.status+"/"+tc.transition, func(t *testing.T) {
			d, task := dreamerTestTask(t)
			ctx := t.Context()
			if err := d.SetStatus(task.ID, tc.status); err != nil {
				t.Fatal(err)
			}
			if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "test record"}); err != nil {
				t.Fatal(err)
			}
			var lease *DreamerClaim
			if tc.transition == "archive_publish" || tc.transition == "lease_expiry" {
				var err error
				lease, err = d.ClaimDreamerPass(ctx, task.ID)
				if err != nil || lease == nil {
					t.Fatal("initial claim", lease, err)
				}
			}

			other, pid := openSingleConnectionTestDB(t, testDSN(t))
			tx, err := d.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			switch tc.transition {
			case "paused", "queued":
				_, err = tx.ExecContext(ctx, "UPDATE tasks SET "+tc.transition+"=true WHERE id=$1", task.ID)
			default:
				if _, err := tx.ExecContext(ctx, "SELECT id FROM tasks WHERE id=$1 FOR UPDATE", task.ID); err != nil {
					t.Fatal(err)
				}
				if tc.transition != "lease_expiry" {
					_, err = tx.ExecContext(ctx, "INSERT INTO task_archives(task_id,state) VALUES($1,'archive_queued')", task.ID)
				}
			}
			if err != nil {
				t.Fatal(err)
			}

			done := make(chan error, 1)
			go func() {
				if lease != nil {
					ok, err := other.PublishDreamerPass(ctx, *lease, 7, "", nil, nil)
					if ok {
						err = fmt.Errorf("published an ineligible pass")
					}
					done <- err
					return
				}
				claim, err := other.ClaimDreamerPass(ctx, task.ID)
				if claim != nil {
					err = fmt.Errorf("claimed an ineligible task")
				}
				done <- err
			}()
			if err := waitForBackendBlock(d, pid, done); err != nil {
				t.Fatal(err)
			}
			if tc.transition == "lease_expiry" {
				// Expire after publication starts, without relying on a timer.
				if _, err := tx.ExecContext(ctx, "UPDATE task_dreamer_state SET lease_until=clock_timestamp() WHERE task_id=$1", task.ID); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var cursor int64
			var passes int
			var token string
			var live bool
			if err := d.QueryRow(`SELECT cursor_id,passes_today,lease_token,lease_until IS NOT NULL FROM task_dreamer_state WHERE task_id=$1`, task.ID).Scan(&cursor, &passes, &token, &live); err != nil {
				t.Fatal(err)
			}
			if cursor != 0 {
				t.Fatalf("rejected pass advanced cursor to %d", cursor)
			}
			if lease == nil && (passes != 0 || token != "" || live) {
				t.Fatal("rejected claim charged an attempt or kept a lease")
			}
			if lease != nil && (passes != 1 || token != lease.Token) {
				t.Fatal("rejected publication changed the original claim")
			}
		})
	}
}

func TestDreamerSkipsTasksWithPendingArchive(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := t.Context()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "pending archive record"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_archives(task_id,state) VALUES($1,'archiving')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || slices.Contains(due, task.ID) {
		t.Fatal("task with pending archive was due", due, err)
	}
	if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim != nil {
		t.Fatal("task with pending archive was claimed", claim, err)
	}
	if profile, _, _ := d.DreamerModel(ctx, task.ID); profile != nil {
		t.Fatal("task with pending archive exposed a model", profile)
	}
	if _, err := d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || !slices.Contains(due, task.ID) {
		t.Fatal("task became due again after pending archive cleared", due, err)
	}
}

func TestDreamerWritebackSkipsDuplicateIntentSummary(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := context.Background()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	for summary, state := range map[string]string{"historical direction": "done", "completed　review": "open"} {
		if _, err := d.Exploration(task.ExplorationID).AddNode(KindIntent, map[string]any{"summary": summary}, 5, state, "worker", nil); err != nil {
			t.Fatal(err)
		}
	}
	claim, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	texts := []string{"historical direction", "completed review", "inspect the uncovered branch", "  inspect\tthe\nuncovered   branch ", "verify the report revision"}
	proposals := make([]map[string]string, len(texts))
	writebacks := make([]DreamerWriteback, len(texts))
	for i, text := range texts {
		proposals[i] = map[string]string{"kind": "advice", "text": text}
		writebacks[i] = DreamerWriteback{Kind: KindIntent, Payload: map[string]any{"summary": text}}
	}
	payload, err := json.Marshal(map[string]any{"task_id": task.ID, "origin": "dreamer", "status": "candidate", "proposals": proposals})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.PublishDreamerPass(ctx, *claim, 0, strings.Repeat("d", 64), payload, writebacks); err != nil || !ok {
		t.Fatal("publication with duplicate intent", ok, err)
	}
	// Assert actual node counts, independent of the production dedupe code.
	var totalIntents, dreamerIntents int
	if err := d.QueryRow(`SELECT count(*), count(*) FILTER (WHERE origin='dreamer') FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2`,
		task.ExplorationID, KindIntent).Scan(&totalIntents, &dreamerIntents); err != nil || totalIntents != 4 || dreamerIntents != 2 {
		t.Fatalf("intent counts total=%d dreamer=%d, want 4/2 (%v)", totalIntents, dreamerIntents, err)
	}
	var newIntent, newIntent2 int64
	if err := d.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2 AND origin='dreamer' AND payload->>'summary'=$3`, task.ExplorationID, KindIntent, "inspect the uncovered branch").Scan(&newIntent); err != nil || newIntent == 0 {
		t.Fatalf("new intent missing: %d %v", newIntent, err)
	}
	if err := d.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2 AND origin='dreamer' AND payload->>'summary'=$3`, task.ExplorationID, KindIntent, "verify the report revision").Scan(&newIntent2); err != nil || newIntent2 == 0 {
		t.Fatalf("second new intent missing: %d %v", newIntent2, err)
	}
	rows, _, err := d.DreamerBatches(ctx, task.ID, 0, 10)
	if err != nil || len(rows) != 1 || len(rows[0].RecordIDs) != len(texts) ||
		rows[0].RecordIDs[0] != 0 || rows[0].RecordIDs[1] != 0 || rows[0].RecordIDs[2] != newIntent || rows[0].RecordIDs[3] != 0 || rows[0].RecordIDs[4] != newIntent2 {
		t.Fatalf("unexpected record IDs: %+v %v", rows, err)
	}
}

func TestDreamerIgnoresRecordFactToolUseActivity(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := t.Context()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Worker: "worker#1", Tool: "node_detail", Summary: "replayed node detail"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_use", Worker: "worker#1", Tool: "record_fact", Summary: `record_fact {"summary":"replayed node detail"}`, Detail: `{"summary":"replayed node detail"}`}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []Activity{
		{Kind: "tool_use", Tool: "ExecuteExtraTool", Metadata: json.RawMessage(`{"inner_tool":"record_fact"}`)},
		{Kind: "tool_result", Tool: "ExecuteExtraTool", IsError: true, Metadata: json.RawMessage(`{"inner_tool":"list_facts","hook_refused":true}`)},
		{Kind: "tool_result", Tool: "ExecuteExtraTool", Summary: "legacy result without tool identity"},
	} {
		if _, err := d.Exploration(task.ExplorationID).AppendActivity(a); err != nil {
			t.Fatal(err)
		}
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || slices.Contains(due, task.ID) {
		t.Fatal("replay/record_fact-only task was due", due, err)
	}
	if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim != nil {
		t.Fatal("replay/record_fact-only task was claimed", claim, err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Worker: "worker#1", Tool: "ExecuteExtraTool", Metadata: json.RawMessage(`{"inner_tool":"Fixture"}`), Summary: "independent task activity"}); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || !slices.Contains(due, task.ID) {
		t.Fatal("task with independent activity was not due", due, err)
	}
	if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim == nil {
		t.Fatal("task with independent activity was not claimed", claim, err)
	}
}

func TestDreamerIgnoresAddIntentActivity(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := t.Context()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	for _, activity := range []Activity{
		{Kind: "tool_use", Worker: "planner", Tool: "add_intent", Summary: `add_intent {"summary":"inspect dreamer direction"}`, Detail: `{"summary":"inspect dreamer direction"}`},
		{Kind: "tool_result", Worker: "planner", Tool: "add_intent", IsError: true, Summary: "duplicate intent", Detail: `intent duplicates in-flight intent #3 ("inspect dreamer direction")`},
		{Kind: "tool_result", Worker: "planner", Tool: "add_intent", Summary: "add_intent errors", Detail: `{"errors":{"0":"intent duplicates in-flight intent #3 (\"inspect dreamer direction\")"}}`},
	} {
		if _, err := d.Exploration(task.ExplorationID).AppendActivity(activity); err != nil {
			t.Fatal(err)
		}
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || slices.Contains(due, task.ID) {
		t.Fatal("add_intent-only task was due", due, err)
	}
	if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim != nil {
		t.Fatal("add_intent-only task was claimed", claim, err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Worker: "worker#1", Tool: "Bash", Summary: "independent task activity"}); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || !slices.Contains(due, task.ID) {
		t.Fatal("task with independent activity was not due", due, err)
	}
	if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim == nil {
		t.Fatal("task with independent activity was not claimed", claim, err)
	}
}

func TestDreamerIgnoresCoordinationErrorActivity(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := t.Context()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{
		Kind: "tool_result", Worker: "worker#1", Tool: "Bash", IsError: true,
		Summary: "mutation lease conflict", Detail: `mutation lease for host a.example.test is held by intent #3 ("dreamer direction")`,
		Metadata: json.RawMessage(`{"coordination_error":true}`),
	}); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || slices.Contains(due, task.ID) {
		t.Fatal("coordination-error-only task was due", due, err)
	}
	if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim != nil {
		t.Fatal("coordination-error-only task was claimed", claim, err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Worker: "worker#1", Tool: "Bash", Summary: "independent task activity"}); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || !slices.Contains(due, task.ID) {
		t.Fatal("task with independent activity was not due", due, err)
	}
	if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim == nil {
		t.Fatal("task with independent activity was not claimed", claim, err)
	}
}

func TestDreamerIgnoresTokenLedgerActivity(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := t.Context()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "result", Worker: "token-ledger", Summary: "Token metering for cancelled intent #1"}); err != nil {
		t.Fatal(err)
	}
	if due, err := d.DreamerDueTaskIDs(ctx); err != nil || slices.Contains(due, task.ID) {
		t.Fatal("token-ledger-only task was due", due, err)
	}
	if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim != nil {
		t.Fatal("token-ledger-only task was claimed", claim, err)
	}
}

func TestAddNodeWithLinksIsAtomic(t *testing.T) {
	d, task := dreamerTestTask(t)
	store := d.Exploration(task.ExplorationID)
	origin, err := store.OriginFactID()
	if err != nil || origin == 0 {
		t.Fatal(origin, err)
	}
	var before int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2`, task.ExplorationID, KindFact).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddNodeWithLinks(KindFact, map[string]any{"summary": "rolled back"}, 5, "confirmed", "worker", nil, NodeLink{From: 999999999, Rel: RelYields}); err == nil {
		t.Fatal("invalid link accepted")
	}
	other, err := d.CreateTask(t.Name()+"-other", "review records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(other.ID) })
	otherOrigin, err := d.Exploration(other.ExplorationID).OriginFactID()
	if err != nil || otherOrigin == 0 {
		t.Fatal(otherOrigin, err)
	}
	if _, err := store.AddNodeWithLinks(KindFact, map[string]any{"summary": "cross exploration"}, 5, "confirmed", "worker", nil, NodeLink{From: otherOrigin, Rel: RelYields}); err == nil {
		t.Fatal("cross-exploration link accepted")
	}
	if _, err := store.AddNodeWithLinks(KindFact, map[string]any{"summary": "partial links"}, 5, "confirmed", "worker", nil, NodeLink{From: origin, Rel: RelYields}, NodeLink{From: otherOrigin, Rel: RelYields}); err == nil {
		t.Fatal("partially invalid links accepted")
	}
	var after int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2`, task.ExplorationID, KindFact).Scan(&after); err != nil || after != before {
		t.Fatalf("failed link left a fact behind: before=%d after=%d err=%v", before, after, err)
	}
	var partialEdges int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2`, task.ExplorationID, origin).Scan(&partialEdges); err != nil || partialEdges != 0 {
		t.Fatalf("partial links left an edge behind: edges=%d err=%v", partialEdges, err)
	}
	fact, err := store.AddNodeWithLinks(KindFact, map[string]any{"summary": "atomic fact"}, 5, "confirmed", "worker", nil, NodeLink{From: origin, Rel: RelYields})
	if err != nil || fact == 0 {
		t.Fatal(fact, err)
	}
	var linked bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4)`,
		task.ExplorationID, origin, RelYields, fact).Scan(&linked); err != nil || !linked {
		t.Fatal("atomic fact link missing", linked, err)
	}
}

func TestDreamerIgnoresReplayToolActivity(t *testing.T) {
	for _, tool := range []string{"graph_overview", "list_facts", "node_detail", "list_findings", "list_goals", "get_worker_output", "get_worker_trace", "list_worker_traces", "search_all_worker_traces", "list_planning_continuations", "task_brief", "get_intent_context", "expand_digest", "record_fact", "add_intent", "lease_status", "wait_for_lease"} {
		t.Run(tool, func(t *testing.T) {
			d, task := dreamerTestTask(t)
			ctx := t.Context()
			if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
				t.Fatal(err)
			}
			if err := d.SetStatus(task.ID, "running"); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Worker: "worker#1", Tool: tool, Summary: "replayed dreamer output"}); err != nil {
				t.Fatal(err)
			}
			if due, err := d.DreamerDueTaskIDs(ctx); err != nil || slices.Contains(due, task.ID) {
				t.Fatal("replay-only task was due", due, err)
			}
			if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim != nil {
				t.Fatal("replay-only task was claimed", claim, err)
			}
			if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Worker: "worker#1", Tool: "Bash", Summary: "independent task activity"}); err != nil {
				t.Fatal(err)
			}
			if due, err := d.DreamerDueTaskIDs(ctx); err != nil || !slices.Contains(due, task.ID) {
				t.Fatal("task with independent activity was not due", due, err)
			}
			if claim, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || claim == nil {
				t.Fatal("task with independent activity was not claimed", claim, err)
			}
		})
	}
}

func TestDreamerRecordAttribution(t *testing.T) {
	t.Parallel()
	payload := json.RawMessage(`{"proposals":[{"text":"First note"},{"text":"Second note"}]}`)
	first := DreamerWriteback{Kind: KindFact, Payload: map[string]any{"summary": "First note"}}
	second := DreamerWriteback{Kind: KindFact, Payload: map[string]any{"summary": "Second note"}}
	if err := validateDreamerWritebacks(payload, []DreamerWriteback{first, second}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]DreamerWriteback{{first}, {second, first}} {
		if err := validateDreamerWritebacks(payload, bad); err == nil {
			t.Fatal("accepted an incomplete or reordered audit trail")
		}
	}
}

func TestDreamerWritebackPublication(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := context.Background()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	claim, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[{"kind":"candidate_fact","text":"recovered observation"},{"kind":"advice","text":"record the missing details"}]}`, task.ID))
	writebacks := []DreamerWriteback{
		{Kind: KindFact, Payload: map[string]any{"summary": "recovered observation", "evidence": "3 records omitted", "confidence": "inferred", "source": "inference", "provenance": "unverified"}},
		{Kind: KindIntent, Payload: map[string]any{"summary": "record the missing details"}},
	}
	// Veto after the INSERT. The same claim must still be able to publish.
	veto := *claim
	vetoed := false
	veto.LockPublication = func() func() {
		vetoed = true
		return nil
	}
	if res, err := d.PublishDreamerPassResult(ctx, veto, 0, strings.Repeat("b", 64), payload, slices.Clone(writebacks)); err != nil || res.Committed || res.Inserted {
		t.Fatal("publication veto", res, err)
	}
	if !vetoed {
		t.Fatal("publication stopped before the post-insert veto")
	}
	if rows, _, err := d.DreamerBatches(ctx, task.ID, 0, 10); err != nil || len(rows) != 0 {
		t.Fatal("veto left a stored batch", len(rows), err)
	}
	var nodes int
	const countNodes = `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND origin='dreamer'`
	if err := d.QueryRow(countNodes, task.ExplorationID).Scan(&nodes); err != nil || nodes != 0 {
		t.Fatal("veto left writebacks", nodes, err)
	}
	if res, err := d.PublishDreamerPassResult(ctx, *claim, 0, strings.Repeat("b", 64), payload, writebacks); err != nil || !res.Committed || !res.Inserted {
		t.Fatal("writeback publication", res, err)
	}
	origin, err := d.Exploration(task.ExplorationID).OriginFactID()
	if err != nil || origin == 0 {
		t.Fatal("origin fact", origin, err)
	}
	var kind, state, summary string
	var factID int64
	err = d.QueryRow(`SELECT id,kind,state,payload->>'summary' FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND origin='dreamer'`, task.ExplorationID).Scan(&factID, &kind, &state, &summary)
	if err != nil || kind != KindFact || state != "confirmed" || summary != "recovered observation" {
		t.Fatal("fact writeback", kind, state, summary, err)
	}
	var intent int64
	if err := d.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND origin='dreamer'`, task.ExplorationID).Scan(&intent); err != nil {
		t.Fatal("intent writeback", err)
	}
	var src int64
	if err := d.QueryRow(`SELECT src_id FROM exploration_edges WHERE exploration_id=$1 AND rel='derived_from' AND dst_id=$2`, task.ExplorationID, intent).Scan(&src); err != nil || src != origin {
		t.Fatal("intent origin lineage", src, origin, err)
	}
	// A repeated input window keeps the nodes written with its first publication.
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	claim, err = d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	if res, err := d.PublishDreamerPassResult(ctx, *claim, 0, strings.Repeat("b", 64), payload, writebacks); err != nil || !res.Committed || res.Inserted {
		t.Fatal("repeated window", res, err)
	}
	if err := d.QueryRow(countNodes, task.ExplorationID).Scan(&nodes); err != nil || nodes != 2 {
		t.Fatal("repeated window duplicated writebacks", nodes, err)
	}
	// An invalid write-back kind is rejected before anything is stored.
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	claim, err = d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	invalid := []DreamerWriteback{writebacks[0], writebacks[1]}
	invalid[0].Kind = KindHint
	ok, err := d.PublishDreamerPass(ctx, *claim, 0, strings.Repeat("c", 64), payload, invalid)
	if ok || err == nil {
		t.Fatal("invalid writeback published", ok, err)
	}
	rows, _, err := d.DreamerBatches(ctx, task.ID, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatal("invalid writeback stored a batch", rows, err)
	}
	if !reflect.DeepEqual(rows[0].RecordIDs, []int64{factID, intent}) {
		t.Fatal("lost original record IDs or proposal order", rows[0].RecordIDs)
	}
}
