package db

import (
	"fmt"
	"testing"
)

func TestArchivePreservesDailyWindowAndJudgeUsage(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("accounting archive fixture", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	idText := fmt.Sprint(task.ID)
	defer func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, idText)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
	}()
	name := "accounting-archive-" + idText
	const days = 2
	baseline, err := d.JudgeUsageStats(days)
	if err != nil {
		t.Fatal(err)
	}
	// Today and yesterday are the selected UTC dates. The older judge call
	// belongs only in lifetime totals; the non-judge call cannot count there.
	if _, err := d.Exec(`WITH anchor AS (
		SELECT date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS midnight
	)
	INSERT INTO llm_usage(task_id, profile_name, worker, input_tokens, output_tokens, cache_read, cache_write, ts)
	SELECT $1,$2, row.worker, row.input, row.output, row.cached, row.written, anchor.midnight - row.ago
	FROM anchor CROSS JOIN (VALUES
	 ('judge', 13, 3, 4, 2, interval '0 days'),
	 ('judge', 7, 2, 1, 1, interval '1 day'),
	 ('judge', 31, 5, 3, 2, interval '2 days'),
	 ('worker', 99, 99, 0, 0, interval '0 days')
	) AS row(worker,input,output,cached,written,ago)`, idText, name); err != nil {
		t.Fatal(err)
	}
	assertStats := func(t *testing.T) {
		t.Helper()
		t.Run("token UTC window", func(t *testing.T) {
			profile, err := d.UsageDaily(days)
			if err != nil {
				t.Fatal(err)
			}
			var count, input int
			for _, row := range profile {
				if row.ProfileName == name {
					count++
					input += row.InputTokens
				}
			}
			if count != 2 || input != 119 {
				t.Errorf("chart shows %d days and %d input tokens; want 2, 119", count, input)
			}
		})
		t.Run("judge lifetime and daily totals", func(t *testing.T) {
			u, err := d.JudgeUsageStats(days)
			if err != nil {
				t.Fatal(err)
			}
			got := []int{u.Calls - baseline.Calls, u.InputTokens - baseline.InputTokens,
				u.OutputTokens - baseline.OutputTokens, u.CacheReadTokens - baseline.CacheReadTokens,
				u.CacheWriteTokens - baseline.CacheWriteTokens}
			want := []int{3, 51, 10, 8, 5}
			for i, n := range got {
				if n != want[i] {
					t.Errorf("lifetime usage delta = %v; want %v", got, want)
					break
				}
			}
			daily := func(x JudgeUsage) (n, input, output int) {
				for _, b := range x.Daily {
					n += b.Calls
					input += b.InputTokens
					output += b.OutputTokens
				}
				return
			}
			n, input, output := daily(u)
			baseN, baseInput, baseOutput := daily(baseline)
			if n-baseN != 2 || input-baseInput != 20 || output-baseOutput != 5 {
				t.Errorf("daily usage delta = calls %d, input %d, output %d; want 2, 20, 5", n-baseN, input-baseInput, output-baseOutput)
			}
		})
	}
	t.Run("hot", assertStats)
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/archive-accounting-test.tar.zst", "fixture", 100, 50); err != nil {
		t.Fatal(err)
	}
	t.Run("cold", assertStats)
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	t.Run("restored", assertStats)
}
