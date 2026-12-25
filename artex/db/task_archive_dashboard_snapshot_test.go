package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"testing"
	"time"
)

func TestDashboardCountsStayConstantDuringArchiveTransitions(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("dashboard snapshot fixture", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("dashboard-snapshot-%d", task.ID)
	idText := fmt.Sprint(task.ID)
	defer func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM tool_usage WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM skill_usage WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, idText)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
	}()

	// Represent the same one call/event on either side of an atomic archive
	// commit, with a unique key so other fixture usage cannot mask the result.
	const liveTokens = 11
	var day string
	if err := d.QueryRow(`SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD')`).Scan(&day); err != nil {
		t.Fatal(err)
	}
	cold, err := json.Marshal(taskArchiveAggregate{
		TokenProfiles:     []profileUsageBucket{{ProfileUsage: ProfileUsage{ProfileName: key, Calls: 1, Tasks: 1, InputTokens: liveTokens}}},
		TokenDaily:        []ProfileDayUsage{{ProfileName: key, Date: day, InputTokens: liveTokens}},
		Skills:            map[string]int{key: 1},
		SkillStats:        []SkillStat{{Skill: key, Calls: 1, Tasks: 1}},
		MissingSkillStats: []SkillStat{{Skill: key, Calls: 1}},
		Tools:             map[string]int{key: 1},
		FindingStats:      FindingStats{Total: 1, Pending: 1, VulnClasses: []string{key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	setStorage := func(tx *sql.Tx, archived bool) {
		t.Helper()
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := tx.Exec(q, args...); err != nil {
				t.Fatal(err)
			}
		}
		if archived {
			exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
			exec(`DELETE FROM tool_usage WHERE task_id=$1`, task.ID)
			exec(`DELETE FROM skill_usage WHERE task_id=$1`, task.ID)
			exec(`DELETE FROM llm_usage WHERE task_id=$1`, idText)
			exec(`UPDATE tasks SET archived_at=now(),deleted_at=now() WHERE id=$1`, task.ID)
			exec(`INSERT INTO task_archives(task_id,state,aggregate_stats) VALUES($1,'ready',$2)`, task.ID, string(cold))
		} else {
			exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
			exec(`UPDATE tasks SET archived_at=NULL,deleted_at=NULL WHERE id=$1`, task.ID)
			exec(`INSERT INTO findings(task_id,vulnclass) VALUES($1,$2)`, task.ID, key)
			exec(`INSERT INTO tool_usage(task_id,tool_key) VALUES($1,$2)`, task.ID, key)
			exec(`INSERT INTO skill_usage(task_id,skill,found) VALUES($1,$2,true),($1,$2,false)`, task.ID, key)
			exec(`INSERT INTO llm_usage(task_id,profile_name,input_tokens) VALUES($1,$2,$3)`, idText, key, liveTokens)
		}
	}

	var withoutFixture int
	if stats, err := d.FindingStats(); err != nil {
		t.Fatal(err)
	} else {
		withoutFixture = stats.Total
	}
	readers := []struct {
		name string
		want int
		read func(*DB) (int, error)
	}{
		{"profiles", 1, func(d *DB) (int, error) {
			rows, err := d.UsageByProfile()
			for _, r := range rows {
				if r.ProfileName == key {
					return r.Calls, err
				}
			}
			return 0, err
		}},
		// The exact token total, not a quotient: dividing by liveTokens maps
		// every total from liveTokens to 2*liveTokens-1 onto 1, so a regression
		// that adds a few input tokens would still pass.
		{"daily", liveTokens, func(d *DB) (int, error) {
			rows, err := d.UsageDaily(3)
			// Every bucket for this profile, not the first one: the rows are
			// sorted by date, so a regression that adds usage on a later day
			// would otherwise be read as the earlier bucket's total.
			total := 0
			for _, r := range rows {
				if r.ProfileName == key {
					total += r.InputTokens
				}
			}
			return total, err
		}},
		{"skills", 1, func(d *DB) (int, error) {
			rows, err := d.SkillStats()
			for _, r := range rows {
				if r.Skill == key {
					return r.Calls, err
				}
			}
			return 0, err
		}},
		{"missing-skills", 1, func(d *DB) (int, error) {
			rows, err := d.MissingSkillStats(200)
			for _, r := range rows {
				if r.Skill == key {
					return r.Calls, err
				}
			}
			return 0, err
		}},
		{"tools", 1, func(d *DB) (int, error) { counts, err := d.ToolUsageCounts(); return counts[key], err }},
		{"findings", 1, func(d *DB) (int, error) {
			stats, err := d.FindingStats()
			if err != nil {
				return 0, err
			}
			return stats.Total - withoutFixture, nil
		}},
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	setStorage(tx, false)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// MissingSkillStats ranks by call count and truncates to the top 200, so a
	// fixture with one call is not necessarily inside the result on a database
	// that already holds other missing skills. That is not a regression in the
	// accounting, so drop the reader instead of failing on it.
	if rows, err := d.MissingSkillStats(200); err != nil {
		t.Fatal(err)
	} else if len(rows) >= 200 && !slices.ContainsFunc(rows, func(r SkillStat) bool { return r.Skill == key }) {
		// Only the limit can explain an absence: below 200 rows every matching
		// skill is returned, so a missing fixture is a real regression.
		kept := readers[:0]
		for _, r := range readers {
			if r.name != "missing-skills" {
				kept = append(kept, r)
			}
		}
		readers = kept
		t.Logf("missing-skills reader skipped: the fixture ranks below the top 200 by call count")
	}

	for _, target := range []struct {
		name string
		cold bool
	}{{"archiving", true}, {"restoring", false}} {
		t.Run(target.name, func(t *testing.T) {
			writer, err := d.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Rollback()
			// Stall every archive-summary read after it has fetched live data.
			// The write below switches representations before unblocking them.
			if _, err := writer.Exec(`LOCK TABLE task_archives IN ACCESS EXCLUSIVE MODE`); err != nil {
				t.Fatal(err)
			}
			type result struct {
				name  string
				want  int
				count int
				err   error
			}
			results := make(chan result, len(readers))
			u, err := url.Parse(dsn)
			if err != nil {
				t.Fatal(err)
			}
			params := u.Query()
			appName := "archive-dashboard-snapshot-test"
			params.Set("application_name", appName)
			params.Set("statement_timeout", "15000")
			u.RawQuery = params.Encode()
			conn, err := sql.Open("pgx", u.String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			for _, r := range readers {
				go func() { count, err := r.read(&DB{DB: conn}); results <- result{r.name, r.want, count, err} }()
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				var blocked int
				err := d.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
					AND application_name=$1 AND wait_event_type='Lock'`, appName).Scan(&blocked)
				if err != nil {
					t.Fatal(err)
				}
				if blocked == len(readers) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%d/%d dashboard readers reached the archive boundary", blocked, len(readers))
				}
				time.Sleep(10 * time.Millisecond)
			}
			setStorage(writer, target.cold)
			if err := writer.Commit(); err != nil {
				t.Fatal(err)
			}
			for range readers {
				select {
				case r := <-results:
					if r.err != nil || r.count != r.want {
						t.Errorf("%s counted %d, want %d (err=%v)", r.name, r.count, r.want, r.err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("dashboard read did not finish")
				}
			}
		})
	}
}
