package db

import (
	"context"
	"testing"
	"time"
)

// The retry row and its schedule commit together: when the statement that would
// store next_check_at fails, the row must not be left in retrying without a
// timer, because the engine arms its wake-up only from next_check_at and
// PlanningAllowed rejects heartbeat rounds on unchanged input (#1565 review).
func TestRecordPlanningRetryCommitsRowAndScheduleTogether(t *testing.T) {
	d, s, _ := planningFixture(t)
	ctx := context.Background()
	snap, err := s.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A constraint the second statement violates: the schedule write is the
	// one that stores next_check_at, so it fails while the upsert would pass.
	if _, err := d.Exec(`DELETE FROM planner_progress WHERE exploration_id=$1`, s.ID()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`ALTER TABLE planner_progress ADD CONSTRAINT planner_progress_test_no_schedule CHECK(next_check_at IS NULL) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`ALTER TABLE planner_progress DROP CONSTRAINT IF EXISTS planner_progress_test_no_schedule`)
	})
	if err := s.RecordPlanningRetry(ctx, snap, "provider outage", time.Now()); err == nil {
		t.Fatal("RecordPlanningRetry stored a schedule the table rejects")
	}
	p, err := s.PlanningProgress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.State != "" || p.NextCheck != nil {
		t.Fatalf("failed retry write left a half row: %+v, want none", p)
	}

	// With the constraint gone the same call stores the row and its deadline.
	if _, err := d.Exec(`ALTER TABLE planner_progress DROP CONSTRAINT planner_progress_test_no_schedule`); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	if err := s.RecordPlanningRetry(ctx, snap, "provider outage", now); err != nil {
		t.Fatal(err)
	}
	if p, err = s.PlanningProgress(ctx); err != nil || p.State != "retrying" || p.NextCheck == nil || !p.NextCheck.Equal(now.Add(30*time.Second)) {
		t.Fatalf("retry row = %+v %v, want retrying with a 30 s deadline", p, err)
	}
}
