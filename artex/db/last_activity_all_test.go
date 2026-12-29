package db

import (
	"testing"
	"time"
)

func TestLastActivityAllReturnsNewestPerExplorationWithActivity(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "last_activity_all")

	withActivity, err := d.CreateTask("active", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherActivity, err := d.CreateTask("other", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	noActivity, err := d.CreateTask("idle", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	older := time.Unix(1_700_000_000, 0).UTC()
	newest := time.Unix(1_700_000_360, 0).UTC()
	other := time.Unix(1_700_000_180, 0).UTC()
	for _, row := range []struct {
		explorationID int64
		at            time.Time
	}{
		{withActivity.ExplorationID, older},
		{withActivity.ExplorationID, newest},
		{withActivity.ExplorationID, older},
		{otherActivity.ExplorationID, other},
	} {
		if _, err := d.Exec(`INSERT INTO activity(exploration_id, kind, summary, created_at)
VALUES ($1, 'text', 'probe', $2)`, row.explorationID, row.at); err != nil {
			t.Fatal(err)
		}
	}

	got, err := d.LastActivityAll()
	if err != nil {
		t.Fatal(err)
	}
	want := map[int64]int64{
		withActivity.ExplorationID:  newest.Unix(),
		otherActivity.ExplorationID: other.Unix(),
	}
	if len(got) != len(want) {
		t.Fatalf("LastActivityAll = %v, want %v", got, want)
	}
	for id, ts := range want {
		if got[id] != ts {
			t.Errorf("LastActivityAll[%d] = %d, want %d (all=%v)", id, got[id], ts, got)
		}
	}
	if _, ok := got[noActivity.ExplorationID]; ok {
		t.Fatalf("exploration without activity present in %v", got)
	}
}
