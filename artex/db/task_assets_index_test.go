package db

import (
	"strings"
	"testing"
)

// With sequential scans off the plan names the index if the filter can use it at all.
func TestTaskAssetFilterUsesIndex(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	var plan string
	if err := tx.QueryRow(`EXPLAIN (FORMAT JSON) SELECT id FROM assets WHERE `+taskAssetFilter(`$1`), int64(1)).Scan(&plan); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan, "idx_av2_task_ids") {
		t.Fatalf("plan does not use idx_av2_task_ids:\n%s", plan)
	}
}
