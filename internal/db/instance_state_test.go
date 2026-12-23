package db

import (
	"testing"
)

// `autoar db restore` and AUTOAR_AUTO_RESTORE read the instance state before
// anything has opened the findings store, so its table does not exist yet.

func TestInstanceCountsEmptyDatabase(t *testing.T) {
	emptyTestDB(t)
	got, err := InstanceCounts()
	if err != nil || !got.IsFresh() {
		t.Fatalf("InstanceCounts on an empty database = %+v, %v; want a fresh instance", got, err)
	}
	if err := CreateFinding(&Finding{Title: "t", Host: "app.example.com"}); err != nil {
		t.Fatal(err)
	}
	if got, err = InstanceCounts(); err != nil || got.Findings != 1 || got.IsFresh() {
		t.Fatalf("InstanceCounts with a finding = %+v, %v; want 1 finding, not fresh", got, err)
	}
}
