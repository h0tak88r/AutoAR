package db

import (
	"os"
	"testing"
)

// `autoar db restore` and AUTOAR_AUTO_RESTORE read the instance state before
// anything has opened the findings store, so its table does not exist yet.

func TestInstanceCountsEmptyDatabaseSQLite(t *testing.T) {
	huntStoreSQLite(t)
	instanceCountsEmpty(t)
}

func TestInstanceCountsEmptyDatabasePostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	huntStoreInit(t)
	instanceCountsEmpty(t)
}

func instanceCountsEmpty(t *testing.T) {
	t.Helper()
	if err := EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	c, err := triageDB()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.exec(`DROP TABLE IF EXISTS findings`); err != nil {
		t.Fatal(err)
	}
	findingReadyOnce = false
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
