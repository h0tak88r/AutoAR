package db

import (
	"os"
	"path/filepath"
	"testing"
)

// Re-pasting a batch of write-ups is the normal accident, and title+host is the
// only identity a hand-entered finding has (FKey is the scanner's hit key and
// is empty on all of them).
func TestFindingIDByTitleHostSQLite(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "bulk.db"))
	findingDedupeContract(t)
}

// Prod runs Postgres: LOWER() over a COALESCE'd column is the one piece here
// that is not identical SQL on both backends.
func TestFindingIDByTitleHostPostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	findingDedupeContract(t)
	if c, _, err := findingDB(); err == nil {
		_ = c.exec(`DELETE FROM findings`)
	}
}

func findingDedupeContract(t *testing.T) {
	t.Helper()
	t.Setenv("AUTOAR_SILENT", "true")
	SetDB(nil)
	t.Cleanup(func() { SetDB(nil) })
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	if err := InitSchema(); err != nil {
		t.Fatal(err)
	}
	if c, _, err := findingDB(); err == nil {
		_ = c.exec(`DELETE FROM findings`)
	}

	first := &Finding{Title: "Stored XSS in the guest portal", Host: "guest.example.com", Status: "drafted"}
	if err := CreateFinding(first); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	noHost := &Finding{Title: "Open redirect in /go", Status: "discovered"}
	if err := CreateFinding(noHost); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	// The same write-up re-pasted rarely keeps its casing.
	if id, err := FindingIDByTitleHost("stored xss IN the Guest Portal", "GUEST.example.COM", false); err != nil || id != first.ID {
		t.Errorf("case-insensitive match = %d (%v), want %d", id, err, first.ID)
	}
	// A finding with no host is still matchable, and NULL host must not break
	// the comparison (the column is nullable on Postgres).
	if id, err := FindingIDByTitleHost("Open redirect in /go", "", false); err != nil || id != noHost.ID {
		t.Errorf("hostless match = %d (%v), want %d", id, err, noHost.ID)
	}
	// Same title on a different host is a different finding — that is exactly
	// the "same bug class, several hosts" batch, and it must all land.
	if id, _ := FindingIDByTitleHost("Stored XSS in the guest portal", "other.example.com", false); id != 0 {
		t.Errorf("a different host matched %d", id)
	}
	if id, _ := FindingIDByTitleHost("nothing like this", "guest.example.com", false); id != 0 {
		t.Errorf("a different title matched %d", id)
	}
	if id, _ := FindingIDByTitleHost("   ", "", false); id != 0 {
		t.Errorf("an empty title matched %d", id)
	}
}
