package db

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindingRefsSQLite(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "finding_refs.db"))
	findingRefsContract(t)
}

// Prod runs Postgres: the IN list placeholders, the triage join and the
// stage expression must hold there too.
func TestFindingRefsPostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	findingRefsContract(t)
}

func findingRefsContract(t *testing.T) {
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
	var made []int64
	t.Cleanup(func() { _, _ = DeleteFindings(made) })
	add := func(title, severity, status string) int64 {
		t.Helper()
		f := &Finding{Title: title, Severity: severity, Status: status, Host: "refs.example.test", Program: "refs-contract", Platform: "h1"}
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		made = append(made, f.ID)
		return f.ID
	}
	validated := add("refs: validated", "medium", "validated")
	submitted := add("refs: submitted", "low", "submitted")
	fresh := add("refs: fresh", "info", "discovered")

	if refs, err := FindingRefs(nil); err != nil || len(refs) != 0 {
		t.Fatalf("empty ids = %v %v", refs, err)
	}
	refs, err := FindingRefs([]int64{validated, submitted, fresh, 987654321})
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 3 {
		t.Fatalf("refs = %+v, want the 3 existing findings", refs)
	}
	if _, ok := refs[987654321]; ok {
		t.Fatal("a missing id was returned")
	}
	want := map[int64]FindingRef{
		validated: {Title: "refs: validated", Severity: "medium", Stage: "reportable"},
		submitted: {Title: "refs: submitted", Severity: "low", Stage: "reported"},
		fresh:     {Title: "refs: fresh", Severity: "info", Stage: "not_reviewed"},
	}
	for id, w := range want {
		got := refs[id]
		if got.ID != id || got.Title != w.Title || got.Severity != w.Severity || got.Stage != w.Stage ||
			got.Host != "refs.example.test" || got.Program != "refs-contract" || got.Platform != "h1" {
			t.Errorf("ref %d = %+v, want %+v", id, got, w)
		}
	}
}
