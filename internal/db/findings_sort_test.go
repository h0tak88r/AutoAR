package db

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindingSortSQLite(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "sort.db"))
	findingSortContract(t)
}

func TestFindingSortPostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	waitFindingSearchIndexBuild() // one that an earlier test left behind can deadlock with the schema
	findingSortContract(t)
	if c, _, err := findingDB(); err == nil {
		waitFindingSearchIndexBuild() // its lock would make the DROPs fail silently
		_ = c.exec(`DROP TABLE IF EXISTS findings`)
		_ = c.exec(`DROP TABLE IF EXISTS ai_triage`)
	}
}

// Every column sorts over the whole list in both directions, with the empty
// values last and pages that neither repeat nor skip a row.
func findingSortContract(t *testing.T) {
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
	for _, f := range []*Finding{
		{Title: "a", Host: "z.example.com", Program: "Zeta", Severity: "low", Status: "submitted", ReportRef: "https://example.com/2", FirstSeen: 100},
		{Title: "B", Host: "a.example.com", Program: "acme", Severity: "critical", Status: "discovered", Evidence: "seen", FirstSeen: 300},
		{Title: "c", Severity: "", Status: "rejected", FirstSeen: 200},
		{Title: "D", Host: "m.example.com", Program: "acme", Severity: "medium", Status: "discovered", Evidence: "seen", FKey: "k-d", ReportRef: "https://example.com/1", FirstSeen: 400},
	} {
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	list := func(f FindingFilter) string {
		t.Helper()
		rows, _, err := ListFindings(f)
		if err != nil {
			t.Fatalf("sort %q: %v", f.Sort, err)
		}
		out := ""
		for _, r := range rows {
			out += r.Title
		}
		return out
	}
	for sort, want := range map[string]string{
		"title": "aBcD", "-title": "DcBa",
		"host": "BDac", "-host": "aDBc",
		"severity": "aDBc", "-severity": "BDac",
		"status": "DBac", "-status": "caDB",
		"program": "DBac", "-program": "aDBc",
		"report": "DacB", "-report": "aDcB",
		"added": "acBD", "-added": "DBca",
	} {
		if got := list(FindingFilter{Sort: sort}); got != want {
			t.Errorf("sort %q = %s, want %s", sort, got, want)
		}
		paged := ""
		for i := range 4 {
			paged += list(FindingFilter{Sort: sort, Limit: 1, Offset: i})
		}
		if paged != want {
			t.Errorf("sort %q page by page = %s, want %s", sort, paged, want)
		}
	}
	for _, bad := range []string{"owner", "--title", "title; DROP TABLE findings", "-"} {
		if _, _, err := ListFindings(FindingFilter{Sort: bad}); err == nil || !strings.HasPrefix(err.Error(), "unknown sort") {
			t.Errorf("sort %q: %v, want it refused", bad, err)
		}
	}

	// The review's severity is the one shown: a person's edit replaces it.
	if err := UpsertTriage(&TriageRecord{ID: "k-d", Status: "done", Verdict: "likely", AISeverity: "high"}); err != nil {
		t.Fatal(err)
	}
	d, err := GetFindingByFKey("k-d")
	if err != nil || d == nil || d.AI == nil || d.AI.Severity != "high" {
		t.Fatalf("reviewed finding: %+v, %v", d, err)
	}
	low := "low"
	if err := UpdateFindingFields(d.ID, FindingEdit{Severity: &low}); err != nil {
		t.Fatal(err)
	}
	if d, err = GetFinding(d.ID); err != nil || d.Severity != "low" || d.AI == nil || d.AI.Severity != "low" || d.AI.Verdict != "likely" {
		t.Fatalf("after the edit: %+v, review %+v, %v", d, d.AI, err)
	}
	if got := list(FindingFilter{Severity: "low", Sort: "title"}); got != "aD" {
		t.Errorf("severity filter after the edit = %s, want aD", got)
	}
}
