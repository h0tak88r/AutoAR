package db

import (
	"os"
	"path/filepath"
	"testing"
)

// The search box used to look at five columns, so a word living only in the
// notes, the program, the scan id, the evidence or the AI's reason could not
// be found at all. It now matches every text field.
func TestFindingSearchAnyFieldSQLite(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "search.db"))
	findingSearchContract(t)
}

// Prod runs Postgres, and the haystack is the one piece of this that is not
// plain SQL: COALESCE over a LEFT JOIN, string concatenation with ||, and
// LIKE ... ESCAPE. All three have to behave the same on both backends.
func TestFindingSearchAnyFieldPostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	findingSearchContract(t)
	if c, _, err := findingDB(); err == nil {
		_ = c.exec(`DELETE FROM findings`)
		_ = c.exec(`DELETE FROM ai_triage`)
	}
}

func searchIDs(t *testing.T, q string) map[int64]bool {
	t.Helper()
	rows, _, err := ListFindings(FindingFilter{Q: q, Limit: 100})
	if err != nil {
		t.Fatalf("ListFindings(q=%q): %v", q, err)
	}
	out := map[int64]bool{}
	for _, r := range rows {
		out[r.ID] = true
	}
	return out
}

func findingSearchContract(t *testing.T) {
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
		_ = c.exec(`DELETE FROM ai_triage`)
	}

	// Each finding hides the word "needle" in a different column, so a miss
	// names the exact field the search stopped covering.
	byField := map[string]*Finding{
		"title":       {Title: "needle in the title", Host: "a.test"},
		"host":        {Title: "t", Host: "needle.test"},
		"cve":         {Title: "t", Host: "b.test", CVE: "CVE-2026-NEEDLE"},
		"program":     {Title: "t", Host: "c.test", Program: "needle-corp", Platform: "h1"},
		"notes":       {Title: "t", Host: "d.test", Notes: "triaged, needle found in the body"},
		"scan_id":     {Title: "t", Host: "e.test", ScanID: "scan-needle-001"},
		"template_id": {Title: "t", Host: "f.test", TemplateID: "needle-exposure"},
		"matched_at":  {Title: "t", Host: "g.test", MatchedAt: "https://g.test/needle?x=1"},
		"module":      {Title: "t", Host: "h.test", Module: "needle"},
		"status":      {Title: "t", Host: "i.test", Status: "drafted"},
		"source":      {Title: "t", Host: "k.test", Source: "needle-importer"},
	}
	ids := map[string]int64{}
	for field, f := range byField {
		if f.Status == "" {
			f.Status = "discovered"
		}
		if f.Severity == "" {
			f.Severity = "medium"
		}
		if err := CreateFinding(f); err != nil {
			t.Fatalf("CreateFinding(%s): %v", field, err)
		}
		ids[field] = f.ID
	}
	// report_md is not written by CreateFinding — the report writer sets it
	// afterwards — so this one goes through the real updater.
	drafted := &Finding{Title: "plain", Host: "md.test", Severity: "low", Status: "discovered"}
	if err := CreateFinding(drafted); err != nil {
		t.Fatalf("CreateFinding(drafted): %v", err)
	}
	if err := UpdateFindingReport(drafted.ID, "## Impact\n\nthe needle is in the draft"); err != nil {
		t.Fatalf("UpdateFindingReport: %v", err)
	}
	ids["report_md"] = drafted.ID

	// One finding with no AI review at all: the LEFT JOIN makes every t.*
	// column NULL for it, and a missing COALESCE would drop it from every
	// result. It is the most likely regression, so it gets its own check.
	unreviewed := ids["notes"]

	// Raw scanner evidence is deliberately NOT searched: it is full of random
	// tokens (Cloudflare challenge blobs, base64) that short queries match by
	// accident, which is exactly how "dji sso" once returned two unrelated
	// nuclei findings. This is the negative control for that exclusion.
	noisy := &Finding{Title: "plain", Host: "noise.test", Severity: "info", Status: "discovered",
		Evidence: `{"body":"cf_chl needle Ippm2b4MVqUcJb0ZWkW"}`}
	if err := CreateFinding(noisy); err != nil {
		t.Fatalf("CreateFinding(noisy): %v", err)
	}

	hits := searchIDs(t, "needle")
	if hits[noisy.ID] {
		t.Error("a word found only in raw scanner evidence matched; evidence must stay out of the haystack")
	}
	for field, id := range ids {
		if field == "status" {
			continue // that row carries no needle; it is the negative control
		}
		if !hits[id] {
			t.Errorf("searching \"needle\" missed the finding whose only match is in %s", field)
		}
	}
	if hits[ids["status"]] {
		t.Error("a finding without the term was returned")
	}
	if !hits[unreviewed] {
		t.Error("a finding with no AI review was dropped — COALESCE over the LEFT JOIN is missing")
	}

	// A word that exists ONLY in the joined AI review has to be searchable:
	// the reason the model gave is often the only place a detail is written
	// down. The review joins on fkey, so the finding needs one.
	reviewed := &Finding{Title: "plain title", Host: "ai.test", Severity: "high",
		Status: "discovered", FKey: "fkey-search-1"}
	if err := CreateFinding(reviewed); err != nil {
		t.Fatalf("CreateFinding(reviewed): %v", err)
	}
	if err := UpsertTriage(&TriageRecord{
		ID: "fkey-search-1", ScanID: "s", Title: "plain title", Host: "ai.test",
		Verdict: "true_positive", Reason: "confirmed by replaying the haystackword probe", Status: "done",
	}); err != nil {
		t.Fatalf("UpsertTriage: %v", err)
	}
	if got := searchIDs(t, "haystackword"); !got[reviewed.ID] {
		t.Error("a word that appears only in the AI review's reason was not found")
	}

	// Several words must ALL appear, but each may be in a different field.
	// This is the case the old single-substring match could never serve.
	two := searchIDs(t, "needle drafted")
	if len(two) != 0 {
		t.Errorf("\"needle drafted\" matched %d finding(s); no row has both", len(two))
	}
	if got := searchIDs(t, "needle corp"); !got[ids["program"]] {
		t.Error("\"needle corp\" did not match the finding whose program is needle-corp")
	}
	if got := searchIDs(t, "  NEEDLE   Title  "); !got[ids["title"]] {
		t.Error("search is not case-insensitive or does not collapse whitespace")
	}

	// LIKE wildcards in the query are literal. Without ESCAPE, "%" would match
	// everything and "_" any character, so a search for a literal one would
	// quietly return the whole table.
	if got := searchIDs(t, "%"); len(got) != 0 {
		t.Errorf("a bare %% matched %d finding(s) — the LIKE wildcard is not escaped", len(got))
	}
	if got := searchIDs(t, "needle_in"); len(got) != 0 {
		t.Errorf("\"needle_in\" matched %d finding(s); _ must not act as a wildcard", len(got))
	}
	if got := searchIDs(t, "needle in"); !got[ids["title"]] {
		t.Error("\"needle in\" should match the title by two terms")
	}

	// An empty or whitespace-only query filters nothing.
	all, _, err := ListFindings(FindingFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if got := searchIDs(t, "   "); len(got) != len(all) {
		t.Errorf("a blank query returned %d of %d findings", len(got), len(all))
	}
}

func TestSearchTerms(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []string
	}{
		{"dji", []string{"dji"}},
		{"  DJI  SSO ", []string{"dji", "sso"}},
		{"", nil},
		{"   ", nil},
		{"a b c d e f g h i j", []string{"a", "b", "c", "d", "e", "f", "g", "h"}}, // capped at 8
	} {
		got := searchTerms(c.in)
		if len(got) != len(c.want) {
			t.Errorf("searchTerms(%q) = %v, want %v", c.in, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("searchTerms(%q) = %v, want %v", c.in, got, c.want)
				break
			}
		}
	}
}
