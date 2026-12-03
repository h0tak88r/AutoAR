package db

import (
	"os"
	"path/filepath"
	"testing"
)

// A target scopes the list to one hunted domain and everything under it —
// across every scan that ever hit it, which is what scan_id can't do.
func TestFindingTargetFilterSQLite(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "target.db"))
	findingTargetContract(t)
}

// Prod runs Postgres: the suffix match and its ESCAPE clause must hold there
// too (LIKE ... ESCAPE is the one bit of this filter that is not plain SQL).
func TestFindingTargetFilterPostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	findingTargetContract(t)
	if c, _, err := findingDB(); err == nil {
		_ = c.exec(`DELETE FROM findings`)
	}
}

func findingTargetContract(t *testing.T) {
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
	hosts := []string{
		"example.com",
		"api.example.com",
		"deep.api.example.com",
		"notexample.com",       // must not match: no dot boundary
		"example.com.evil.net", // must not match: example.com is not the parent
		"other.org",
	}
	for i, h := range hosts {
		f := &Finding{Title: "hit " + h, Host: h, Severity: "high", Status: "discovered",
			ScanID: "scan-" + string(rune('a'+i))}
		if err := CreateFinding(f); err != nil {
			t.Fatalf("CreateFinding(%s): %v", h, err)
		}
	}

	want := map[string][]string{
		"example.com":          {"example.com", "api.example.com", "deep.api.example.com"},
		"api.example.com":      {"api.example.com", "deep.api.example.com"},
		"deep.api.example.com": {"deep.api.example.com"},
		"other.org":            {"other.org"},
		"notexample.com":       {"notexample.com"},
		"nothing.invalid":      {},
		// Reduced to the hostname before matching.
		"https://example.com/admin?x=1": {"example.com", "api.example.com", "deep.api.example.com"},
		"*.example.com":                 {"example.com", "api.example.com", "deep.api.example.com"},
		"example.com:8443":              {"example.com", "api.example.com", "deep.api.example.com"},
		"  EXAMPLE.COM.  ":              {"example.com", "api.example.com", "deep.api.example.com"},
	}
	for target, exp := range want {
		rows, total, err := ListFindings(FindingFilter{Target: target, Limit: 50})
		if err != nil {
			t.Fatalf("target %q: %v", target, err)
		}
		if total != len(exp) || len(rows) != len(exp) {
			got := make([]string, len(rows))
			for i, r := range rows {
				got[i] = r.Host
			}
			t.Errorf("target %q: got %v (total %d), want %v", target, got, total, exp)
			continue
		}
		seen := map[string]bool{}
		for _, r := range rows {
			seen[r.Host] = true
		}
		for _, h := range exp {
			if !seen[h] {
				t.Errorf("target %q: missing %s (got %v)", target, h, seen)
			}
		}
	}

	// An empty target is not a filter.
	if _, total, _ := ListFindings(FindingFilter{Limit: 50}); total != len(hosts) {
		t.Errorf("no target: total %d, want %d", total, len(hosts))
	}

	// The target combines with the other filters rather than replacing them.
	if _, total, _ := ListFindings(FindingFilter{Target: "example.com", Severity: "critical", Limit: 50}); total != 0 {
		t.Errorf("target + severity: total %d, want 0", total)
	}
}

// % and _ are legal in a DNS label, so the suffix LIKE must treat them as
// literals — otherwise a target carrying one matches hosts it does not cover.
func TestFindingTargetWildcardsAreLiteral(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "wild.db"))
	findingsTargetSQLite(t)
	for _, h := range []string{"a_b.example.com", "axb.example.com", "sub.a_b.example.com"} {
		if err := CreateFinding(&Finding{Title: h, Host: h, Status: "discovered"}); err != nil {
			t.Fatal(err)
		}
	}
	rows, total, err := ListFindings(FindingFilter{Target: "a_b.example.com", Limit: 50})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if total != 2 {
		got := make([]string, len(rows))
		for i, r := range rows {
			got[i] = r.Host
		}
		t.Fatalf("got %v (total %d), want a_b.example.com + sub.a_b.example.com", got, total)
	}
	for _, r := range rows {
		if r.Host == "axb.example.com" {
			t.Error("'_' was treated as a LIKE wildcard")
		}
	}
}

func TestNormalizeTarget(t *testing.T) {
	cases := map[string]string{
		"example.com":              "example.com",
		"  Example.COM ":           "example.com",
		"*.example.com":            "example.com",
		"example.com.":             "example.com",
		"https://api.example.com/": "api.example.com",
		"http://x.io:8080/a/b":     "x.io",
		"example.com:443":          "example.com",
		"":                         "",
		"   ":                      "",
	}
	for in, want := range cases {
		if got := NormalizeTarget(in); got != want {
			t.Errorf("NormalizeTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFindingHostCounts(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "counts.db"))
	findingsTargetSQLite(t)
	for _, h := range []string{"a.example.com", "a.example.com", "b.example.com", "other.org"} {
		if err := CreateFinding(&Finding{Title: "t " + h, Host: h, Status: "discovered"}); err != nil {
			t.Fatal(err)
		}
	}
	// One of them is closed: hideClosed must leave it out.
	closed := &Finding{Title: "closed", Host: "gone.example.com", Status: "discovered"}
	if err := CreateFinding(closed); err != nil {
		t.Fatal(err)
	}
	if err := UpdateFindingStatus(closed.ID, "rejected", "", ""); err != nil {
		t.Fatal(err)
	}

	all, err := FindingHostCounts("", false)
	if err != nil {
		t.Fatalf("FindingHostCounts: %v", err)
	}
	if all["a.example.com"] != 2 || all["b.example.com"] != 1 || all["other.org"] != 1 || all["gone.example.com"] != 1 {
		t.Errorf("counts = %v", all)
	}
	open, err := FindingHostCounts("", true)
	if err != nil {
		t.Fatalf("FindingHostCounts(hideClosed): %v", err)
	}
	if _, ok := open["gone.example.com"]; ok {
		t.Errorf("hideClosed kept a rejected finding: %v", open)
	}
}

func findingsTargetSQLite(t *testing.T) {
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
}
