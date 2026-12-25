package db

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFindingFindersAndGroups(t *testing.T) {
	testDB(t)
	for i, f := range []*Finding{
		{Title: "a", Module: "hunt", HuntID: 7, HuntName: "acme web", HuntCheck: "verified", Host: "App.example.com", Platform: "h1", Program: "Acme", Severity: "high", FirstSeen: 10},
		{Title: "b", Module: "hunt", HuntID: 7, HuntName: "acme web", Host: "app.example.com", Platform: "h1", Program: "acme", Severity: "low", FirstSeen: 60},
		{Title: "c", Module: "hunt", HuntID: 8, HuntName: "acme api", Severity: "low", FirstSeen: 20},
		{Title: "d", Module: "nuclei", ScanID: "s", Host: "api.example.com", Severity: "critical", FirstSeen: 30},
		{Title: "e", Module: "exposure", Severity: "odd", FirstSeen: 40},
		{Title: "f", ScanID: "private", Host: "secret.example.com", Program: "hidden", Severity: "high", FirstSeen: 90},
		{Title: "g", Module: "platform-report", Platform: "h1", Program: "acme", FirstSeen: 50},
		{Title: "h", FirstSeen: 5},
	} {
		f.FKey = fmt.Sprint("k-", i)
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := SetScanPrivate("private", "admin", true); err != nil {
		t.Fatal(err)
	}
	// Hunt 7 found d and f again, which scans had found, and hunt 8 what hunt 7 had.
	for n, id := range map[int64]string{1: "d", 2: "f", 3: "a"} {
		f, err := findingTitled(id)
		if err != nil {
			t.Fatal(err)
		}
		if err := SaveHuntEngineFinding(HuntEngineFinding{EngineID: n, TaskID: 7 + n/3, FindingID: f, Linked: true}); err != nil {
			t.Fatal(err)
		}
	}
	// A link of a copy says nothing new, and one from before the column has no hunt.
	if err := SaveHuntEngineFinding(HuntEngineFinding{EngineID: 4, TaskID: 9, FindingID: 0, Linked: true}); err != nil {
		t.Fatal(err)
	}
	names := func(f FindingFilter) string {
		t.Helper()
		f.Sort = "title"
		rows, n, err := ListFindings(f)
		if err != nil || n != len(rows) {
			t.Fatalf("%+v: %d of %d, %v", f, len(rows), n, err)
		}
		out := ""
		for _, r := range rows {
			out += r.Title
		}
		return out
	}
	for finder, want := range map[string]string{"": "abcdefgh", "hunts": "abcdf", "hunt:7": "abdf", "hunt:8": "ac", "hunt:9": "", "scans": "def", "reports": "g", "manual": "h"} {
		if got := names(FindingFilter{Finder: finder}); got != want {
			t.Errorf("finder %q lists %q, want %q", finder, got, want)
		}
	}
	for by, want := range map[string]string{
		"hunt":     "7 acme web 2 60, 8 acme api 1 20,   4 50",
		"program":  "h1|acme acme 3 60,   4 40",
		"host":     "app.example.com  2 60, api.example.com  1 30,   4 50",
		"severity": "critical  1 30, high  1 10, low  2 60,   3 50",
		"status":   "pending  7 60",
		"report":   "none  7 60",
	} {
		member := FindingFilter{ExcludePrivate: true}
		groups, total, err := ListFindingGroups(member, by)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for i, g := range groups {
			got = append(got, fmt.Sprint(g.Key, " ", strings.ToLower(g.Name), " ", g.Count, " ", g.Last))
			one := member
			one.GroupBy, one.GroupKey = by, g.Key
			if rows := names(one); len(rows) != g.Count || strings.Contains(rows, "f") {
				t.Errorf("group %s %q lists %q, want %d", by, g.Key, rows, g.Count)
			}
			one = member
			one.Limit, one.Offset = 1, i
			if page, n, err := ListFindingGroups(one, by); err != nil || n != total || len(page) != 1 || page[0].Key != g.Key {
				t.Errorf("page %d by %s = %+v of %d, %v", i, by, page, n, err)
			}
		}
		if strings.Join(got, ", ") != want || total != len(groups) {
			t.Errorf("by %s: %s (%d)\nwant %s", by, strings.Join(got, ", "), total, want)
		}
	}
	if groups, _, err := ListFindingGroups(FindingFilter{Finder: "hunt:7", ExcludePrivate: true}, "program"); err != nil || len(groups) != 2 || fmt.Sprint(groups[0].Severities) != "map[high:1 low:1]" {
		t.Errorf("groups = %+v, %v", groups, err)
	}
	view, err := GetFindingFacetsView("", false, true)
	if err != nil || fmt.Sprint(view.Hunts) != "[{8 acme api 2} {7 acme web 3}]" {
		t.Errorf("hunts = %+v, %v", view.Hunts, err)
	}
	bugs, _, err := FindingStateCounts(FindingFilter{ExcludePrivate: true})
	if err != nil || bugs["pending"] != 7 {
		t.Errorf("counts = %v, %v: a private scan must not show in them", bugs, err)
	}
}

func findingTitled(title string) (id int64, err error) {
	c, _, err := findingDB()
	if err != nil {
		return 0, err
	}
	err = c.query(`SELECT id FROM findings WHERE title = ?`, func(r rowScanner) error { return r.Scan(&id) }, title)
	return id, err
}

// Findings from before the column get their hunt from their notes, once.
func TestFillFindingHunts(t *testing.T) {
	testDB(t)
	old := &Finding{Title: "old", Module: "hunt", FKey: "old", Notes: "Found by AutoAR Hunt (hunt 41)\nCheck: idor\n\nThe invoice of another customer."}
	odd := &Finding{Title: "odd", Module: "hunt", FKey: "odd", Notes: "Mine: Found by AutoAR Hunt (hunt 42)"}
	scan := &Finding{Title: "scan", Module: "nuclei", FKey: "scan", Notes: "Found by AutoAR Hunt (hunt 43)"}
	for _, f := range []*Finding{old, odd, scan} {
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"", "acme web"} { // the update and one more start
		waitFindingSearchIndexBuild() // a new process has none of its own
		findingReady.on = nil
		hunts, err := FindingHunts()
		if err != nil || len(hunts) != 2 || hunts[old.ID] != (FindingHunt{ID: 41, Name: name}) || hunts[odd.ID].ID != 0 {
			t.Fatalf("hunts = %+v, %v", hunts, err)
		}
		if err := SetFindingHunt(old.ID, FindingHunt{ID: 41, Name: "acme web"}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFindingShort(t *testing.T) {
	long := strings.Repeat("فاتورة ", 60)
	for _, c := range []struct {
		f    Finding
		want string
	}{
		{Finding{Notes: "## Overview\n\n**Any** user reads `GET /v1/invoices/2`,\r\n- see [the docs](https://example.com/a_(b)) and _this_ snake_case_name"},
			"Overview Any user reads GET /v1/invoices/2, see the docs and this snake_case_name"},
		{Finding{Module: "hunt", Notes: "Found by AutoAR Hunt (hunt 7)\nCheck: idor\nURL: https://example.com\n\nThe invoice of another customer.\n\nEvidence:\n1. Log in"},
			"The invoice of another customer."},
		{Finding{Module: "hunt", Notes: "Found by AutoAR Hunt (hunt 7)\n\nEvidence:\nThe answer has the invoice."}, "The answer has the invoice."},
		{Finding{Notes: "```http\nGET / HTTP/1.1\n```\n| a | b |\n|---|---|\n| 1 | 2 |"}, "GET / HTTP/1.1 a b 1 2"},
		{Finding{Notes: "<img src=x onerror=alert(1)>"}, "<img src=x onerror=alert(1)>"}, // the page escapes it
		{Finding{ReportMD: "# Report\nReads it", MatchedAt: "https://example.com/"}, "Report Reads it"},
		{Finding{Module: "nuclei", MatchedAt: "https://example.com/x"}, "https://example.com/x"},
		{Finding{Module: "platform-report", Notes: "Paid 500 USD", ReportMD: "x", MatchedAt: "y"}, ""},
		{Finding{Notes: long}, strings.TrimSpace(string([]rune(long)[:160]))},
	} {
		if got := strings.TrimSpace(findingShort(&c.f)); got != c.want || utf8.RuneCountInString(got) > 160 || strings.ContainsAny(got, "\r\n") {
			t.Errorf("short of %q = %q, want %q", c.f.Notes, got, c.want)
		}
	}
}
