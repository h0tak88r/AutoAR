package db

import (
	"fmt"
	"strings"
	"testing"
)

func TestReportsBecomeFindings(t *testing.T) {
	testDB(t)
	const h1 = "https://hackerone.com/reports/"
	says := func(id, state string, change func(*PlatformSubmission)) {
		t.Helper()
		s := PlatformSubmission{Platform: "h1", ReportID: id, Title: "Bug " + id, ProgramHandle: "acme", State: state, Severity: "high",
			URL: h1 + id, SubmittedAt: 1700000000, LastActivityAt: 1710000000, Reporter: "sam", Me: "sam"}
		if change != nil {
			change(&s)
		}
		if _, err := UpsertPlatformSubmissions([]PlatformSubmission{s}); err != nil {
			t.Fatal(err)
		}
	}
	sync := func(want int) {
		t.Helper()
		if n, err := AddReportFindings(); err != nil || n != want {
			t.Fatalf("made %d findings, %v; want %d", n, err, want)
		}
		if _, err := AnswerFindings(); err != nil {
			t.Fatal(err)
		}
	}
	// list says what a filter finds, by title.
	list := func(f FindingFilter) string {
		t.Helper()
		rows, _, err := ListFindings(f)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			c, _ := FindingCollabs([]int64{r.ID})
			line := r.Title + " " + r.Status
			if fc := c[r.ID]; fc != nil {
				line += fmt.Sprintf(" %s by %s", fc.PlatformStatus, fc.Reporter)
			}
			out = append(out, line)
		}
		return strings.Join(out, "; ")
	}
	at := func(ref string) *Finding {
		t.Helper()
		rows, _, err := ListFindings(FindingFilter{Finder: "reports", Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.ReportRef == h1+ref {
				return r
			}
		}
		return nil
	}
	wants := func(f FindingFilter, want string) {
		t.Helper()
		if got := list(f); got != want {
			t.Errorf("%+v finds %q, want %q", f, got, want)
		}
	}

	scan := &Finding{Title: "From a scan", Module: "nuclei", ScanID: "s1", Status: "submitted", Platform: "h1", ReportRef: "H1#5001"}
	if err := CreateFinding(scan); err != nil {
		t.Fatal(err)
	}
	says("5001", "triaged", nil)
	says("5002", "triaged", nil)
	says("5003", "duplicate", func(s *PlatformSubmission) { s.Reporter, s.People = "Mia", []string{"Mia"} })
	says("5004", "editing", nil)
	says("5005", "rtfs", func(s *PlatformSubmission) {
		s.Platform, s.URL, s.Reporter, s.Me = "ywh", "https://yeswehack.com/user/reports/5005", "mia", "sam"
	})
	sync(3)
	sync(0)
	wants(FindingFilter{Finder: "scans"}, "From a scan submitted triaged by sam")
	wants(FindingFilter{Finder: "reporter:mia", Sort: "title"}, "Bug 5003 dup duplicate by Mia; Bug 5005 rejected na by mia")
	wants(FindingFilter{Q: "mia", Sort: "title"}, "Bug 5003 dup duplicate by Mia; Bug 5005 rejected na by mia")
	if f := at("5002"); f == nil || f.FirstSeen != 1700000000 || f.UpdatedAt != 1710000000 || f.Program != "acme" || f.Severity != "high" || f.Platform != "h1" || f.Notes != "" {
		t.Errorf("made of 5002: %+v", f)
	}
	facets, err := GetFindingFacets("")
	if err != nil || len(facets.Reporters) != 2 || facets.Reporters[0].Count != 2 || !strings.EqualFold(facets.Reporters[0].Name, "mia") || facets.Reporters[1] != (NameFacet{"sam", 2}) {
		t.Errorf("reporters = %+v, %v", facets.Reporters, err)
	}

	// The finding goes with its report; a draft that is sent becomes one.
	says("5002", "resolved", nil)
	says("5004", "new", nil)
	sync(1)
	if f := at("5002"); f.Status != "resolved" {
		t.Errorf("5002 is %s, want resolved", f.Status)
	}

	// What somebody deletes stays away.
	if _, err := DeleteFindings([]int64{at("5004").ID}); err != nil {
		t.Fatal(err)
	}
	sync(0)

	// The bug was here before its link: one finding is enough, unless somebody wrote to both.
	hand := &Finding{Title: "By hand", Status: "submitted", Platform: "h1"}
	if err := CreateFinding(hand); err != nil {
		t.Fatal(err)
	}
	link := func(ref string) {
		t.Helper()
		if err := UpdateFindingFields(hand.ID, FindingEdit{ReportRef: &ref}); err != nil {
			t.Fatal(err)
		}
	}
	link(h1 + "5002")
	if f := at("5002"); f != nil {
		t.Errorf("5002 has two findings: %+v", f)
	}
	wants(FindingFilter{Q: "By hand"}, "By hand submitted resolved by sam")
	sync(0)
	if _, err := AddFindingComment(at("5003").ID, "sam", "asked mia"); err != nil {
		t.Fatal(err)
	}
	link(h1 + "5003")
	wants(FindingFilter{Q: "By hand"}, "By hand submitted duplicate by Mia")
	if at("5003") == nil {
		t.Error("the finding with a comment is gone")
	}
	sync(1) // 5002 has no finding any more
	kept := addTestFile(t, at("5002").ID, "proof.txt", []byte("proof"))
	link(h1 + "5002")
	if f := at("5002"); f == nil || readFindingFile(t, f.ID, kept.ID) != "proof" {
		t.Errorf("the finding with a file: %+v", f)
	}
	link("")
	wants(FindingFilter{Q: "By hand"}, "By hand submitted  by ")

	// Added by its link, before the platform told us of it.
	f := &Finding{Title: ReportTitle("5006"), Platform: "h1", Status: "submitted", ReportRef: h1 + "5006#activity-1"}
	MarkReportFinding(f, "5006")
	if err := CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	says("5006", "informative", func(s *PlatformSubmission) { s.Reporter = "mia" })
	sync(0)
	if got, err := GetFinding(f.ID); err != nil || got.Title != "Bug 5006" || got.Program != "acme" || got.FirstSeen != 1700000000 || got.Status != "wontfix" {
		t.Errorf("made of a link: %+v, %v", got, err)
	}
	if _, err := DeleteFindings([]int64{f.ID}); err != nil {
		t.Fatal(err)
	}
	sync(0)
}
