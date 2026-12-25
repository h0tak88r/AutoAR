package db

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Every stored combination of status, verdicts and platform answer: what it reads as, that
// each column changes for itself, and that filters, counts and groups go by the rows.
func TestFindingStateOfEveryCombination(t *testing.T) {
	testDB(t)
	statuses := []string{}
	for s := range ValidFindingStatuses {
		statuses = append(statuses, s)
	}
	slices.Sort(statuses)
	reports := map[string]string{"submitted": "submitted", "resolved": "accepted", "dup": "duplicate", "wontfix": "rejected"}
	answers := map[string]string{"": "", "submitted": "submitted", "needs_info": "submitted", "triaged": "accepted", "resolved": "accepted",
		"paid": "accepted", "duplicate": "duplicate", "informative": "rejected", "na": "rejected"}
	if len(answers) != len(PlatformStatuses)+1 {
		t.Fatalf("%d answers of a platform, want all %d", len(answers)-1, len(PlatformStatuses))
	}
	type pair struct{ bug, report string }
	want := map[int64]pair{}
	for _, status := range statuses {
		for _, person := range []string{"", "not_reviewed", "needs_manual_review", "true_positive", "likely", "needs_more_impact", "false_positive"} {
			for _, hunt := range []string{"", "true_positive", "likely", "needs_more_impact", "false_positive", "needs_manual_review"} {
				for answer, answered := range answers {
					if answer != "" && answer != "triaged" && hunt != "" { // the answers alone are enough
						continue
					}
					f := &Finding{Title: strings.Join([]string{status, person, hunt, answer}, "|"), Status: status, Severity: "low", FKey: fmt.Sprint("k-", len(want))}
					if err := CreateFinding(f); err != nil {
						t.Fatal(err)
					}
					if person != "" || hunt != "" {
						if err := UpsertTriage(&TriageRecord{ID: f.FKey, Verdict: hunt, HumanVerdict: person, CreatedAt: 1, UpdatedAt: 1}); err != nil {
							t.Fatal(err)
						}
					}
					if answer != "" {
						if _, err := SetFindingCollab(f.ID, FindingCollabPatch{PlatformStatus: &answer}, "operator"); err != nil {
							t.Fatal(err)
						}
					}
					p := pair{"pending", firstOf(answered, reports[status], "none")}
					switch reported := p.report != "none"; {
					case status == "fixed":
						p.bug = "fixed"
					case person == "false_positive":
						p.bug = "false_positive"
					case person == "needs_more_impact":
						p.bug = "ignored"
					case person == "true_positive" || person == "likely":
						p.bug = "confirmed"
					case slices.Contains([]string{"validated", "drafted", "approved", "submitted", "resolved", "dup", "wontfix"}, status):
						p.bug = "confirmed"
					case person != "": // nobody has decided
					case status == "rejected" && hunt == "needs_more_impact":
						p.bug = "ignored"
					case status == "rejected":
						p.bug = "false_positive"
					case reported || hunt == "true_positive" || hunt == "likely":
						p.bug = "confirmed"
					case hunt == "false_positive":
						p.bug = "false_positive"
					case hunt == "needs_more_impact":
						p.bug = "ignored"
					}
					want[f.ID] = p
				}
			}
		}
	}
	all := func(f FindingFilter) map[int64]pair {
		t.Helper()
		out := map[int64]pair{}
		f.Limit = 500
		for {
			rows, total, err := ListFindings(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				out[r.ID] = pair{r.BugStatus, r.ReportState}
			}
			if f.Offset += len(rows); len(rows) == 0 || f.Offset >= total {
				if len(out) != total {
					t.Fatalf("%d rows, and the list says %d", len(out), total)
				}
				return out
			}
		}
	}
	for id, got := range all(FindingFilter{}) {
		if got != want[id] {
			f, _ := GetFinding(id)
			t.Errorf("%s reads as %v, want %v", f.Title, got, want[id])
		}
	}

	// The filters give exactly those rows, and the counts and groups agree with them.
	for _, f := range []FindingFilter{{}, {BugStatus: []string{"confirmed"}, ReportState: []string{"none"}}, {BugStatus: []string{"pending"}},
		{BugStatus: []string{"pending", "ignored"}, ReportState: []string{"accepted", "duplicate"}}, {ReportState: []string{"submitted"}}} {
		rows := all(f)
		in := func(list []string, v string) bool { return len(list) == 0 || slices.Contains(list, v) }
		bugs, reps, n := map[string]int{}, map[string]int{}, 0
		for id, p := range want {
			if in(f.BugStatus, p.bug) && in(f.ReportState, p.report) {
				if n++; rows[id] != p {
					t.Fatalf("%+v does not list %v", f, p)
				}
			}
			if in(f.ReportState, p.report) {
				bugs[p.bug]++
			}
			if in(f.BugStatus, p.bug) {
				reps[p.report]++
			}
		}
		if n == 0 || n != len(rows) {
			t.Fatalf("%+v lists %d findings, want %d", f, len(rows), n)
		}
		gotBugs, gotReps, err := FindingStateCounts(f)
		if err != nil || fmt.Sprint(gotBugs) != fmt.Sprint(bugs) || fmt.Sprint(gotReps) != fmt.Sprint(reps) {
			t.Fatalf("%+v counts %v and %v, %v, want %v and %v", f, gotBugs, gotReps, err, bugs, reps)
		}
		for by, count := range map[string]map[string]int{"status": bugs, "report": reps} {
			groups, total, err := ListFindingGroups(f, by)
			if err != nil || total != len(groups) {
				t.Fatalf("%d groups, %d in total, %v", len(groups), total, err)
			}
			sum := 0
			for _, g := range groups {
				sum += g.Count
				if g.Severities["low"] != g.Count || f.BugStatus == nil && f.ReportState == nil && g.Count != count[g.Key] {
					t.Fatalf("group %+v, want %d", g, count[g.Key])
				}
				only := f
				only.GroupBy, only.GroupKey = by, g.Key
				if got := all(only); len(got) != g.Count {
					t.Fatalf("group %s %s has %d findings and lists %d", by, g.Key, g.Count, len(got))
				}
			}
			if sum != n {
				t.Fatalf("the groups by %s have %d findings, want %d", by, sum, n)
			}
		}
	}

	// One of each kind is enough for the changes, whatever it was stored as before.
	i := 0
	for id, was := range want {
		if i++; i%7 != 0 {
			continue
		}
		for _, bug := range BugStatuses {
			if err := CopyFindingState(id, &bug, nil); err != nil {
				t.Fatal(err)
			}
			if f, err := GetFinding(id); err != nil || (pair{f.BugStatus, f.ReportState}) != (pair{bug, was.report}) {
				t.Fatalf("%s: status %s gives %s and %s, %v, want report %s", f.Title, bug, f.BugStatus, f.ReportState, err, was.report)
			}
			for _, report := range append([]string{"none", "submitted", "accepted", "rejected", "duplicate"}, was.report) {
				if err := CopyFindingState(id, nil, &report); err != nil {
					t.Fatal(err)
				}
				if f, err := GetFinding(id); err != nil || (pair{f.BugStatus, f.ReportState}) != (pair{bug, report}) {
					t.Fatalf("%s: report %s gives %s and %s, %v, want status %s", f.Title, report, f.BugStatus, f.ReportState, err, bug)
				}
			}
		}
		if i > 400 {
			break
		}
	}
}

func firstOf(words ...string) string {
	for _, w := range words {
		if w != "" {
			return w
		}
	}
	return ""
}

// The labels of the API and the MCP tools say the same as the two columns, whichever of
// them was used, and the platform's exact answer stays while it fits.
func TestFindingStateAndTheOldWords(t *testing.T) {
	testDB(t)
	for _, key := range []string{"k", ""} { // from a scan, and one added by hand has no verdict to hold it
		f := &Finding{Title: "IDOR on invoices", Severity: "low", FKey: key}
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct{ bug, report, stage string }{
			{"confirmed", "none", "reportable"}, {"confirmed", "submitted", "reported"}, {"false_positive", "submitted", "reported"},
			{"false_positive", "none", "not_reportable"}, {"ignored", "none", "not_reportable"}, {"fixed", "none", "not_reportable"},
			{"fixed", "accepted", "reported"}, {"confirmed", "none", "reportable"}, {"pending", "none", "not_reviewed"},
		} {
			if err := CopyFindingState(f.ID, &c.bug, &c.report); err != nil {
				t.Fatal(err)
			}
			refs, err := FindingRefs([]int64{f.ID})
			if err != nil || refs[f.ID].Stage != c.stage {
				t.Fatalf("%+v has the label %s, %v", c, refs[f.ID].Stage, err)
			}
		}
		bug := "false_positive"
		if err := CopyFindingState(f.ID, &bug, nil); err != nil {
			t.Fatal(err)
		}
		if err := UpdateFindingStatus(f.ID, "resolved", "", ""); err != nil {
			t.Fatal(err)
		}
		got, err := GetFinding(f.ID)
		if want := map[bool]string{true: "false_positive", false: "confirmed"}[key != ""]; err != nil || got.BugStatus != want || got.ReportState != "accepted" {
			t.Fatalf("finding = %+v, %v, want %s: a person's verdict wins, the status is read the old way", got, err, want)
		}
		answer, accepted, rejected := "paid", "accepted", "rejected"
		if _, err := SetFindingCollab(f.ID, FindingCollabPatch{PlatformStatus: &answer}, "operator"); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct{ report, want string }{{accepted, "paid"}, {rejected, "informative"}} {
			if err := SetFindingState(f.ID, nil, &c.report); err != nil {
				t.Fatal(err)
			}
			if all, err := FindingCollabs([]int64{f.ID}); err != nil || all[f.ID].PlatformStatus != c.want {
				t.Fatalf("collab = %+v, %v, want %s", all[f.ID], err, c.want)
			}
		}
	}
}

// The word of a person counts more than that of a hunt or a review, also when it is the same.
func TestPersonRepeatsTheWordOfAReview(t *testing.T) {
	testDB(t)
	for _, c := range []struct{ verdict, word, later, want string }{
		{"likely", "confirmed", "needs_manual_review", "confirmed"},
		{"false_positive", "false_positive", "likely", "false_positive"},
		{"needs_manual_review", "pending", "likely", "confirmed"}, // nothing was decided
	} {
		f := &Finding{Title: "SSRF " + c.word, Severity: "high", FKey: "review-" + c.word}
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		review := func(verdict string) {
			if err := UpsertTriage(&TriageRecord{ID: f.FKey, Verdict: verdict, Status: "done"}); err != nil {
				t.Fatal(err)
			}
		}
		review(c.verdict)
		if got, err := GetFinding(f.ID); err != nil || got.BugStatus != c.word {
			t.Fatalf("%+v: %+v, %v", c, got, err)
		}
		if err := CopyFindingState(f.ID, &c.word, nil); err != nil { // a hunt says the same: no person did
			t.Fatal(err)
		}
		if got, err := GetFinding(f.ID); err != nil || got.BugStatusSet {
			t.Fatalf("%+v: taken for a person's: %v", c, err)
		}
		if err := SetFindingState(f.ID, &c.word, nil); err != nil {
			t.Fatal(err)
		}
		review(c.later)
		if got, err := GetFinding(f.ID); err != nil || got.BugStatus != c.want {
			t.Fatalf("%+v: %s, %v", c, got.BugStatus, err)
		}
	}
}

// The doubt of a hunt about its own proof ends with a person's word, whichever way it is said.
// Until then its report is not ready to submit, however complete it is.
func TestPersonEndsTheDoubtOfAHunt(t *testing.T) {
	testDB(t)
	c, _, err := findingDB()
	if err != nil {
		t.Fatal(err)
	}
	word := func(bug string) func(*Finding) error {
		return func(f *Finding) error { return SetFindingState(f.ID, &bug, nil) }
	}
	verdict := func(v string) func(*Finding) error {
		return func(f *Finding) error { return SetFindingVerdict(f, v) }
	}
	notes, link, submitted := "a line", "https://reports.example.com/7", "submitted"
	for name, say := range map[string]struct {
		do     func(*Finding) error
		doubt  bool
		report string
	}{
		"nobody":         {func(*Finding) error { return nil }, true, "none"},
		"notes":          {func(f *Finding) error { return UpdateFindingFields(f.ID, FindingEdit{Notes: &notes}) }, true, "none"},
		"confirmed":      {word("confirmed"), false, "ready"},
		"false positive": {word("false_positive"), false, "none"},
		"ignored":        {word("ignored"), false, "none"},
		"validated":      {func(f *Finding) error { return UpdateFindingStatus(f.ID, "validated", "", "") }, false, "ready"},
		"true positive":  {verdict("true_positive"), false, "ready"},
		"not reviewed":   {verdict("not_reviewed"), false, "none"},
		"report link":    {func(f *Finding) error { return UpdateFindingFields(f.ID, FindingEdit{ReportRef: &link}) }, false, "ready"},
		"platform": {func(f *Finding) error {
			_, err := SetFindingCollab(f.ID, FindingCollabPatch{PlatformStatus: &submitted}, "operator")
			return err
		}, false, "submitted"},
	} {
		for reason, sure := range map[string]bool{HuntDecoyConfirmed: true, HuntDecoyPending: false} {
			f := &Finding{Title: name, Severity: "low", Module: "hunt", Evidence: "GET /.env", FKey: name + reason}
			if err := CreateFinding(f); err != nil {
				t.Fatal(err)
			}
			label := &TriageRecord{ID: f.FKey, Verdict: map[bool]string{true: "likely", false: "needs_manual_review"}[sure], Reason: reason, Provider: "autoar-hunt", Status: "done"}
			if err := errors.Join(UpsertTriage(label), QueueFindingWriteup(f.ID, WriteupWrite, false),
				c.exec(`UPDATE finding_writeups SET ready = 1 WHERE finding_id = ?`, f.ID)); err != nil {
				t.Fatal(err)
			}
			f, err := GetFinding(f.ID)
			if err == nil {
				err = say.do(f)
			}
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got, err := GetFinding(f.ID)
			if err != nil || (got.AI.Reason == reason) != say.doubt || !say.doubt && got.AI.Reason != "" || sure && got.ReportState != say.report {
				t.Errorf("%s, confirmed %v: reason %q, report %s, %v", name, sure, got.AI.Reason, got.ReportState, err)
			}
		}
	}
}

func TestFindingStateRefusesWhatItDoesNotKnow(t *testing.T) {
	testDB(t)
	f := &Finding{Title: "RCE", Severity: "critical"}
	if err := CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	bad, confirmed, submitted := "nope", "confirmed", "submitted"
	for _, err := range []error{SetFindingState(f.ID, &bad, nil), SetFindingState(f.ID, nil, &bad), SetFindingState(f.ID+9, &confirmed, nil),
		SetFindingState(f.ID, &confirmed, nil)} { // the last one has no proof
		if err == nil {
			t.Fatal("no error")
		}
	}
	if err := SetFindingState(f.ID, &confirmed, &submitted); err != nil {
		t.Fatalf("it is reported already: %v", err)
	}
	for _, bad := range []FindingFilter{{BugStatus: []string{"nope"}}, {ReportState: []string{"x' OR 1=1"}}, {Finder: "hunt:x"}, {Finder: "nope"}, {GroupBy: "id"}} {
		if _, _, err := ListFindings(bad); err == nil || !strings.HasPrefix(err.Error(), "unknown ") {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
	if _, _, err := ListFindingGroups(FindingFilter{}, "id"); err == nil {
		t.Fatal("an unknown group must be refused")
	}
	for _, f := range []FindingFilter{{BugStatus: []string{"pending"}}, {ReportState: []string{"none"}}, {Finder: "hunts"}} {
		if f.isEmpty() {
			t.Fatalf("%+v would not delete everything", f)
		}
	}
}

// A scan's hit that nobody has judged is left out, whatever an AI review closed.
func TestJudgedFindings(t *testing.T) {
	testDB(t)
	for _, f := range []Finding{
		{Title: "untouched hit", Module: "nuclei", ScanID: "s1"}, {Title: "hit closed by a review", Module: "nuclei", ScanID: "s1", FKey: "no"},
		{Title: "hit confirmed by a review", Module: "nuclei", ScanID: "s1", FKey: "yes"}, {Title: "hit closed by a person", Module: "nuclei", ScanID: "s1", Status: "rejected"},
		{Title: "of a hunt", Module: "hunt", ScanID: "hunt-1"}, {Title: "by hand"}, {Title: "hit with a report", Module: "nuclei", ScanID: "s1", ReportRef: "https://reports.example.com/7"},
	} {
		if err := CreateFinding(&f); err != nil {
			t.Fatal(err)
		}
	}
	for id, verdict := range map[string]string{"no": "false_positive", "yes": "likely"} {
		if err := UpsertTriage(&TriageRecord{ID: id, Verdict: verdict, Status: "done"}); err != nil {
			t.Fatal(err)
		}
	}
	list, n, err := ListFindings(FindingFilter{Judged: true, Sort: "title"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range list {
		got = append(got, f.Title)
	}
	if want := []string{"by hand", "hit closed by a person", "hit confirmed by a review", "hit with a report", "of a hunt"}; n != len(want) || !slices.Equal(got, want) {
		t.Errorf("judged = %d %q, want %q", n, got, want)
	}
}
