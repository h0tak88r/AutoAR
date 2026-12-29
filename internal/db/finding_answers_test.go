package db

import (
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestReportNames(t *testing.T) {
	for _, c := range []struct{ ref, platform, site, id string }{
		{"https://hackerone.com/reports/2401337", "", "h1", "2401337"},
		{" https://HackerOne.com/reports/2401337/ ", "ywh", "h1", "2401337"},
		{"https://hackerone.com/reports/2401337?utm=1#activity-9", "", "h1", "2401337"},
		{"https://hackerone.com/bugs?subject=user&report_id=2401337", "", "h1", "2401337"},
		{"https://www.yeswehack.com/user/reports/1002458", "h1", "ywh", "1002458"},
		{"https://bugcrowd.com/submissions/0A1b2c3d-0000-4000-8000-0123456789ab", "", "bc", "0a1b2c3d-0000-4000-8000-0123456789ab"},
		{"H1#2401337", "", "h1", "2401337"},
		{"#2401337", "h1", "h1", "2401337"},
		{"2401337", "HackerOne", "h1", "2401337"},
		{"2401337", "other", "", ""},       // of which platform?
		{"2401337", "", "", ""},            // of which platform?
		{"H1-jane-2401337x", "h1", "", ""}, // a name
		{"PGM1234-56", "ywh", "", ""},      // counts inside its program
		{"https://hackerone.com.example.com/reports/2401337", "h1", "", ""},
		{"https://nothackerone.com/reports/2401337", "h1", "", ""},
		{"https://app.intigriti.com/researcher/submissions/2401337", "it", "", ""},
		{"https://youtrack.jetbrains.com/issue/TW-90210", "", "jb", "tw-90210"},
		{"https://youtrack.jetbrains.com/issue/TW-90210/Fix-2-of-3?focus=Comments-1", "", "jb", "tw-90210"},
		{"https://youtrack.jetbrains.com/projects/TW/issues/TW-90210/some-title-7", "h1", "jb", "tw-90210"},
		{"https://youtrack.jetbrains.com/issues?q=TW-90210", "jb", "", ""},
		{"TW-90210", "jb", "jb", "tw-90210"},
		{"JetBrains TW-90210", "", "jb", "tw-90210"},
		{"TW-90210", "h1", "", ""},
		{"TW-90210", "", "", ""},
		{"", "h1", "", ""},
	} {
		site, ids := ReportNames(c.ref, c.platform)
		if site != c.site || (c.id != "") != slices.Contains(ids, c.id) {
			t.Errorf("ReportNames(%q, %q) = %q, %q; want %q, %q", c.ref, c.platform, site, ids, c.site, c.id)
		}
	}
}

// A finding takes over its report's severity, that a bounty was awarded, and who else is on
// it. What somebody changes afterwards stays, until the report says something new.
func TestReportsReachTheFindings(t *testing.T) {
	testDB(t)
	const h1 = "https://hackerone.com/reports/"
	report := func(id, state, severity string, awarded int64, people ...string) {
		t.Helper()
		if _, err := UpsertPlatformSubmissions([]PlatformSubmission{{Platform: "h1", ReportID: id, Title: "IDOR", State: state, Severity: severity, AwardedAt: awarded}}); err != nil {
			t.Fatal(err)
		}
		if _, err := SetSubmissionPeople("h1", id, people); err != nil {
			t.Fatal(err)
		}
	}
	sync := func() {
		t.Helper()
		if _, err := AnswerFindings(); err != nil {
			t.Fatal(err)
		}
		if n, err := AnswerFindings(); err != nil || n != 0 {
			t.Fatalf("a second time changed %d, %v", n, err)
		}
	}
	add := func(title, severity, fkey, ref string) int64 {
		t.Helper()
		f := &Finding{Title: title, Severity: severity, FKey: fkey, Status: "submitted", Platform: "h1", ReportRef: ref}
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	is := func(id int64, want string) {
		t.Helper()
		f, err := GetFinding(id)
		if err != nil {
			t.Fatal(err)
		}
		all, err := FindingCollabs([]int64{id})
		if err != nil {
			t.Fatal(err)
		}
		severity := f.Severity
		if f.AI != nil && f.AI.Severity != "" {
			severity += "/" + f.AI.Severity
		}
		got := severity
		if fc := all[id]; fc != nil {
			got += " " + fc.PlatformStatus
			for _, p := range fc.Collaborators {
				got += " " + p.Name + "=" + strconv.FormatFloat(p.Split, 'f', -1, 64)
			}
		}
		if got != want {
			t.Fatalf("finding %d is %q, want %q", id, got, want)
		}
	}
	set := func(id int64, e FindingEdit) {
		t.Helper()
		if err := UpdateFindingFields(id, e); err != nil {
			t.Fatal(err)
		}
	}
	people := func(id int64, list ...Collaborator) {
		t.Helper()
		if _, err := SetFindingCollab(id, FindingCollabPatch{Collaborators: &list}, "jane"); err != nil {
			t.Fatal(err)
		}
	}

	report("1000001", "triaged", "medium", 0, "Mia", "noor")
	a, b := add("a", "high", "scan|a", h1+"1000001"), add("b", "", "", "H1#1000001")
	if err := UpsertTriage(&TriageRecord{ID: "scan|a", Title: "a", Severity: "high", AISeverity: "critical", Verdict: "likely"}); err != nil {
		t.Fatal(err)
	}
	people(a, Collaborator{Name: "mia", Split: 40}, Collaborator{Name: "bob"})
	sync()
	is(a, "medium/medium triaged mia=40 bob=0 noor=0") // the share and the spelling of the finding stay
	is(b, "medium triaged Mia=0 noor=0")

	// The program says high, and pays.
	report("1000001", "triaged", "high", 5, "Mia", "noor")
	sync()
	is(a, "high/high paid mia=40 bob=0 noor=0")
	is(b, "high paid Mia=0 noor=0")

	// Changed by hand: it stays, also when somebody else joins.
	low := "low"
	set(b, FindingEdit{Severity: &low})
	people(b, Collaborator{Name: "Mia"})
	sync()
	is(b, "low paid Mia=0")
	report("1000001", "resolved", "high", 5, "Mia", "noor", "zoe")
	sync()
	is(b, "low paid Mia=0 zoe=0")
	report("1000001", "resolved", "none", 5, "Mia", "noor", "zoe")
	sync()
	is(b, "info paid Mia=0 zoe=0")

	// Another report: at once, and the people of the old one go unless they have a share.
	report("1000002", "duplicate", "", 5, "kim")
	other, none := h1+"1000002", ""
	set(a, FindingEdit{ReportRef: &other})
	is(a, "info/info duplicate mia=40 bob=0 kim=0") // a bonus for a duplicate does not make it a paid bug
	set(a, FindingEdit{ReportRef: &none})
	is(a, "info/info  mia=40 bob=0")

	links, err := LinkedReports("h1")
	if err != nil || len(links["1000001"]) != 1 || links["1000001"][0] != b || len(links["1000002"]) != 0 {
		t.Fatalf("linked reports: %v, %v", links, err)
	}

	// The search finds a finding by the people on it, and by nothing else of theirs.
	find := func(q string, want ...int64) {
		t.Helper()
		rows, _, err := ListFindings(FindingFilter{Q: q, Limit: 10, Sort: "added"})
		var ids []int64
		for _, f := range rows {
			ids = append(ids, f.ID)
		}
		slices.Sort(ids)
		if err != nil || !slices.Equal(ids, want) {
			t.Errorf("search %q: %v, %v; want %v", q, ids, err, want)
		}
	}
	find("MIA", a, b)
	find("zo", b)
	find("mia zoe", b)
	find("mia nobody")
	find("split")
	find("%")
	status, _, err := FindingStateCounts(FindingFilter{Q: "zoe"})
	if err != nil || status["confirmed"] != 1 {
		t.Errorf("counts for a name: %v, %v", status, err)
	}
}

// Nothing a person wrote or chose goes because of the sync.
func TestReportsTakeNothingFromPeople(t *testing.T) {
	testDB(t)
	const h1 = "https://hackerone.com/reports/"
	now, high, low, none := time.Now().Unix(), "high", "low", ""
	report := func(id, state string, awarded int64, people ...string) {
		t.Helper()
		if _, err := UpsertPlatformSubmissions([]PlatformSubmission{{Platform: "h1", ReportID: id, Title: "IDOR", State: state, Severity: high, AwardedAt: awarded, LastActivityAt: now - 300*86400}}); err != nil {
			t.Fatal(err)
		}
		if _, err := SetSubmissionPeople("h1", id, people); err != nil {
			t.Fatal(err)
		}
	}
	add := func(id string) int64 {
		t.Helper()
		f := &Finding{Title: "bug " + id, Severity: "medium", Status: "submitted", Platform: "h1", ReportRef: h1 + id}
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	share := func(id int64, list ...Collaborator) {
		t.Helper()
		_, err := SetFindingCollab(id, FindingCollabPatch{Collaborators: &list}, "jane")
		must(err)
	}
	sync := func() { t.Helper(); _, err := AnswerFindings(); must(err) }
	is := func(id int64, want string) {
		t.Helper()
		f, err := GetFinding(id)
		must(err)
		all, err := FindingCollabs([]int64{id})
		must(err)
		got := f.Severity
		if fc := all[id]; fc != nil {
			got += " " + fc.PlatformStatus + "/" + fc.UpdatedBy
			for _, p := range fc.Collaborators {
				got += " " + p.Name
			}
		}
		if got != want {
			t.Fatalf("finding %d is %q, want %q", id, got, want)
		}
	}

	// Somebody typed without a share, who is on the report too, stays without the report.
	report("1000001", "triaged", 0, "mia", "noor")
	a := add("1000001")
	share(a, Collaborator{Name: "mia"})
	sync()
	is(a, "high triaged/platform mia noor")
	must(UpdateFindingFields(a, FindingEdit{ReportRef: &none}))
	is(a, "high /platform mia")

	// The same link once more is not another report.
	b := add("1000001")
	sync()
	must(UpdateFindingFields(b, FindingEdit{Severity: &low}))
	share(b, Collaborator{Name: "mia"})
	must(UpdateFindingStatus(b, "submitted", h1+"1000001", ""))
	is(b, "low triaged/platform mia")
	must(UpdateFindingStatus(b, "submitted", "", "a note"))
	is(b, "low triaged/platform mia")

	// A share says nothing about the answer: a wrong "paid" still goes with its report.
	report("1000002", "resolved", now, "mia")
	report("1000003", "duplicate", 0)
	c, d := add("1000002"), add("1000002")
	sync()
	share(c, Collaborator{Name: "mia", Split: 50})
	share(d, Collaborator{Name: "mia", Split: 50})
	is(c, "high paid/platform mia")
	other := h1 + "1000003"
	must(UpdateFindingFields(c, FindingEdit{ReportRef: &other}))
	is(c, "high duplicate/platform mia")
	report("1000002", "duplicate", now, "mia")
	sync()
	is(d, "high duplicate/platform mia")
	rejected := "rejected"
	must(SetFindingState(d, nil, &rejected))
	share(d, Collaborator{Name: "mia", Split: 20})
	is(d, "high informative/ mia")

	// A bounty from long ago, which this version is the first to know of, is no news.
	report("1000004", "resolved", 0)
	e := add("1000004")
	sync()
	must(SetFindingState(e, nil, &rejected))
	is(e, "high informative/")
	report("1000004", "resolved", now-200*86400)
	sync()
	is(e, "high informative/")
	f := add("1000004") // but a finding without a word of its own says it
	sync()
	is(f, "high paid/platform")
}

// The Report column follows the platform: at the sync, and at once when a link is put in. A
// choice made by hand stays until the platform changes its answer.
func TestAnswersReachTheFindings(t *testing.T) {
	testDB(t)
	long := time.Now().Add(-30 * 24 * time.Hour).Unix()
	report := func(platform, id, state string) {
		t.Helper()
		if _, err := UpsertPlatformSubmissions([]PlatformSubmission{{Platform: platform, ReportID: id, Title: "IDOR", State: state, LastActivityAt: long}}); err != nil {
			t.Fatal(err)
		}
	}
	add := func(title, status, platform, ref string) int64 {
		t.Helper()
		f := &Finding{Title: title, Severity: "low", Status: status, Platform: platform, ReportRef: ref}
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	sync := func(want int) {
		t.Helper()
		if n, err := AnswerFindings(); err != nil || n != want {
			t.Fatalf("%d findings changed, %v; want %d", n, err, want)
		}
	}
	is := func(id int64, bug, want string) {
		t.Helper()
		if f, err := GetFinding(id); err != nil || f.BugStatus != bug || f.ReportState != want {
			t.Fatalf("finding %d is %s and %s, %v; want %s and %s", id, f.BugStatus, f.ReportState, err, bug, want)
		}
	}
	pick := func(id int64, state string) {
		t.Helper()
		if err := UpdateFindingFields(id, FindingEdit{ReportState: &state}); err != nil {
			t.Fatal(err)
		}
	}
	link := func(id int64, ref string) {
		t.Helper()
		if err := UpdateFindingFields(id, FindingEdit{ReportRef: &ref}); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(q string) error {
		c, err := storeConn()
		if err != nil {
			return err
		}
		return c.exec(q)
	}
	const h1 = "https://hackerone.com/reports/"

	sync(0) // nothing is known yet
	report("h1", "1000001", "new")
	report("h1", "1000002", "duplicate")
	report("h1", "1000003", "resolved")
	report("h1", "1000004", "informative")
	report("ywh", "1000001", "accepted")
	fresh, dup, paid, no, ywh := add("a", "submitted", "h1", h1+"1000001"), add("b", "submitted", "h1", "H1#1000002"), add("c", "submitted", "", h1+"1000003"),
		add("d", "submitted", "h1", "https://hackerone.com/bugs?subject=user&report_id=1000004"), add("e", "discovered", "ywh", "https://yeswehack.com/user/reports/1000001")
	plain, other := add("f", "discovered", "h1", ""), add("g", "submitted", "h1", h1+"9999999")
	sync(5)
	is(fresh, "confirmed", "submitted")
	is(dup, "confirmed", "duplicate")
	is(paid, "confirmed", "accepted")
	is(no, "confirmed", "rejected")
	is(ywh, "confirmed", "accepted") // not HackerOne's report of the same number
	is(plain, "pending", "none")
	is(other, "confirmed", "submitted")
	sync(0) // and nothing is written twice

	// Somebody knows better, until the platform says something new.
	pick(fresh, "accepted")
	pick(other, "duplicate")
	sync(0)
	is(fresh, "confirmed", "accepted")
	if err := exec(`UPDATE finding_collab SET updated_at = updated_at - 60`); err != nil {
		t.Fatal(err)
	}
	report("h1", "1000001", "duplicate")
	sync(1)
	is(fresh, "confirmed", "duplicate")

	// A new link counts at once, whatever stood there, and takes the old answer with it.
	link(fresh, h1+"1000003")
	is(fresh, "confirmed", "accepted")
	link(no, "https://app.intigriti.com/x/1")
	is(no, "confirmed", "submitted")
	link(no, h1+"1000004")
	is(no, "confirmed", "rejected")
	link(plain, h1+"1000002")
	is(plain, "confirmed", "duplicate")
	link(plain, "")
	is(plain, "pending", "none")
	pick(other, "submitted")
	link(other, h1+"1000004")
	is(other, "confirmed", "rejected")
	if err := UpdateFindingStatus(plain, "submitted", h1+"1000003", ""); err != nil {
		t.Fatal(err)
	}
	is(plain, "confirmed", "accepted")

	// What the sync does not own stays: a bounty, the people, and that it was paid.
	status, bounty := "paid", 500.0
	if _, err := SetFindingCollab(dup, FindingCollabPatch{PlatformStatus: &status, Bounty: &bounty, Collaborators: &[]Collaborator{{Name: "alice", Split: 30}}}, "jane"); err != nil {
		t.Fatal(err)
	}
	if err := exec(`UPDATE finding_collab SET updated_at = updated_at - 60`); err != nil {
		t.Fatal(err)
	}
	report("h1", "1000002", "triaged")
	sync(0)
	all, err := FindingCollabs([]int64{dup, no})
	if err != nil || all[dup].PlatformStatus != "paid" || all[dup].Bounty != 500 || len(all[dup].Collaborators) != 1 || all[dup].UpdatedBy != "jane" {
		t.Fatalf("collab = %+v, %v", all[dup], err)
	}
	report("h1", "1000004", "triaged")
	if err := exec(`UPDATE finding_collab SET collaborators = '[{"name":"bob","split":20}]' WHERE finding_id = ` + strconv.FormatInt(no, 10)); err != nil {
		t.Fatal(err)
	}
	sync(2) // both findings with that report
	if all, err = FindingCollabs([]int64{no}); err != nil || all[no].PlatformStatus != "triaged" || len(all[no].Collaborators) != 1 {
		t.Fatalf("collab = %+v, %v", all[no], err)
	}
	if n, err := CollabFindingCount(false); err != nil || n != 2 {
		t.Fatalf("%d findings are shared, %v; an answer alone shares nothing", n, err)
	}
	if err := exec(`UPDATE platform_submissions SET status = '', state = 'something new', status_changed_at = status_changed_at + 9999`); err != nil {
		t.Fatal(err)
	}
	sync(0) // a word nobody knows changes nothing
	if all[no].UpdatedBy != answeredBy {
		t.Fatalf("written by %q", all[no].UpdatedBy)
	}
}
