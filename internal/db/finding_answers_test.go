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
		{"", "h1", "", ""},
	} {
		site, ids := ReportNames(c.ref, c.platform)
		if site != c.site || (c.id != "") != slices.Contains(ids, c.id) {
			t.Errorf("ReportNames(%q, %q) = %q, %q; want %q, %q", c.ref, c.platform, site, ids, c.site, c.id)
		}
	}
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
