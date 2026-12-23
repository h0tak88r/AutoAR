package db

import (
	"fmt"
	"testing"
	"time"
)

// What the sync tells people: another state, another severity, a bounty, and a report that
// was closed before the first look at it. Never old news.
func TestSubmissionNews(t *testing.T) {
	testDB(t)
	now := time.Now().Unix()
	at := func(id, state, severity string, awarded int64) PlatformSubmission {
		return PlatformSubmission{Platform: "h1", ReportID: id, Title: "IDOR", State: state, Severity: severity, SubmittedAt: now - 90*86400, AwardedAt: awarded}
	}
	news := func(s PlatformSubmission, want string) {
		t.Helper()
		changes, err := UpsertPlatformSubmissions([]PlatformSubmission{s})
		got := ""
		for _, c := range changes {
			got = fmt.Sprintf("moved=%v from=%s rated=%v from=%s awarded=%v", c.Moved, c.From, c.Rated, c.FromSeverity, c.Awarded)
			if c.Submission.State != s.State {
				t.Errorf("the change is about %+v", c.Submission)
			}
		}
		if err != nil || got != want {
			t.Errorf("%s %s: %q, %v; want %q", s.State, s.Severity, got, err, want)
		}
	}
	news(at("1", "new", "medium", 0), "")
	news(at("1", "new", "high", 0), "moved=false from=new rated=true from=medium awarded=false")
	news(at("1", "triaged", "High", 0), "moved=true from=new rated=false from=high awarded=false")
	news(at("1", "triaged", "", 0), "") // not sent this time, not taken away
	news(at("1", "triaged", "low", now), "moved=false from=triaged rated=true from=High awarded=true")
	news(at("1", "triaged", "low", now), "") // once
	news(at("2", "triaged", "p3", 0), "")
	news(at("2", "triaged", "P3", now-5*86400), "") // awarded long before AutoAR asked for it
	news(at("2", "triaged", "medium", now-5*86400), "")
	paid := at("3", "accepted", "h", 0)
	paid.Platform, paid.Bounty = "ywh", 100
	news(paid, "") // a first import
	paid.ReportID, paid.Bounty = "4", 0
	news(paid, "")
	paid.Bounty = 100
	news(paid, "moved=false from=accepted rated=false from=h awarded=true")

	fresh := at("5", "duplicate", "high", 0)
	fresh.SubmittedAt = now - 600
	news(fresh, "moved=true from= rated=false from= awarded=false")
	fresh.ReportID, fresh.State = "6", "new"
	news(fresh, "")
	fresh.ReportID, fresh.State = "7", "editing" // not sent yet
	news(fresh, "")

	if changed, err := SetSubmissionPeople("h1", "1", []string{"mia", "", " Mia", "noor"}); err != nil || !changed {
		t.Fatalf("people: %v, %v", changed, err)
	}
	if changed, err := SetSubmissionPeople("h1", "1", []string{"mia", "noor"}); err != nil || changed {
		t.Fatalf("the same people: %v, %v", changed, err)
	}
	if changed, err := SetSubmissionPeople("h1", "nothing", []string{"mia"}); err != nil || changed {
		t.Fatalf("no such report: %v, %v", changed, err)
	}
	news(at("1", "resolved", "low", now), "moved=true from=triaged rated=false from=low awarded=false")
	rows, err := ListPlatformSubmissions()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Platform == "h1" && r.ReportID == "1" && (len(r.People) != 2 || r.PeopleReadAt == 0 || r.AwardedAt == 0 || r.Severity != "low") {
			t.Errorf("stored: %+v", r)
		}
	}
}

func TestPlatformSubmissionsUpsert(t *testing.T) {
	testDB(t)
	first := []PlatformSubmission{
		{Platform: "h1", ReportID: "100", Title: "IDOR on example.com", State: "new", Bounty: 0, SubmittedAt: 10, LastActivityAt: 20},
		{Platform: "bc", ReportID: "uuid-1", Title: "XSS", State: "triaged", SubmittedAt: 30},
	}
	changes, err := UpsertPlatformSubmissions(first)
	if err != nil || len(changes) != 0 {
		t.Fatalf("first sync: changes=%v err=%v, want none", changes, err)
	}
	rows, err := ListPlatformSubmissions()
	if err != nil || len(rows) != 2 {
		t.Fatalf("list = %v, %v", rows, err)
	}
	if rows[0].ReportID != "uuid-1" || rows[1].Status != "submitted" || rows[0].Status != "triaged" {
		t.Fatalf("rows (newest first, normalised status) = %+v", rows)
	}

	changes, err = UpsertPlatformSubmissions([]PlatformSubmission{
		{Platform: "h1", ReportID: "100", Title: "IDOR on example.com", State: "resolved", Bounty: 500, Currency: "USD", SubmittedAt: 10},
		{Platform: "bc", ReportID: "uuid-1", Title: "XSS", State: "triaged", SubmittedAt: 30},
	})
	if err != nil || len(changes) != 1 || changes[0].From != "new" || changes[0].Submission.State != "resolved" {
		t.Fatalf("second sync changes = %+v, %v; want h1 100 new -> resolved", changes, err)
	}
	// A later list without the amount keeps the known bounty.
	if _, err := UpsertPlatformSubmissions([]PlatformSubmission{{Platform: "h1", ReportID: "100", State: "resolved", Title: "IDOR on example.com"}}); err != nil {
		t.Fatal(err)
	}
	rows, _ = ListPlatformSubmissions()
	for _, r := range rows {
		if r.ReportID == "100" && (r.Bounty != 500 || r.Currency != "USD" || r.PrevState != "new" || r.StatusChangedAt == 0 || r.Status != "resolved") {
			t.Fatalf("h1 100 = %+v", r)
		}
	}
}
