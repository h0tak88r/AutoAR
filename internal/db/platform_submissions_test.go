package db

import "testing"

func TestPlatformSubmissionsUpsert(t *testing.T) {
	findingsTestDB(t)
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
