package db

import "testing"

// An amount keeps every digit, also in a table that an older version made: its column was
// REAL, which stores 918273645 as 918273660.
func TestBountiesKeepEveryDigit(t *testing.T) {
	testDB(t)
	const large, usual = 918273645.25, 150.55
	put := func(id string, amount float64) {
		t.Helper()
		if _, err := UpsertPlatformSubmissions([]PlatformSubmission{{Platform: "h1", ReportID: id, State: "resolved", Bounty: amount, Currency: "JPY"}}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want map[string]float64) {
		t.Helper()
		rows, err := ListPlatformSubmissions()
		if err != nil || len(rows) != len(want) {
			t.Fatalf("rows = %+v, %v", rows, err)
		}
		for _, r := range rows {
			if r.Bounty != want[r.ReportID] {
				t.Errorf("report %s: bounty %v, want %v", r.ReportID, r.Bounty, want[r.ReportID])
			}
		}
	}
	put("1", usual)
	put("2", large)
	check(map[string]float64{"1": usual, "2": large})

	c, err := findingCollabDB()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DELETE FROM platform_submissions WHERE report_id = '2'`,
		`ALTER TABLE platform_submissions ALTER COLUMN bounty TYPE REAL`,
		`ALTER TABLE finding_collab ALTER COLUMN bounty TYPE REAL`,
		`INSERT INTO finding_collab (finding_id, bounty) VALUES (1, 1234.56)`,
	} {
		if err := c.exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	platformSubmissionsReadyOn, findingCollabReadyOn = nil, nil // as after an update
	put("2", large)
	check(map[string]float64{"1": usual, "2": large})
	if c, err = findingCollabDB(); err != nil {
		t.Fatal(err)
	}
	var kind string
	var amount float64
	if err := c.query(`SELECT pg_typeof(bounty)::text, bounty FROM finding_collab`, func(r rowScanner) error { return r.Scan(&kind, &amount) }); err != nil {
		t.Fatal(err)
	}
	if kind != "double precision" || amount != 1234.56 {
		t.Errorf("finding_collab: %v is stored as %s", amount, kind)
	}
}
