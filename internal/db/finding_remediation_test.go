package db

import "testing"

func TestFindingRemediationRoundTrip(t *testing.T) {
	findingsTestDB(t)

	f := &Finding{Title: "IDOR in /api/invoices", Host: "app.example.com", Status: "discovered"}
	if err := CreateFinding(f); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	// Validation: finding_id and summary are required.
	if err := SaveFindingRemediation(&FindingRemediation{FindingID: 0, Summary: "x"}); err == nil {
		t.Error("missing finding_id should be rejected")
	}
	if err := SaveFindingRemediation(&FindingRemediation{FindingID: f.ID, Summary: "   "}); err == nil {
		t.Error("empty summary should be rejected")
	}

	// None yet.
	if got, err := GetFindingRemediation(f.ID); err != nil || got != nil {
		t.Fatalf("expected no remediation: got=%v err=%v", got, err)
	}

	rem := &FindingRemediation{FindingID: f.ID, Class: "idor", Summary: "fix it", Patch: "diff", CreatedBy: "mcp-admin"}
	if err := SaveFindingRemediation(rem); err != nil {
		t.Fatalf("SaveFindingRemediation: %v", err)
	}
	if rem.PRState != RemediationDraft {
		t.Errorf("default pr_state = %q, want %q", rem.PRState, RemediationDraft)
	}
	created := rem.CreatedAt
	if created == 0 {
		t.Fatal("CreatedAt not set")
	}

	got, err := GetFindingRemediation(f.ID)
	if err != nil || got == nil {
		t.Fatalf("GetFindingRemediation: got=%v err=%v", got, err)
	}
	if got.Class != "idor" || got.Summary != "fix it" || got.Patch != "diff" || got.CreatedBy != "mcp-admin" {
		t.Errorf("round-trip mismatch: %+v", got)
	}

	// Overwrite (re-draft → opened) preserves CreatedAt and updates state.
	rem2 := &FindingRemediation{FindingID: f.ID, Class: "idor", Summary: "fix it better",
		PRState: RemediationPROpen, Repo: "acme/webapp", PRURL: "https://github.com/acme/webapp/pull/1"}
	if err := SaveFindingRemediation(rem2); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	if rem2.CreatedAt != created {
		t.Errorf("CreatedAt not preserved on overwrite: %d != %d", rem2.CreatedAt, created)
	}
	got, _ = GetFindingRemediation(f.ID)
	if got.PRState != RemediationPROpen || got.Repo != "acme/webapp" || got.Summary != "fix it better" {
		t.Errorf("overwrite not stored: %+v", got)
	}

	// Still exactly one row for the finding (upsert, not append).
	c, err := findingRemediationDB()
	if err != nil {
		t.Fatalf("findingRemediationDB: %v", err)
	}
	var n int
	if err := c.query(`SELECT COUNT(*) FROM finding_remediations WHERE finding_id = ?`,
		func(r rowScanner) error { return r.Scan(&n) }, f.ID); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Errorf("rows for finding = %d, want 1", n)
	}
}
