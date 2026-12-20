package db

import (
	"errors"
	"testing"
)

// Retest records are appended (never overwriting the finding's evidence), the
// finding's reproduction_count accrues each run's reproduced count, and the
// history reads newest-first.
func TestFindingRetestRecords(t *testing.T) {
	findingsTestDB(t)
	const origEvidence = `{"request":"GET /x HTTP/1.1","response":"HTTP/1.1 200 OK","extracted":["needle"]}`
	f := &Finding{Title: "IDOR", Severity: "high", Status: "validated", Evidence: origEvidence}
	if err := CreateFinding(f); err != nil {
		t.Fatal(err)
	}

	// First retest: 3 attempts, 3 reproduced.
	r1 := &FindingRetest{FindingID: f.ID, Verdict: RetestReproducible, Attempts: 3, Reproduced: 3, Summary: "still live", Evidence: `{"attempts":3}`}
	if err := SaveFindingRetest(r1); err != nil {
		t.Fatal(err)
	}
	if r1.ID == 0 || r1.CreatedAt == 0 {
		t.Fatalf("id/created not filled: %+v", r1)
	}
	if got, _ := GetFinding(f.ID); got.ReproductionCount != 3 {
		t.Fatalf("reproduction_count = %d, want 3", got.ReproductionCount)
	}

	// Second retest: fixed (0 reproduced). The cumulative count does not drop.
	r2 := &FindingRetest{FindingID: f.ID, Verdict: RetestFixed, Attempts: 3, Reproduced: 0}
	if err := SaveFindingRetest(r2); err != nil {
		t.Fatal(err)
	}
	got, _ := GetFinding(f.ID)
	if got.ReproductionCount != 3 {
		t.Fatalf("reproduction_count after a fixed retest = %d, want 3 (cumulative)", got.ReproductionCount)
	}
	// The original finding evidence is never overwritten by a retest.
	if got.Evidence != origEvidence {
		t.Fatalf("finding evidence was overwritten: %q", got.Evidence)
	}

	// History: newest first, both runs preserved.
	rows, err := ListFindingRetests(f.ID, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("history: %d rows, err=%v", len(rows), err)
	}
	if rows[0].Verdict != RetestFixed || rows[1].Verdict != RetestReproducible {
		t.Fatalf("order wrong: %s then %s", rows[0].Verdict, rows[1].Verdict)
	}
	latest, _ := LatestFindingRetest(f.ID)
	if latest == nil || latest.Verdict != RetestFixed {
		t.Fatalf("latest = %+v", latest)
	}
}

// SaveFindingRetest rejects malformed records.
func TestFindingRetestValidation(t *testing.T) {
	findingsTestDB(t)
	f := &Finding{Title: "x", Evidence: `{"request":"GET /"}`}
	if err := CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	cases := map[string]*FindingRetest{
		"missing finding_id":    {FindingID: 0, Verdict: RetestFixed},
		"invalid verdict":       {FindingID: f.ID, Verdict: "maybe", Attempts: 1},
		"reproduced > attempts": {FindingID: f.ID, Verdict: RetestReproducible, Attempts: 2, Reproduced: 5},
		"negative attempts":     {FindingID: f.ID, Verdict: RetestFixed, Attempts: -1},
	}
	for name, rec := range cases {
		if err := SaveFindingRetest(rec); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// CheckPoCGate blocks a High/Critical label or a reportable status without a
// PoC, and allows it once evidence or a PoC reference is attached.
func TestCheckPoCGate(t *testing.T) {
	type c struct {
		severity, status, evidence, pocRef string
		blocked                            bool
	}
	cases := []c{
		{"medium", "discovered", "", "", false},                  // nothing gated
		{"low", "submitted", "", "", false},                      // already filed, low
		{"low", "drafted", "", "", false},                        // drafted is not a gated status
		{"high", "discovered", "", "", true},                     // high label, no PoC
		{"critical", "discovered", "", "", true},                 // critical label, no PoC
		{"low", "validated", "", "", true},                       // reportable, no PoC
		{"low", "approved", "", "", true},                        // reportable, no PoC
		{"critical", "validated", "", "", true},                  // both, no PoC
		{"critical", "validated", `{"request":"x"}`, "", false},  // evidence present
		{"high", "approved", "", "https://poc.example/1", false}, // poc ref present
		{"high", "submitted", "", "", true},                      // critical/high is gated regardless of status
	}
	for _, tc := range cases {
		err := CheckPoCGate(tc.severity, tc.status, tc.evidence, tc.pocRef)
		if tc.blocked && !errors.Is(err, ErrPoCRequired) {
			t.Errorf("CheckPoCGate(%q,%q,ev=%q,poc=%q) = %v, want blocked", tc.severity, tc.status, tc.evidence, tc.pocRef, err)
		}
		if !tc.blocked && err != nil {
			t.Errorf("CheckPoCGate(%q,%q,ev=%q,poc=%q) = %v, want allowed", tc.severity, tc.status, tc.evidence, tc.pocRef, err)
		}
	}
}

// A fixed finding is hidden from the default view and labeled not_reportable.
func TestFixedStatusClosedAndStage(t *testing.T) {
	findingsTestDB(t)
	f := &Finding{Title: "patched bug", Severity: "high", Status: "discovered", Evidence: `{"request":"GET /"}`}
	if err := CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	if !ValidFindingStatuses["fixed"] {
		t.Fatal("fixed must be a valid status")
	}
	if err := UpdateFindingStatus(f.ID, "fixed", "", ""); err != nil {
		t.Fatalf("move to fixed: %v", err)
	}
	// Hidden by default (closed outcome).
	if _, total, err := ListFindings(FindingFilter{HideClosed: true}); err != nil || total != 0 {
		t.Fatalf("fixed finding not hidden by default: total=%d err=%v", total, err)
	}
	// Reachable with the not_reportable label and when closed is shown.
	if _, total, err := ListFindings(FindingFilter{Stage: "not_reportable"}); err != nil || total != 1 {
		t.Fatalf("fixed should be not_reportable: total=%d err=%v", total, err)
	}
}
