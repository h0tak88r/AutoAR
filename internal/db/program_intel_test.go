package db

import "testing"

func TestProgramIntelRoundTrip(t *testing.T) {
	findingsTestDB(t)

	// platform + program required.
	if _, err := UpsertProgramIntel(ProgramIntel{Platform: "", Program: "x"}); err == nil {
		t.Fatal("empty platform should be rejected")
	}

	id, err := UpsertProgramIntel(ProgramIntel{
		Platform: "H1", Program: "financial-times", ProgramName: "Financial Times",
		Labels: []string{"Accepts-Version-Only", "accepts-fresh-cve", "accepts-version-only"}, // dup + case
		Note:   "Paid High for PHP 8.4.26 version + reachability, same-day CVE.",
		Evidence: []ProgramIntelEvidence{{
			Label: LabelAcceptsVersionOnly, URL: "https://hackerone.com/reports/4135308",
			Severity: "High", Outcome: "paid",
		}},
		UpdatedBy: "0x88",
	})
	if err != nil {
		t.Fatalf("UpsertProgramIntel: %v", err)
	}
	if id == 0 {
		t.Fatal("id not populated")
	}

	got, err := GetProgramIntel("h1", "financial-times")
	if err != nil || got == nil {
		t.Fatalf("GetProgramIntel: %v (got %v)", err, got)
	}
	// platform lowercased, labels normalized + deduped to 2.
	if got.Platform != "h1" {
		t.Errorf("platform not lowercased: %q", got.Platform)
	}
	if len(got.Labels) != 2 {
		t.Fatalf("labels not normalized/deduped: %v", got.Labels)
	}
	if !got.HasLabel("accepts-version-only") || !got.HasLabel("accepts-fresh-cve") {
		t.Errorf("missing expected labels: %v", got.Labels)
	}
	if len(got.Evidence) != 1 || got.Evidence[0].URL == "" {
		t.Errorf("evidence not round-tripped: %v", got.Evidence)
	}

	// Upsert again (same platform/program) → UPDATE, same id, name preserved
	// when omitted.
	id2, err := UpsertProgramIntel(ProgramIntel{
		Platform: "h1", Program: "financial-times",
		Labels: []string{"accepts-version-only"}, Note: "updated",
	})
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	if id2 != id {
		t.Errorf("upsert created a new row (%d != %d)", id2, id)
	}
	got2, _ := GetProgramIntel("h1", "financial-times")
	if got2 == nil || got2.ProgramName != "Financial Times" {
		t.Errorf("program_name not preserved on title-less update: %+v", got2)
	}

	// ProgramsWithLabel finds it; a label nobody has returns nothing.
	withVO, err := ProgramsWithLabel("accepts-version-only")
	if err != nil || len(withVO) != 1 {
		t.Fatalf("ProgramsWithLabel(accepts-version-only) = %v, %v; want 1", withVO, err)
	}
	if none, _ := ProgramsWithLabel("no-such-label"); len(none) != 0 {
		t.Errorf("ProgramsWithLabel(no-such-label) should be empty, got %v", none)
	}

	// Clearing everything deletes the row (drops out of the Hall of Fame).
	if _, err := UpsertProgramIntel(ProgramIntel{Platform: "h1", Program: "financial-times"}); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if got, _ := GetProgramIntel("h1", "financial-times"); got != nil {
		t.Errorf("row should be deleted when fully cleared, got %+v", got)
	}
	if all, _ := ListProgramIntel(); len(all) != 0 {
		t.Errorf("ListProgramIntel should be empty after clear, got %d", len(all))
	}
}
