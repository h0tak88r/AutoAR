package db

import (
	"errors"
	"testing"
)

func TestTriageStoreRoundTrip(t *testing.T) {
	testDB(t)

	if _, err := GetTriage("missing"); !errors.Is(err, ErrTriageNotFound) {
		t.Fatalf("missing: %v", err)
	}
	a := &TriageRecord{ID: "a", ScanID: "s1", TemplateID: "t1", Title: "A", Verdict: "true_positive",
		Confidence: 91, Reportable: true, Status: "done", CreatedAt: 100, UpdatedAt: 100}
	b := &TriageRecord{ID: "b", ScanID: "s2", Verdict: "false_positive", Confidence: 80, Status: "done", CreatedAt: 200, UpdatedAt: 200}
	for _, r := range []*TriageRecord{a, b} {
		if err := UpsertTriage(r); err != nil {
			t.Fatalf("upsert %s: %v", r.ID, err)
		}
	}
	if err := SetTriageHumanVerdict("a", "false_positive", 150); err != nil {
		t.Fatal(err)
	}
	if err := SetTriageNotified("a", 160, "sent to Discord"); err != nil {
		t.Fatal(err)
	}
	// Re-triage must keep the operator override, the notification state and created_at.
	a2 := *a
	a2.Confidence, a2.UpdatedAt, a2.CreatedAt = 50, 300, 999
	if err := UpsertTriage(&a2); err != nil {
		t.Fatal(err)
	}
	got, err := GetTriage("a")
	if err != nil {
		t.Fatal(err)
	}
	if got.Confidence != 50 || got.HumanVerdict != "false_positive" || got.NotifiedAt != 160 || got.CreatedAt != 100 || !got.Reportable {
		t.Fatalf("after re-triage: %+v", got)
	}

	all, err := ListTriage(10, 0)
	if err != nil || len(all) != 2 || all[0].ID != "b" {
		t.Fatalf("list newest-first: %v %+v", err, all)
	}
	if page, err := ListTriage(10, 1); err != nil || len(page) != 1 || page[0].ID != "a" {
		t.Fatalf("second page: %v %+v", err, page)
	}
}
