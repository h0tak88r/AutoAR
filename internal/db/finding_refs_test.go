package db

import (
	"testing"
)

func TestFindingRefs(t *testing.T) {
	testDB(t)
	add := func(title, severity, status string) int64 {
		t.Helper()
		f := &Finding{Title: title, Severity: severity, Status: status, Host: "refs.example.test", Program: "refs-contract", Platform: "h1"}
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	validated := add("refs: validated", "medium", "validated")
	submitted := add("refs: submitted", "low", "submitted")
	fresh := add("refs: fresh", "info", "discovered")

	if refs, err := FindingRefs(nil); err != nil || len(refs) != 0 {
		t.Fatalf("empty ids = %v %v", refs, err)
	}
	refs, err := FindingRefs([]int64{validated, submitted, fresh, 987654321})
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 3 {
		t.Fatalf("refs = %+v, want the 3 existing findings", refs)
	}
	if _, ok := refs[987654321]; ok {
		t.Fatal("a missing id was returned")
	}
	want := map[int64]FindingRef{
		validated: {Title: "refs: validated", Severity: "medium", Stage: "reportable"},
		submitted: {Title: "refs: submitted", Severity: "low", Stage: "reported"},
		fresh:     {Title: "refs: fresh", Severity: "info", Stage: "not_reviewed"},
	}
	for id, w := range want {
		got := refs[id]
		if got.ID != id || got.Title != w.Title || got.Severity != w.Severity || got.Stage != w.Stage ||
			got.Host != "refs.example.test" || got.Program != "refs-contract" || got.Platform != "h1" {
			t.Errorf("ref %d = %+v, want %+v", id, got, w)
		}
	}
}
