package db

import "testing"

func TestFindingCommentsRoundTrip(t *testing.T) {
	findingsTestDB(t)

	f := &Finding{Title: "IDOR in /api/invoices", Host: "app.example.com", Status: "discovered"}
	if err := CreateFinding(f); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	// Empty body is rejected.
	if _, err := AddFindingComment(f.ID, "sallam", "   "); err == nil {
		t.Fatal("empty body should be rejected")
	}
	// Missing finding id is rejected.
	if _, err := AddFindingComment(0, "sallam", "hi"); err == nil {
		t.Fatal("missing finding_id should be rejected")
	}

	c1, err := AddFindingComment(f.ID, "sallam", "  retested 2026-10-28, still vuln  ")
	if err != nil {
		t.Fatalf("AddFindingComment: %v", err)
	}
	if c1.ID == 0 {
		t.Fatal("comment ID not populated")
	}
	if c1.Body != "retested 2026-10-28, still vuln" {
		t.Fatalf("body not trimmed: %q", c1.Body)
	}
	c2, err := AddFindingComment(f.ID, "", "program asked for more impact")
	if err != nil {
		t.Fatalf("AddFindingComment 2: %v", err)
	}

	list, err := ListFindingComments(f.ID)
	if err != nil {
		t.Fatalf("ListFindingComments: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("want 2 comments, got %d", len(list))
	}
	// Oldest first.
	if list[0].ID != c1.ID || list[1].ID != c2.ID {
		t.Fatalf("comments out of order: %d then %d", list[0].ID, list[1].ID)
	}
	if list[0].Author != "sallam" || list[1].Author != "" {
		t.Fatalf("authors wrong: %q, %q", list[0].Author, list[1].Author)
	}

	// Deleting with a mismatched finding id removes nothing.
	if err := DeleteFindingComment(f.ID+999, c1.ID); err != nil {
		t.Fatalf("DeleteFindingComment (mismatch): %v", err)
	}
	if got, _ := ListFindingComments(f.ID); len(got) != 2 {
		t.Fatalf("mismatched delete removed a row: %d left", len(got))
	}

	if err := DeleteFindingComment(f.ID, c1.ID); err != nil {
		t.Fatalf("DeleteFindingComment: %v", err)
	}
	got, err := ListFindingComments(f.ID)
	if err != nil {
		t.Fatalf("ListFindingComments after delete: %v", err)
	}
	if len(got) != 1 || got[0].ID != c2.ID {
		t.Fatalf("want only c2 left, got %+v", got)
	}

	// A finding with no comments returns an empty slice without error.
	empty, err := ListFindingComments(f.ID + 12345)
	if err != nil {
		t.Fatalf("ListFindingComments (none): %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("want no comments, got %d", len(empty))
	}
}

func TestCountFindingComments(t *testing.T) {
	findingsTestDB(t)

	a := &Finding{Title: "A", Status: "discovered"}
	b := &Finding{Title: "B", Status: "discovered"}
	for _, f := range []*Finding{a, b} {
		if err := CreateFinding(f); err != nil {
			t.Fatalf("CreateFinding: %v", err)
		}
	}
	for i := 0; i < 3; i++ {
		if _, err := AddFindingComment(a.ID, "me", "note"); err != nil {
			t.Fatalf("AddFindingComment: %v", err)
		}
	}

	m, err := CountFindingComments([]int64{a.ID, b.ID})
	if err != nil {
		t.Fatalf("CountFindingComments: %v", err)
	}
	if m[a.ID] != 3 {
		t.Fatalf("want 3 for a, got %d", m[a.ID])
	}
	if _, ok := m[b.ID]; ok {
		t.Fatalf("b has no comments and must be absent from the map, got %d", m[b.ID])
	}
	// Empty input returns an empty (non-nil) map.
	if got, err := CountFindingComments(nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("CountFindingComments(nil) = %v, %v", got, err)
	}
}
