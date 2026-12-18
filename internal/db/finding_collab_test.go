package db

import (
	"errors"
	"testing"
)

// A finding's collab row: status, bounty and split save and read back; a
// patch keeps what it does not send; bad input is refused; the Collabs list
// leaves out unshared and (for members) private-scan findings; totals split
// paid bounties by share.
func TestFindingCollabRoundTrip(t *testing.T) {
	findingsTestDB(t)
	a := &Finding{Title: "IDOR in /api/invoices", Host: "app.example.com"}
	b := &Finding{Title: "Stored XSS in bio", Host: "app.example.com", ScanID: "scan-private"}
	c := &Finding{Title: "Open redirect", Host: "app.example.com"}
	for _, f := range []*Finding{a, b, c} {
		if err := CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	str := func(s string) *string { return &s }
	num := func(n float64) *float64 { return &n }
	people := func(p ...Collaborator) *[]Collaborator { return &p }

	fc, err := SetFindingCollab(a.ID, FindingCollabPatch{
		PlatformStatus: str("Needs more info"), Bounty: num(1000),
		Collaborators: people(Collaborator{Name: "  alice ", Split: 30}, Collaborator{Name: "bob", Split: 20}, Collaborator{Name: "", Split: 5}),
	}, "sallam")
	if err != nil {
		t.Fatal(err)
	}
	if fc.PlatformStatus != "needs_info" || fc.Bounty != 1000 || fc.Currency != "USD" || len(fc.Collaborators) != 2 || fc.Collaborators[0].Name != "alice" || fc.UpdatedBy != "sallam" {
		t.Fatalf("saved: %+v", fc)
	}
	// A patch keeps what it does not send.
	if fc, err = SetFindingCollab(a.ID, FindingCollabPatch{PlatformStatus: str("paid"), Currency: str("eur")}, "sallam"); err != nil {
		t.Fatal(err)
	}
	if fc.PlatformStatus != "paid" || fc.Currency != "EUR" || fc.Bounty != 1000 || len(fc.Collaborators) != 2 {
		t.Fatalf("after patch: %+v", fc)
	}

	for name, p := range map[string]FindingCollabPatch{
		"over 100%":   {Collaborators: people(Collaborator{Name: "a", Split: 60}, Collaborator{Name: "b", Split: 50})},
		"twice":       {Collaborators: people(Collaborator{Name: "Ann", Split: 10}, Collaborator{Name: "ann", Split: 10})},
		"negative":    {Collaborators: people(Collaborator{Name: "a", Split: -1})},
		"bad status":  {PlatformStatus: str("someday")},
		"bad cur":     {Currency: str("dollars")},
		"neg bounty":  {Bounty: num(-5)},
		"huge bounty": {Bounty: num(2e7)},
	} {
		if _, err := SetFindingCollab(a.ID, p, "x"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := SetFindingCollab(999999, FindingCollabPatch{PlatformStatus: str("paid")}, "x"); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("unknown finding: %v", err)
	}

	if _, err := SetFindingCollab(b.ID, FindingCollabPatch{Collaborators: people(Collaborator{Name: "carol", Split: 50})}, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := SetFindingCollab(c.ID, FindingCollabPatch{PlatformStatus: str("triaged")}, "x"); err != nil {
		t.Fatal(err)
	}
	if err := SetScanPrivate("scan-private", "admin", true); err != nil {
		t.Fatal(err)
	}
	all, err := CollabFindingIDs(false, 0)
	if err != nil || len(all) != 2 {
		t.Fatalf("shared findings: %v %v", all, err)
	}
	member, err := CollabFindingIDs(true, 0)
	if err != nil || len(member) != 1 || member[0] != a.ID {
		t.Fatalf("member's shared findings: %v %v", member, err)
	}
	if n, _ := CollabFindingCount(true); n != 1 {
		t.Fatalf("member count = %d", n)
	}
	if n, _ := CollabFindingCount(false); n != 2 {
		t.Fatalf("admin count = %d", n)
	}

	rows, err := FindingCollabs([]int64{a.ID, b.ID, c.ID})
	if err != nil || len(rows) != 3 || rows[c.ID].PlatformStatus != "triaged" {
		t.Fatalf("FindingCollabs: %v %v", rows, err)
	}
	got := map[string]CollabPerson{}
	for _, p := range CollabPeople([]*FindingCollab{rows[a.ID], rows[b.ID]}) {
		got[p.Name] = p
	}
	if got["alice"].Earned["EUR"] != 300 || got["bob"].Earned["EUR"] != 200 || got["You"].Earned["EUR"] != 500 {
		t.Fatalf("paid split: %+v", got)
	}
	if got["carol"].Findings != 1 || got["carol"].Paid != 0 || got["You"].Findings != 2 || got["You"].Paid != 1 {
		t.Fatalf("counts: %+v", got)
	}
}

func TestNormalizePlatformStatus(t *testing.T) {
	for in, want := range map[string]string{
		"new": "submitted", "pending-program-review": "submitted", "triaged": "triaged", "needs-more-info": "needs_info",
		"duplicate": "duplicate", "informative": "informative", "not-applicable": "na", "N/A": "na", "spam": "na",
		"resolved": "resolved", "Paid": "paid", "wont_fix": "informative", "whatever": "",
	} {
		if got := NormalizePlatformStatus(in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}
