package db

import (
	"strings"
	"testing"
	"time"
)

func TestFindingLifecycle(t *testing.T) {
	testDB(t)
	f := &Finding{Title: "Session leak over a WebSocket", Host: "dev.example.com", Platform: "h1",
		Program: "acme_bbp", Severity: "critical", CVSS: 9.8, Source: "verifier", Status: "submitted",
		ReportRef: "https://hackerone.com/reports/1234567"}
	if err := CreateFinding(f); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	if f.ID == 0 {
		t.Fatal("ID not populated")
	}
	got, err := GetFinding(f.ID)
	if err != nil || got.Title != f.Title || got.Status != "submitted" {
		t.Fatalf("GetFinding = %+v err=%v", got, err)
	}
	if err := UpdateFindingStatus(f.ID, "resolved", "", "bounty paid"); err != nil {
		t.Fatalf("UpdateFindingStatus: %v", err)
	}
	got, _ = GetFinding(f.ID)
	if got.Status != "resolved" || got.Notes != "bounty paid" {
		t.Errorf("update lost: %+v", got)
	}
	// Invalid status rejected.
	if err := UpdateFindingStatus(f.ID, "hacked", "", ""); err == nil {
		t.Error("invalid status accepted")
	}
	// Filter by status + age.
	rows, total, err := ListFindings(FindingFilter{Status: "resolved"})
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("filter: total=%d err=%v", total, err)
	}
	_, total, _ = ListFindings(FindingFilter{Status: "resolved", MinAgeH: 1})
	if total != 0 {
		t.Errorf("min-age filter must exclude fresh rows, got %d", total)
	}
}

func TestHostPorts(t *testing.T) {
	testDB(t)
	if err := UpsertHostPort("gw.example.com", 8291, "tcp", 1000); err != nil {
		t.Fatalf("UpsertHostPort: %v", err)
	}
	if err := UpsertHostPort("gw.example.com", 8291, "tcp", 2000); err != nil {
		t.Fatalf("re-UpsertHostPort: %v", err)
	}
	rows, total, err := ListHostPorts("", 8291, 10)
	if err != nil || total != 1 {
		t.Fatalf("ListHostPorts: total=%d err=%v", total, err)
	}
	if rows[0].LastSeen != 2000 || rows[0].FirstSeen != 1000 {
		t.Errorf("upsert semantics wrong: %+v", rows[0])
	}
	// Invalid port rejected.
	if err := UpsertHostPort("x", 99999, "tcp", 1); err == nil {
		t.Error("invalid port accepted")
	}
}

func TestFindingReportRoundTrip(t *testing.T) {
	testDB(t)
	f := &Finding{Title: "report test", Platform: "h1"}
	if err := CreateFinding(f); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	if err := UpdateFindingReport(f.ID, "## Title\nX\n\n## POC\nY"); err != nil {
		t.Fatalf("UpdateFindingReport: %v", err)
	}
	got, _ := GetFinding(f.ID)
	if got.ReportMD == "" || !strings.Contains(got.ReportMD, "## POC") {
		t.Errorf("report_md roundtrip failed: %q", got.ReportMD)
	}
}

// Every finding lands in exactly one lifecycle stage, in priority order, and
// the facet counts partition the list. Mirrors the client's labelOf().
func TestFindingStagePartition(t *testing.T) {
	testDB(t)
	now := time.Now().UTC().Unix()
	// (fkey, status, triage, remind_at) → want label. Exactly four labels, and
	// they partition the table: every seed lands in one, and the counts add up
	// to the total. A reminder is NOT a label — a due or pending reminder
	// leaves the finding's label alone.
	type seed struct {
		key, status, want string
		tri               *TriageRecord
		remind            int64
	}
	seeds := []seed{
		{key: "", status: "submitted", want: "reported"},
		{key: "k-dup", status: "dup", want: "reported"},
		{key: "k-wf", status: "wontfix", want: "reported"},
		{key: "k-fp", status: "discovered", want: "not_reportable", tri: &TriageRecord{Status: "human", HumanVerdict: "false_positive"}},
		// needs_more_impact: real, but too weak to file → not reportable.
		{key: "k-impact", status: "discovered", want: "not_reportable", tri: &TriageRecord{Status: "human", HumanVerdict: "needs_more_impact", Verdict: "true_positive", Reportable: true}},
		{key: "k-rej", status: "rejected", want: "not_reportable"},
		{key: "k-rep", status: "discovered", want: "reportable", tri: &TriageRecord{Status: "done", Verdict: "true_positive", Reportable: true}},
		{key: "k-tp", status: "discovered", want: "reportable", tri: &TriageRecord{Status: "done", Verdict: "true_positive"}},
		{key: "k-val", status: "validated", want: "reportable"},
		// A pending reminder on a reportable finding: still reportable.
		{key: "k-later", status: "discovered", want: "reportable", remind: now + 100000, tri: &TriageRecord{Status: "done", Verdict: "true_positive", Reportable: true}},
		// A due reminder on an unjudged one: still not reviewed.
		{key: "k-due", status: "discovered", want: "not_reviewed", remind: now - 100, tri: &TriageRecord{Status: "done", Verdict: "needs_manual_review"}},
		{key: "k-rev", status: "discovered", want: "not_reviewed", tri: &TriageRecord{Status: "done", Verdict: "needs_manual_review"}},
		{key: "", status: "discovered", want: "not_reviewed"},
	}
	want := map[string]int{}
	for i, s := range seeds {
		f := &Finding{Title: "stage " + s.want, Status: s.status, FKey: s.key, Severity: "high"}
		if err := CreateFinding(f); err != nil {
			t.Fatalf("seed %d CreateFinding: %v", i, err)
		}
		if s.tri != nil {
			s.tri.ID = s.key
			if err := UpsertTriage(s.tri); err != nil {
				t.Fatalf("seed %d UpsertTriage: %v", i, err)
			}
		}
		if s.remind > 0 {
			if err := SetFindingReminder(f.ID, FindingReminder{At: s.remind}); err != nil {
				t.Fatalf("seed %d SetFindingReminder: %v", i, err)
			}
		}
		want[s.want]++
		// The Stage filter returns this finding and classifies it as wanted.
		rows, n, err := ListFindings(FindingFilter{Stage: s.want, Limit: 50})
		if err != nil {
			t.Fatalf("seed %d ListFindings(stage=%s): %v", i, s.want, err)
		}
		if !hasFinding(rows, f.ID) {
			t.Errorf("seed %d (%s): finding %d not in stage %q (n=%d)", i, s.want, f.ID, s.want, n)
		}
	}
	facets, err := GetFindingFacets("")
	if err != nil {
		t.Fatalf("GetFindingFacets: %v", err)
	}
	if len(FindingStages) != 4 {
		t.Fatalf("FindingStages = %v, want exactly four labels", FindingStages)
	}
	sum := 0
	for _, st := range FindingStages {
		if facets.Stages[st] != want[st] {
			t.Errorf("stage %q count = %d, want %d", st, facets.Stages[st], want[st])
		}
		sum += facets.Stages[st]
	}
	if sum != facets.Total || facets.Total != len(seeds) {
		t.Errorf("stages sum %d, total %d, seeds %d — not a partition", sum, facets.Total, len(seeds))
	}
	for _, dead := range []string{"needs_review", "true_positive", "false_positive", "needs_impact", "due", "later", "bogus"} {
		if _, _, err := ListFindings(FindingFilter{Stage: dead}); err == nil {
			t.Errorf("stage filter %q must be rejected now", dead)
		}
	}
}

func hasFinding(rows []*Finding, id int64) bool {
	for _, r := range rows {
		if r.ID == id {
			return true
		}
	}
	return false
}

// Deleting by filter must hit exactly the rows the same filter lists, and it
// must refuse a filter that would take the whole table.
func TestDeleteFindingsByFilter(t *testing.T) {
	testDB(t)
	seed := func(title, status, module, severity string) int64 {
		f := &Finding{Title: title, Status: status, Module: module, Severity: severity}
		if err := CreateFinding(f); err != nil {
			t.Fatalf("seed %s: %v", title, err)
		}
		return f.ID
	}
	keepA := seed("keep high nuclei", "discovered", "nuclei", "high")
	keepB := seed("keep filed", "submitted", "nuclei", "info")
	dropA := seed("drop info nuclei", "rejected", "nuclei", "info")
	dropB := seed("drop info nuclei 2", "rejected", "nuclei", "info")
	other := seed("keep info dalfox", "rejected", "dalfox", "info")

	// An empty filter is refused outright — no accidental table wipe.
	if _, err := DeleteFindingsByFilter(FindingFilter{}); err == nil {
		t.Fatal("an empty filter must be refused")
	}
	if rows, _, _ := ListFindings(FindingFilter{Limit: 50}); len(rows) != 5 {
		t.Fatalf("refusal must not delete anything, have %d rows", len(rows))
	}

	// What the filter lists is what it deletes.
	fl := FindingFilter{Stage: "not_reportable", Module: "nuclei", Severity: "info"}
	listed, _, err := ListFindings(FindingFilter{Stage: fl.Stage, Module: fl.Module, Severity: fl.Severity, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || !hasFinding(listed, dropA) || !hasFinding(listed, dropB) {
		t.Fatalf("filter should list exactly the two droppable rows, got %d", len(listed))
	}
	n, err := DeleteFindingsByFilter(fl)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("deleted %d, want 2", n)
	}
	rows, _, err := ListFindings(FindingFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("3 rows should survive, have %d", len(rows))
	}
	for _, id := range []int64{keepA, keepB, other} {
		if !hasFinding(rows, id) {
			t.Errorf("finding %d should have survived", id)
		}
	}
	for _, id := range []int64{dropA, dropB} {
		if hasFinding(rows, id) {
			t.Errorf("finding %d should be gone", id)
		}
	}

	// A filter that matches nothing is a no-op, not an error.
	if n, err := DeleteFindingsByFilter(FindingFilter{Q: "no-such-finding-anywhere"}); err != nil || n != 0 {
		t.Errorf("empty match: n=%d err=%v, want 0/nil", n, err)
	}
}
