package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// However a finding ends in the hunt, it is on AutoAR's Findings page.

func huntStage(t *testing.T, stage string) []*db.Finding {
	t.Helper()
	// closed=0 is how the page asks by default.
	list, _, err := db.ListFindings(db.FindingFilter{Stage: stage, HideClosed: true, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// cardText is all a person reads of a card, and where it leads.
func cardText(c utils.DiscordCard) string {
	out := c.Title + "\n" + c.Text
	for _, f := range c.Fields {
		out += "\n" + f.Name + ": " + f.Value
	}
	return out + "\n" + c.URL
}

func huntCatchNotifications(t *testing.T) *[]string {
	t.Helper()
	sent, old := &[]string{}, huntNotifyChannel
	huntNotifyChannel = func(_ string, c utils.DiscordCard) { *sent = append(*sent, cardText(c)) }
	t.Cleanup(func() { huntNotifyChannel = old })
	return sent
}

func huntAt(path string) []any {
	return []any{map[string]any{"label": "https://app.acme.example/" + path}}
}

func huntReject(f map[string]any, note string) {
	f["verification_status"], f["verification_note"] = "false_positive", note
}

func huntVerify(f map[string]any) {
	f["verification_status"], f["verification_note"], f["report_hash"], f["report"] = "verified", "", "ok", "## Overview\nProven."
}

func TestHuntClosedFindingsArrive(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	now := time.Now().UTC().Format(time.RFC3339)
	for i, p := range []string{"a", "b", "c", "d"} {
		e.findings = append(e.findings, huntTestFinding(i+1, "ts", now, "assets", huntAt(p), "severity", "high"))
	}
	huntReject(e.findings[0], "the page shows public data only")
	huntVerify(e.findings[1])
	e.findings[2]["status"] = "duplicate"
	huntSync(t)
	e.findings[3]["status"] = "ignored"
	huntSync(t)
	huntSync(t)

	closed := huntStage(t, "not_reportable")
	if len(closed) != 3 || len(huntStage(t, "reportable")) != 1 {
		t.Fatalf("%d not reportable, %d reportable", len(closed), len(huntStage(t, "reportable")))
	}
	why := map[string]string{}
	for _, f := range closed {
		if f.Status != "rejected" || f.AI == nil {
			t.Fatalf("%s: status %s, label %+v", f.MatchedAt, f.Status, f.AI)
		}
		why[f.MatchedAt[len(f.MatchedAt)-1:]] = f.AI.Reason
	}
	if !strings.Contains(why["a"], "public data only") || !strings.Contains(why["c"], "duplicate") || !strings.Contains(why["d"], "ignored") {
		t.Fatalf("reasons = %v", why)
	}
	if _, open, _ := db.ListFindings(db.FindingFilter{HideClosed: true}); open != 1 {
		t.Fatalf("%d open findings, want only the proven one", open)
	}
	if fc, _ := db.GetFindingFacetsOpts("", true); fc.Stages["not_reportable"] != 3 || fc.Total != 1 {
		t.Fatalf("counts = %+v", fc)
	}
	if len(*sent) != 1 {
		t.Fatalf("sent = %v", *sent)
	}
	// A duplicate is no proof that the place is clean.
	for _, c := range huntCells(t) {
		if c.Area == "/c" {
			t.Fatalf("the duplicate is in the coverage: %+v", c)
		}
	}
}

// The reason is read by every member, a test account's password is the admin's.
func TestHuntReasonHidesTestAccounts(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "app.acme.example", Login: "a@acme.example", Secret: "Hunter-Two-77"}); err != nil {
		t.Fatal(err)
	}
	// An account with a password has no other place for its API token than the note.
	if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "app.acme.example", Login: "b@acme.example", Secret: "Hunter-Two-88",
		Note: "Owner of the tenant kestrel-labs-2024.acme.example. API token pat_00112233445566778899, sent as Bearer."}); err != nil {
		t.Fatal(err)
	}
	f := huntTestFinding(1)
	huntReject(f, "signing in with Hunter-Two-77 is the normal way in, and so is pat_00112233445566778899 on kestrel-labs-2024.acme.example")
	e.findings = []map[string]any{f}
	huntSync(t)
	list := huntStage(t, "not_reportable")
	if len(list) != 1 {
		t.Fatalf("%d findings", len(list))
	}
	if shown := list[0].AI.Reason + list[0].Notes; strings.Contains(shown, "Hunter-Two-77") || strings.Contains(shown, "pat_0011") || !strings.Contains(list[0].AI.Reason, "kestrel-labs-2024.acme.example") {
		t.Fatalf("a secret is shown, or too much is hidden: %s", shown)
	}
}

func TestHuntVerdictMovesBothWays(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	f := huntTestFinding(1, "ts", time.Now().UTC().Format(time.RFC3339))
	e.findings = []map[string]any{f}
	want := func(step, stage, status string, notified int) {
		t.Helper()
		huntSync(t)
		list := huntAllFindings(t)
		if len(list) != 1 || len(huntStage(t, stage)) != 1 || list[0].Status != status || len(*sent) != notified {
			t.Fatalf("%s: want %s/%s and %d notifications, got %d findings, status %s, label %+v, %d sent", step, stage, status, notified, len(list), list[0].Status, list[0].AI, len(*sent))
		}
	}
	want("just found", "not_reviewed", "discovered", 0)
	huntReject(f, "nothing leaks")
	want("rejected", "not_reportable", "rejected", 0)
	f["status"] = "confirmed" // an admin's edit in the hunt
	want("confirmed by a person", "reportable", "discovered", 1)
	f["status"] = "pending"
	want("taken back", "not_reportable", "rejected", 1)
	huntVerify(f)
	want("a retest proved it", "reportable", "discovered", 1)
	f["status"] = "fixed"
	want("fixed", "not_reportable", "fixed", 1)
	f["status"] = "pending"
	want("back again", "reportable", "discovered", 1)
	f["verification_status"], f["verification_note"] = "unverified", "no proof traffic bound"
	want("no longer proven", "not_reviewed", "discovered", 1)
}

func TestHuntPersonsLabelWins(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	old := "2026-12-01T10:00:00Z"
	e.findings = []map[string]any{huntTestFinding(1, "ts", old, "assets", huntAt("a")), huntTestFinding(2, "ts", old, "assets", huntAt("b")), huntTestFinding(3, "ts", old, "assets", huntAt("c"))}
	huntReject(e.findings[0], "nothing leaks")
	huntReject(e.findings[1], "nothing leaks")
	huntSync(t)
	id := map[string]int64{}
	for _, f := range huntAllFindings(t) {
		id[f.MatchedAt[len(f.MatchedAt)-1:]] = f.ID
	}
	for p, label := range map[string]string{"a": "not_reportable", "b": "reportable", "c": "reportable"} {
		if _, warn, err := applyFindingStage(id[p], label); err != nil || len(warn) > 0 {
			t.Fatal(warn, err)
		}
	}
	huntVerify(e.findings[0])         // the hunt changes its mind, the person does not
	e.findings[1]["severity"] = "low" // still rejected there
	huntVerify(e.findings[2])         // its report comes after the label
	huntSync(t)
	huntSync(t)
	if list := huntStage(t, "not_reportable"); len(list) != 1 || list[0].ID != id["a"] || list[0].Status != "rejected" {
		t.Fatalf("a person's 'not reportable' was changed: %+v", list)
	}
	if list := huntStage(t, "reportable"); len(list) != 2 {
		t.Fatalf("a person's 'reportable' was changed: %+v", list)
	}
	if f, _ := db.GetFinding(id["c"]); !strings.Contains(f.ReportMD, "Proven.") || f.Status != "validated" {
		t.Fatalf("a label kept the report out: %+v", f)
	}
	if len(*sent) != 1 { // c; a person closed a, and b is still rejected in the hunt
		t.Fatalf("sent = %v", *sent)
	}
}

// A closed entry must not swallow a real bug in the same place.
func TestHuntRealFindingBesideClosedOne(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	now := time.Now().UTC().Format(time.RFC3339)
	first, second := huntTestFinding(1, "ts", now), huntTestFinding(2, "ts", now)
	huntReject(first, "only the own invoice was read")
	e.findings = []map[string]any{first}
	huntSync(t)
	huntVerify(second)
	e.findings = append(e.findings, second)
	huntSync(t)
	if len(huntStage(t, "reportable")) != 1 || len(huntStage(t, "not_reportable")) != 1 || len(*sent) != 1 {
		t.Fatalf("reportable %d, not %d, sent %d", len(huntStage(t, "reportable")), len(huntStage(t, "not_reportable")), len(*sent))
	}

	// Two routes to one bug: the first came in without proof and is closed later
	// as the duplicate of the second, which so far was only a comment on it.
	third := huntTestFinding(3, "ts", "2026-12-01T10:00:00Z", "vulnclass", "xss")
	fourth := huntTestFinding(4, "ts", "2026-12-01T10:00:00Z", "vulnclass", "xss")
	e.findings = append(e.findings, third, fourth)
	huntSync(t)
	if n := huntFindingCount(t); n != 3 {
		t.Fatalf("%d findings, want the repeat as a comment", n)
	}
	third["status"] = "duplicate"
	huntSync(t)
	huntVerify(fourth)
	huntSync(t)
	huntSync(t)
	if len(huntStage(t, "reportable")) != 2 || huntFindingCount(t) != 4 || len(*sent) != 2 {
		t.Fatalf("the kept finding is hidden behind its duplicate: reportable %d of %d, sent %d", len(huntStage(t, "reportable")), huntFindingCount(t), len(*sent))
	}
	// The same false alarm in the next hunt is one line on the old entry.
	again := huntTestFinding(5, "ts", now)
	huntReject(again, "only the own invoice was read, again")
	e.findings = append(e.findings, again)
	huntSync(t)
	if n := huntFindingCount(t); n != 4 {
		t.Fatalf("%d findings after the same false alarm", n)
	}
}

// A finding is there as soon as the hunt has it. Its report comes later.
func TestHuntFindingWithoutReportOrEvidence(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	e.findings = []map[string]any{
		huntTestFinding(1, "assets", huntAt("a")),
		huntTestFinding(2, "assets", huntAt("b"), "evidence", " ", "severity", "critical"),
	}
	huntSync(t)
	if list := huntStage(t, "not_reviewed"); len(list) != 2 || list[0].AI != nil {
		t.Fatalf("new findings: %+v", list)
	}
	huntVerify(e.findings[0])
	huntReject(e.findings[1], "nothing was recorded")
	huntSync(t)
	if len(huntStage(t, "reportable")) != 1 || len(huntStage(t, "not_reportable")) != 1 || len(*sent) != 1 {
		t.Fatalf("reportable %d, not %d, sent %d", len(huntStage(t, "reportable")), len(huntStage(t, "not_reportable")), len(*sent))
	}
	if got, _ := db.GetFinding(huntStage(t, "reportable")[0].ID); !strings.Contains(got.ReportMD, "Proven.") {
		t.Fatalf("the report did not arrive: %+v", got)
	}
	// Deleted in the hunt: AutoAR keeps its copy.
	e.findings = nil
	huntSync(t)
	if n := huntFindingCount(t); n != 2 {
		t.Fatalf("%d findings after they were deleted in the hunt", n)
	}
}

// The weaker finding was copied as reportable, then a person closed it in the hunt
// for a stronger one: one entry stays reportable, in whatever order the hunt lists them.
func TestHuntStrongerFindingTakesOver(t *testing.T) {
	for _, strongFirst := range []bool{true, false} {
		for _, seenBefore := range []bool{true, false} {
			t.Run(fmt.Sprintf("strong first %v, seen before %v", strongFirst, seenBefore), func(t *testing.T) {
				huntTestDB(t)
				e := newFakeEngine(t)
				huntCatchNotifications(t)
				weak, strong := huntTestFinding(8), huntTestFinding(6)
				huntVerify(weak)
				e.findings = []map[string]any{weak}
				if seenBefore {
					e.findings = append(e.findings, strong)
				}
				huntSync(t)
				huntVerify(strong)
				weak["status"] = "duplicate"
				if e.findings = []map[string]any{weak, strong}; strongFirst {
					e.findings = []map[string]any{strong, weak}
				}
				for range 2 {
					huntSync(t)
					if open, closed := huntStage(t, "reportable"), huntStage(t, "not_reportable"); len(open) != 1 || len(closed) != 1 || huntFindingCount(t) != 2 {
						t.Fatalf("%d reportable, %d not", len(open), len(closed))
					}
				}
			})
		}
	}
}

// AutoAR stopped between writing a finding and its report.
func TestHuntReportAfterACrash(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	huntCatchNotifications(t)
	f := huntTestFinding(1)
	huntVerify(f)
	e.findings = []map[string]any{f}
	if err := db.CreateFinding(&db.Finding{Title: "Invoices of others", Host: "app.acme.example", Module: "hunt", FKey: db.HuntEngineFindingKey(1, "2026-12-01T10:00:01Z")}); err != nil {
		t.Fatal(err)
	}
	huntSync(t)
	if got, _ := db.GetFinding(huntAllFindings(t)[0].ID); !strings.Contains(got.ReportMD, "Proven.") {
		t.Fatalf("the report is missing: %+v", got)
	}
}
