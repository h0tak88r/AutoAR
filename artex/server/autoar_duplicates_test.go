package server

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type reportCaller func(f *db.RecordedFinding, args map[string]any) (string, bool)

func newReportCaller(t *testing.T, s *Server) reportCaller {
	return func(f *db.RecordedFinding, args map[string]any) (string, bool) {
		t.Helper()
		args["finding_id"] = f.NodeID
		raw, _ := json.Marshal(args)
		res, err := s.toolUpdateFindingReport().Call(findingTaskContext(t, s, f.NodeID), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
}

func submitArgs(vector string, replaces int64) map[string]any {
	return map[string]any{"verdict": verdictSubmit, "title": bountyInput().Title, "report": strings.ReplaceAll(goodBountyReport, "GET /a ", "GET / "), "cvss_vector": vector,
		"replaces": replaces, "poe_level": 3, "evidence_quotes": []string{"user admin: x7"}}
}

func duplicateArgs(of int64, compared, vector string) map[string]any {
	return map[string]any{"verdict": verdictDuplicate, "verdict_reason": "the same missing role check on the route", "duplicate_of": of, "compared": compared, "cvss_vector": vector, "report": ""}
}

// A lead has a score too, but nothing is proven with it: it does not stand in the
// way of a proven finding about the same bug.
func TestProvenFindingIsNotClosedForALead(t *testing.T) {
	s, lead, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	proven := secondFinding(t, s, lead, "b")
	call := newReportCaller(t, s)
	const low, high = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
	if out, bad := call(lead, map[string]any{"verdict": verdictLead, "title": bountyInput().Title, "report": "## Summary\nSeen once.\n", "cvss_vector": high,
		"verdict_reason": "the write is not shown: send it and read it back"}); bad {
		t.Fatal(out)
	}
	if out, bad := call(proven, duplicateArgs(lead.FindingID, "weaker", low)); !bad || !strings.Contains(out, fmt.Sprintf("replaces=%d", lead.FindingID)) {
		t.Fatalf("closed for a lead: %s", out)
	}
	if out, bad := call(proven, submitArgs(low, lead.FindingID)); bad || !strings.Contains(out, "is closed as a duplicate of this one") {
		t.Fatal(out)
	}
	if status, _, _, _ := storedVerification(t, s, proven.FindingID); status != db.VerificationVerified {
		t.Fatal(status)
	}
}

// A finding closed as a duplicate comes back when the one it was closed for turns
// out to be no bug, or is not proven: nobody would report it otherwise.
func TestDuplicateIsJudgedAgain(t *testing.T) {
	for name, verdict := range map[string]map[string]any{
		"rejected": {"verdict": verdictReject, "verdict_reason": "its request reads the account's own data", "report": ""},
		"a lead": {"verdict": verdictLead, "title": bountyInput().Title, "report": "## Summary\nSeen once.\n", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
			"verdict_reason": "the write is not shown: send it and read it back"},
	} {
		t.Run(name, func(t *testing.T) { testDuplicateIsJudgedAgain(t, verdict) })
	}
}

func testDuplicateIsJudgedAgain(t *testing.T, verdict map[string]any) {
	s, kept, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	closed := secondFinding(t, s, kept, "b")
	call := newReportCaller(t, s)
	const low = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
	due := func() bool {
		t.Helper()
		list, err := s.m.pg.FindingsWithoutReport(time.Now().Add(-time.Hour), time.Now().Add(-time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(list, func(f *db.DBFinding) bool { return f.ID == closed.FindingID })
	}
	if out, bad := call(closed, duplicateArgs(kept.FindingID, "same", low)); bad {
		t.Fatal(out)
	}
	if due() {
		t.Fatal("a duplicate is judged again while the other one is open")
	}
	if out, bad := call(kept, verdict); bad {
		t.Fatal(out)
	}
	if !due() {
		t.Fatal("no report comes from the first one, and nobody looks at the second one again")
	}
	if out, bad := call(closed, submitArgs(low, 0)); bad || !strings.Contains(out, "verification: verified") {
		t.Fatal(out)
	}
	if due() {
		t.Fatal("still due with its report")
	}
}

// A finding closed as the duplicate of a proven one speaks for it: the same report
// a third time is not registered and judged once more.
func TestClosedDuplicateStillCovers(t *testing.T) {
	s, kept, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	again := secondFinding(t, s, kept, "b")
	call := newReportCaller(t, s)
	const low = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
	if _, err := s.m.pg.SetFindingSeverity(again.FindingID, "high"); err != nil {
		t.Fatal(err)
	}
	a, _ := s.m.pg.GetFinding(kept.FindingID)
	covers := s.m.ResolveTask(fmt.Sprint(*a.TaskID)).Store.CoversFinding
	if out, bad := call(kept, submitArgs(low, 0)); bad {
		t.Fatal(out)
	}
	if out, bad := call(again, duplicateArgs(kept.FindingID, "same", low)); bad {
		t.Fatal(out)
	}
	if !covers(again.FindingID, "high") || covers(again.FindingID, "critical") {
		t.Error("the closed duplicate does not stand for the proven finding")
	}
	if err := s.m.pg.SetFindingVerification(kept.FindingID, db.VerificationUnverified, 0, leadNotePrefix+"x"); err != nil {
		t.Fatal(err)
	}
	if covers(again.FindingID, "low") {
		t.Error("covered by a lead")
	}
}

// The missing proof of a lead is captured by a later check, which binds it to the
// finding. Its report is written again in the next round: not when the finding is
// old enough, and not after the wait that a run without new evidence has.
func TestLateProofGetsItsReportAtOnce(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	s.autoar = testAutoARMode("")
	call := newReportCaller(t, s)
	now := time.Now()
	due := func(at time.Time) bool {
		t.Helper()
		list, err := s.m.pg.FindingsWithoutReport(at.Add(-reportRetryAge), at.Add(-reportRetryAfter))
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(list, func(x *db.DBFinding) bool { return x.ID == f.FindingID })
		return i >= 0 && s.autoar.reports.due(list[i].ID, reportInput{version: list[i].EvidenceVersion}, at)
	}
	if due(now) {
		t.Fatal("a finding that was registered a moment ago has its first run already")
	}
	// The first run was lost, the second one leaves a lead and a hint for the planner.
	now = now.Add(reportRetryAfter + time.Second)
	if !due(now) || due(now.Add(time.Minute)) {
		t.Fatal("a finding without a report is not judged again, or without a wait")
	}
	if out, bad := call(f, map[string]any{"verdict": verdictLead, "title": bountyInput().Title, "report": "## Summary\nSeen once.\n", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N",
		"verdict_reason": "the read with the second account is not captured: send it"}); bad {
		t.Fatal(out)
	}
	hints, err := s.m.ResolveTask(findingTask(t, s, f)).Store.ListByKind(db.KindHint, 0)
	if err != nil || len(hints) != 1 || !strings.Contains(string(hints[0].Payload), "bind_finding_traffic") {
		t.Fatalf("the planner is not told how the proof gets to the finding: %v %+v", err, hints)
	}
	if now = now.Add(time.Minute); due(now) {
		t.Fatal("a lead is judged again without new evidence")
	}
	if err := s.m.pg.SetSetting(settingAgentTrafficBinding, "true"); err != nil {
		t.Fatal(err)
	}
	bound, err := s.toolBindFindingTraffic().Call(findingTaskContext(t, s, f.NodeID), json.RawMessage(fmt.Sprintf(`{"finding_id":%d,"traffic_refs":[{"traffic_id":"a","role":"proof"}]}`, f.FindingID)), nil)
	if err != nil || bound.IsError {
		t.Fatal(err, bound.Flatten())
	}
	if now = now.Add(time.Minute); !due(now) {
		t.Fatal("the proof is there and the finding stays a lead")
	}
	if due(now.Add(time.Minute)) || !due(now.Add(reportRetryAfter)) {
		t.Fatal("the wait after a run on the same evidence is gone")
	}
	if out, bad := call(f, submitArgs("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 0)); bad || !strings.Contains(out, "verification: verified") {
		t.Fatal(out)
	}
	if due(now.Add(time.Hour)) {
		t.Fatal("still due with its report")
	}
}

func findingTask(t *testing.T, s *Server, f *db.RecordedFinding) string {
	t.Helper()
	x, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || x == nil || x.TaskID == nil {
		t.Fatalf("finding %d: %v", f.FindingID, err)
	}
	return fmt.Sprint(*x.TaskID)
}

// While no agent may run, a report run would only fail and double the wait for the
// next one: hours after traffic capture is on again there was still no report.
func TestReportsWaitForTheGuard(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	s.autoar = testAutoARMode("")
	s.scopeGuardProblem = captureOffProblem
	for now := time.Now().Add(reportRetryAfter + time.Second); now.Before(time.Now().Add(5 * time.Hour)); now = now.Add(time.Minute) {
		s.retryReports(now)
	}
	if n := len(s.autoar.reports.next); n > 0 {
		t.Fatalf("finding %d waits %s for its report after the guard is up again", f.FindingID, s.autoar.reports.next[f.FindingID].wait)
	}
	s.scopeGuardProblem = ""
	s.retryReports(time.Now().Add(5 * time.Hour))
	if len(s.autoar.reports.next) != 1 {
		t.Fatal("no report run once the guard is up")
	}
}
