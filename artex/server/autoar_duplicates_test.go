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
