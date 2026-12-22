package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// followUp adds an ended direction about a finding and the fact it left.
func followUp(t *testing.T, s *Server, f *db.RecordedFinding, linked bool, summary, outcome, detail string) {
	t.Helper()
	store := s.m.ResolveTask(findingTask(t, s, f)).Store
	intent, err := store.AddIntent(map[string]any{"summary": summary}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if linked {
		if err := store.Link(f.NodeID, "derived_from", intent); err != nil {
			t.Fatal(err)
		}
	}
	fact, err := store.AddNode(db.KindFact, map[string]any{"summary": "what the follow-up saw", "outcome": outcome, "detail": detail}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(intent, "yields", fact); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE exploration_nodes SET state='done' WHERE id=$1`, intent); err != nil {
		t.Fatal(err)
	}
}

// waitsForReport reports whether a later check of f has not reached its report.
func waitsForReport(t *testing.T, s *Server, f *db.RecordedFinding) bool {
	t.Helper()
	list, newest, err := s.m.pg.FindingsWithLaterChecks(time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range list {
		if x.ID == f.FindingID {
			if newest[x.ID] == 0 {
				t.Fatal("listed without the newest check")
			}
			return true
		}
	}
	return false
}

func laterMaterial(t *testing.T, s *Server, f *db.RecordedFinding) string {
	t.Helper()
	return s.addReportMaterial(t.Context(), []int64{f.FindingID}, reporterToolCallMessage)
}

// A worker who proves a lead later records a fact and binds nothing. The report
// writer gets the fact and the exchanges it tells about.
func TestLeadIsJudgedAgainAfterItsFollowUp(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	seedServerEvidenceFlow(t, s, "b", []byte("the users table: x9"))
	meta, err := s.m.Traffic().Meta("b")
	if err != nil {
		t.Fatal(err)
	}
	call := newReportCaller(t, s)
	lead := map[string]any{"verdict": verdictLead, "title": bountyInput().Title, "report": "## Summary\nSeen once.\n", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		"verdict_reason": "no private column was read: read one of the own account"}
	if out, bad := call(f, lead); bad {
		t.Fatal(out)
	}
	if waitsForReport(t, s, f) {
		t.Fatal("judged again without a later check")
	}
	followUp(t, s, f, false, "Clean check of another route, not of finding 99", "verified", "")
	if waitsForReport(t, s, f) {
		t.Fatal("a direction about something else counts")
	}
	followUp(t, s, f, false, "Another form, not the route of finding "+fmt.Sprint(f.FindingID), "negative", "")
	if waitsForReport(t, s, f) {
		t.Fatal("a clean check that only mentions the finding counts")
	}
	followUp(t, s, f, true, "Impact of the injection", "verified", "POST "+meta.URL+" answered with the users table: x9")
	if !waitsForReport(t, s, f) {
		t.Fatal("the follow-up does not reach the report")
	}
	msg := laterMaterial(t, s, f)
	if !strings.Contains(msg, "LATER CHECKS OF THIS FINDING") || !strings.Contains(msg, "--- verified\nwhat the follow-up saw") || !strings.Contains(msg, "--- traffic_id b\n") {
		t.Fatalf("the writer does not see the check and its exchange:\n%s", msg)
	}
	if strings.Contains(msg, "PROVEN AND REPORTED") {
		t.Fatal("a lead is not proven")
	}
	if out, bad := call(f, submitArgs("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 0)); bad || !strings.Contains(out, "verification: verified") {
		t.Fatal(out)
	}
	if waitsForReport(t, s, f) {
		t.Fatal("still waiting after its report")
	}
}

// A proven finding keeps its report unless a later check shows more harm.
func TestProvenFindingOnlyGainsByItsFollowUp(t *testing.T) {
	const low, high = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	call := newReportCaller(t, s)
	if out, bad := call(f, submitArgs(low, 0)); bad || !strings.Contains(out, "verification: verified") {
		t.Fatal(out)
	}
	stored := func() (string, string) {
		status, _, _, report := storedVerification(t, s, f.FindingID)
		return status, report
	}
	_, before := stored()
	followUp(t, s, f, true, "Siblings of the bug", "negative", "refused")
	if waitsForReport(t, s, f) {
		t.Fatal("a clean check starts the report writer for a proven finding")
	}
	for i, args := range []map[string]any{
		{"verdict": verdictLead, "title": bountyInput().Title, "report": "## Summary\nSeen once.\n", "cvss_vector": high, "verdict_reason": "the later check is not complete yet"},
		{"verdict": verdictReject, "verdict_reason": "it reads the account's own data", "report": ""},
		submitArgs(low, 0),
	} {
		followUp(t, s, f, true, "Higher impact", "verified", "more")
		if !waitsForReport(t, s, f) {
			t.Fatal("the higher impact does not reach the report")
		}
		if msg := laterMaterial(t, s, f); !strings.Contains(msg, "PROVEN AND REPORTED (CVSS 4.3") {
			t.Fatalf("the run is not told what it has to beat:\n%s", msg)
		}
		if out, bad := call(f, args); bad || !strings.Contains(out, "keeps its report") {
			t.Fatalf("%d: %s", i, out)
		}
		if waitsForReport(t, s, f) {
			t.Fatal("tried more than once")
		}
		if status, report := stored(); status != db.VerificationVerified || report != before {
			t.Fatalf("%d: the proven report is gone: %s\n%s", i, status, report)
		}
	}
	// Evidence bound later starts a run too. A stronger claim it does not prove is
	// refused, and in the end the finding keeps what it has.
	if err := s.m.pg.SetSetting(settingAgentTrafficBinding, "true"); err != nil {
		t.Fatal(err)
	}
	seedServerEvidenceFlow(t, s, "b", []byte("nothing much"))
	bound, err := s.toolBindFindingTraffic().Call(findingTaskContext(t, s, f.NodeID), json.RawMessage(fmt.Sprintf(`{"finding_id":%d,"traffic_refs":[{"traffic_id":"b","role":"supporting"}]}`, f.FindingID)), nil)
	if err != nil || bound.IsError {
		t.Fatal(err, bound.Flatten())
	}
	if msg := laterMaterial(t, s, f); !strings.Contains(msg, "PROVEN AND REPORTED") {
		t.Fatal("new evidence puts the proven report at risk")
	}
	unproven := submitArgs(high, 0)
	unproven["evidence_quotes"] = []string{"the whole database"}
	for i := range bountyReportTries {
		if out, bad := call(f, unproven); bad != (i < bountyReportTries-1) || !strings.Contains(out, "keeps") {
			t.Fatalf("%d: %v %s", i, bad, out)
		}
	}
	if status, report := stored(); status != db.VerificationVerified || report != before {
		t.Fatalf("a claim without proof took the proven report away: %s\n%s", status, report)
	}
	if x, err := s.m.pg.GetFinding(f.FindingID); err != nil || x.EvidenceVersion != x.ReportEvidenceVersion || x.Severity != "medium" {
		t.Fatalf("not settled: %v %+v", err, x)
	}

	// A run that finds nothing stronger ends without a call; one that broke off does not count.
	followUp(t, s, f, true, "Higher impact", "verified", "more")
	laterMaterial(t, s, f)
	if !waitsForReport(t, s, f) {
		t.Fatal("a run that broke off is not repeated")
	}
	s.reportRunDone(withReportFindings(t.Context(), []int64{f.FindingID}))
	if waitsForReport(t, s, f) {
		t.Fatal("asked again after a run that ended well")
	}

	followUp(t, s, f, false, "Read the users table with finding "+fmt.Sprint(f.FindingID), "verified", "more")
	laterMaterial(t, s, f)
	if out, bad := call(f, submitArgs(high, 0)); bad || !strings.Contains(out, "verification: verified") {
		t.Fatal(out)
	}
	if status, report := stored(); status != db.VerificationVerified || !strings.Contains(report, "8.1") {
		t.Fatalf("the stronger report was not saved: %s\n%s", status, report)
	}
	// A run somebody else starts later, without a new check, is an ordinary one.
	if msg := laterMaterial(t, s, f); strings.Contains(msg, "PROVEN AND REPORTED") {
		t.Fatal("old checks still hold the report")
	}
}

func TestChangedSince(t *testing.T) {
	const link, read = `PATCH /api/tickets/20 200 mia supporting {"linked":12}`, `POST /graphql 200 mia proof {"query":"{ ticket(id:20){ linked { key } } }"}`
	for name, c := range map[string]struct {
		steps []string
		want  string
	}{
		"the link was taken off":       {[]string{link, read, `PATCH /api/tickets/20 200 mia - {"linked":null}`}, "PATCH /api/tickets/20"},
		"the role was put back":        {[]string{`PATCH /api/members/8 200 mia supporting {"role":"admin"}`, "GET /api/audit-log 200 mia proof", `PATCH /api/members/8 200 adam - {"role":"member"}`}, "PATCH /api/members/8"},
		"the object is gone":           {[]string{"GET /api/v1/tickets/20 200 mia proof", "DELETE /api/v2/orgs/one/tickets/20 204 adam -"}, "DELETE /api/v2/orgs/one/tickets/20"},
		"the cart was emptied":         {[]string{`PATCH /api/cart/items/7 200 mia supporting {"quantity":-3}`, "GET /api/cart 200 mia proof", "DELETE /api/cart/items/7 204 mia -"}, "DELETE /api/cart/items/7"},
		"nothing after it":             {[]string{link, read}, ""},
		"only a change before":         {[]string{`PATCH /api/tickets/20 200 mia - {"linked":null}`, link, read}, ""},
		"the change was refused":       {[]string{link, read, `PATCH /api/tickets/20 403 gus - {"linked":null}`}, ""},
		"another object":               {[]string{"GET /api/tickets/20 200 mia proof", `PATCH /api/tickets/21 200 mia - {"status":"open"}`, `POST /api/notes 201 mia - {"text":"x"}`}, ""},
		"a number is no id":            {[]string{`POST /api/cart 200 mia supporting {"quantity":7}`, "GET /api/cart 200 mia proof", "DELETE /api/files/7 204 mia -"}, ""},
		"named by its key":             {[]string{`POST /api/links 201 mia supporting {"ticket_id":20}`, "GET /api/links 200 mia proof", `PATCH /api/tickets/20 200 adam - {"private":true}`}, "PATCH /api/tickets/20"},
		"another kind, the same id":    {[]string{"GET /api/users/20 200 mia proof", `PATCH /api/tickets/20 200 mia - {"status":"open"}`}, ""},
		"a later step of the evidence": {[]string{link, read, `PATCH /api/tickets/20 200 mia verification {"linked":null}`}, ""},
	} {
		var steps []orderStep
		for i, s := range c.steps {
			steps = append(steps, step(i, s))
		}
		if got := changedSince(steps); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
