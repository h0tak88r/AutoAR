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
	const order, shared = "GET /api/orders/5002 200 mia proof", `POST /api/orders/5002/share 200 tom - {"user_id":101}`
	const org = " /api/v2/orgs/fernwick"
	for name, c := range map[string]struct {
		steps []string
		want  undoing
	}{
		"the link was taken off":       {[]string{link, read, `PATCH /api/tickets/20 200 mia - {"linked":null}`}, undoing{by: "PATCH /api/tickets/20", whole: true}},
		"the role was put back":        {[]string{`PATCH /api/members/8 200 mia supporting {"role":"admin"}`, "GET /api/audit-log 200 mia proof", `PATCH /api/members/8 200 adam - {"role":"member"}`}, undoing{by: "PATCH /api/members/8", whole: true}},
		"the object is gone":           {[]string{"GET /api/v1/tickets/20 200 mia proof", "DELETE /api/v2/orgs/one/tickets/20 204 adam -"}, undoing{by: "DELETE /api/v2/orgs/one/tickets/20", whole: true}},
		"a test object, then deleted":  {[]string{`POST /api/orders 201 tom - {"item":3}`, order, "DELETE /api/orders/5002 204 tom -"}, undoing{by: "DELETE /api/orders/5002", whole: true}},
		"deleted by a POST":            {[]string{order, "POST /api/orders/5002/cancel 200 tom -"}, undoing{by: "POST /api/orders/5002/cancel", whole: true}},
		"the cart was emptied":         {[]string{`PATCH /api/cart/items/7 200 mia supporting {"quantity":-3}`, "GET /api/cart 200 mia proof", "DELETE /api/cart/items/7 204 mia -"}, undoing{by: "DELETE /api/cart/items/7", whole: true}},
		"nothing after it":             {[]string{link, read}, undoing{}},
		"only a change before":         {[]string{`PATCH /api/tickets/20 200 mia - {"linked":null}`, link, read}, undoing{}},
		"the change was refused":       {[]string{link, read, `PATCH /api/tickets/20 403 gus - {"linked":null}`}, undoing{}},
		"another object":               {[]string{"GET /api/tickets/20 200 mia proof", `PATCH /api/tickets/21 200 mia - {"status":"open"}`, `POST /api/notes 201 mia - {"text":"x"}`}, undoing{}},
		"a number is no id":            {[]string{`POST /api/cart 200 mia supporting {"quantity":7}`, "GET /api/cart 200 mia proof", "DELETE /api/files/7 204 mia -"}, undoing{}},
		"named by its key":             {[]string{`POST /api/links 201 mia supporting {"ticket_id":20}`, "GET /api/links 200 mia proof", `PATCH /api/tickets/20 200 adam - {"private":true}`}, undoing{by: "PATCH /api/tickets/20"}},
		"another kind, the same id":    {[]string{"GET /api/users/20 200 mia proof", `PATCH /api/tickets/20 200 mia - {"status":"open"}`}, undoing{}},
		"a later step of the evidence": {[]string{link, read, `PATCH /api/tickets/20 200 mia verification {"linked":null}`}, undoing{}},
		"only its note changed":        {[]string{order, `PATCH /api/orders/5002 200 tom - {"note":"hello"}`}, undoing{by: "PATCH /api/orders/5002"}},
		"shared and taken back":        {[]string{shared, order, "DELETE /api/orders/5002/share 204 tom -"}, undoing{by: "DELETE /api/orders/5002/share", given: "POST /api/orders/5002/share"}},
		"a share of its own":           {[]string{`POST /api/orders/5002/shares 201 tom - {"user_id":101}`, order, "DELETE /api/orders/5002/shares/9 204 tom -"}, undoing{by: "DELETE /api/orders/5002/shares/9", given: "POST /api/orders/5002/shares"}},
		"the share is in the evidence": {[]string{strings.Replace(shared, " - ", " supporting ", 1), order, "DELETE /api/orders/5002/share 204 tom -"}, undoing{by: "DELETE /api/orders/5002/share", whole: true}},
		"joined by a link, then demoted": {[]string{"POST /signup 303 tim supporting email=c@x.test", "POST /invite/g_A0kihVVAzatW6PxLgX_nI42Igg3StW 303 tim supporting csrf=abc",
			"GET" + org + "/tickets/22 200 tim proof", "PATCH" + org + `/members/13 200 tim - {"role":"guest"}`}, undoing{by: "PATCH" + org + "/members/13", whole: true}},
		"joined by an invitation, then removed": {[]string{"POST" + org + `/invitations 201 mia supporting {"email":"t@x.test","role":"admin"}`, "POST /invite/wDhla9ZK3RYgXRXaehnJuQ 303 tim supporting csrf=abc",
			"PATCH" + org + ` 200 adam - {"name":"x"}`, "GET" + org + "/audit-log 200 tim proof", "DELETE" + org + "/members/8 204 adam -"}, undoing{by: "DELETE" + org + "/members/8", whole: true}},
		"added as a member and removed": {[]string{"POST" + org + `/members 201 adam - {"user_id":8}`, "GET" + org + "/audit-log 200 tim proof", "DELETE" + org + "/members/8 204 adam -"},
			undoing{by: "DELETE" + org + "/members/8", given: "POST" + org + "/members"}},
		"removed, and nothing says how it joined": {[]string{"GET" + org + "/audit-log 200 tim proof", "DELETE" + org + "/members/8 204 adam -"}, undoing{by: "DELETE" + org + "/members/8"}},
		"some account of the whole API":           {[]string{`PATCH /api/me 200 mia supporting {"name":"x"}`, "GET /api/audit-log 200 mia proof", "DELETE /api/users/8 204 adam -"}, undoing{}},
	} {
		var steps []orderStep
		for i, s := range c.steps {
			steps = append(steps, step(i, s))
		}
		got := changedSince(steps)
		if got.given != "" {
			got.given, _, _ = strings.Cut(got.given, " {")
		}
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// What the hunt changed after a proof explains a refusal only when the proof does
// not rest on something else the hunt did.
func TestReplayAfterACleanUp(t *testing.T) {
	refused, other := proofReplay{problem: "now it is HTTP 403", refused: true}, proofReplay{problem: "now it is HTTP 200"}
	for name, c := range map[string]struct {
		r       proofReplay
		u       undoing
		problem string
	}{
		"the same answer":                 {proofReplay{note: "the same answer"}, undoing{by: "DELETE /a", whole: true}, ""},
		"nothing was changed":             {refused, undoing{}, "now it is HTTP 403"},
		"the step was put back":           {refused, undoing{by: "DELETE /a", whole: true}, ""},
		"another value":                   {other, undoing{by: "PATCH /a"}, ""},
		"another value is no refusal":     {refused, undoing{by: "PATCH /a"}, "now it is HTTP 403"},
		"the owner had shared it":         {refused, undoing{by: "DELETE /a/share", given: "POST /a/share"}, "now it is HTTP 403. Before the proof the hunt sent POST /a/share, which is not in the evidence"},
		"shared, and only other data now": {other, undoing{by: "PATCH /a", given: "PATCH /a"}, ""},
	} {
		if got := c.r.after(c.u); !strings.HasPrefix(got.problem, c.problem) || (got.problem == "") != (c.problem == "") || got.problem == "" && got.note == "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// direction adds a running direction about f; fact and end are its further life.
func direction(t *testing.T, s *Server, f *db.RecordedFinding) (id int64, fact func(summary, outcome string), end func()) {
	t.Helper()
	store := s.m.ResolveTask(findingTask(t, s, f)).Store
	id, err := store.AddIntent(map[string]any{"summary": "follow it up"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(f.NodeID, "derived_from", id); err != nil {
		t.Fatal(err)
	}
	fact = func(summary, outcome string) {
		n, err := store.AddNode(db.KindFact, map[string]any{"summary": summary, "outcome": outcome}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Link(id, "yields", n); err != nil {
			t.Fatal(err)
		}
	}
	return id, fact, func() {
		if _, err := s.m.pg.Exec(`UPDATE exploration_nodes SET state='done', completed_at=now() WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
}

func leadInput() map[string]any {
	return map[string]any{"verdict": verdictLead, "title": bountyInput().Title, "report": "## Summary\nSeen once.\n", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
		"verdict_reason": "no private column was read: read one of the own account"}
}

func TestEveryLaterCheckReachesTheReport(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	call := newReportCaller(t, s)
	save := func() {
		t.Helper()
		if out, bad := call(f, leadInput()); bad {
			t.Fatal(out)
		}
	}
	save()
	// Two at once: the one that proves the lead writes its fact first and ends last.
	_, proves, endProof := direction(t, s, f)
	_, clean, endClean := direction(t, s, f)
	proves("proves the lead", "verified")
	clean("a sibling is clean", "negative")
	endClean()
	if msg := laterMaterial(t, s, f); strings.Contains(msg, "proves the lead") || !strings.Contains(msg, "a sibling is clean") {
		t.Fatalf("a direction that still runs is told, or an ended one is not:\n%s", msg)
	}
	save()
	if waitsForReport(t, s, f) {
		t.Fatal("waits without a new check")
	}
	endProof()
	if !waitsForReport(t, s, f) || !strings.Contains(laterMaterial(t, s, f), "proves the lead") {
		t.Fatal("the proof of the direction that ended last is lost")
	}
	save()
	// More than fit in: the ones that show something come first, and none is dropped.
	_, fact, end := direction(t, s, f)
	for i := range materialChecks + 2 {
		fact(fmt.Sprintf("proof number %d", i), "verified")
	}
	for i := range materialChecks {
		fact(fmt.Sprintf("clean number %d", i), "negative")
	}
	end()
	if msg := laterMaterial(t, s, f); strings.Count(msg, "proof number") != materialChecks || strings.Contains(msg, "clean number") || strings.Contains(msg, "a sibling is clean") {
		t.Fatalf("not the %d that count:\n%s", materialChecks, msg)
	}
	save()
	if !waitsForReport(t, s, f) {
		t.Fatal("two proofs nobody saw do not start the writer")
	}
	if msg := laterMaterial(t, s, f); strings.Count(msg, "proof number") != materialChecks || !strings.Contains(msg, "proof number 0") || !strings.Contains(msg, "proof number 1\n") {
		t.Fatalf("the ones left over are not told:\n%s", msg)
	}
	save()
	if waitsForReport(t, s, f) {
		t.Fatal("asked again although every check was shown")
	}
	// The age of the finding does not count, the age of the check does.
	exec := func(q string) {
		t.Helper()
		if _, err := s.m.pg.Exec(q, f.FindingID); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE findings SET created_at = now() - interval '30 days' WHERE id=$1`)
	followUp(t, s, f, true, "prove it", "verified", "x")
	if !waitsForReport(t, s, f) {
		t.Fatal("proof found late does not reach an old finding")
	}
	laterMaterial(t, s, f)
	save()
	seedServerEvidenceFlow(t, s, "b", []byte("the victim's row"))
	if _, err := s.evidenceStore().Bind(t.Context(), f.FindingID, []db.TrafficRef{{TrafficID: "b", Role: "proof"}}); err != nil {
		t.Fatal(err)
	}
	if !needsReport(t, s, f) {
		t.Fatal("traffic bound late does not reach an old finding")
	}
	exec(`UPDATE finding_traffic_bindings SET created_at = now() - interval '30 days' WHERE finding_id=$1`)
	if needsReport(t, s, f) {
		t.Fatal("tried for ever")
	}
}

// needsReport reports whether f waits for a report about its present evidence.
func needsReport(t *testing.T, s *Server, f *db.RecordedFinding) bool {
	t.Helper()
	list, err := s.m.pg.FindingsWithoutReport(time.Now().Add(-reportRetryAge), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(list, func(x *db.DBFinding) bool { return x.ID == f.FindingID })
}

// A model repeats a call that was not done. The proven report stays each time.
func TestProvenFindingOutlivesASecondCall(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	call := newReportCaller(t, s)
	const vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
	if out, bad := call(f, submitArgs(vector, 0)); bad {
		t.Fatal(out)
	}
	_, _, _, before := storedVerification(t, s, f.FindingID)
	followUp(t, s, f, true, "Higher impact", "verified", "more")
	laterMaterial(t, s, f)
	reject := map[string]any{"verdict": verdictReject, "verdict_reason": "it reads the account's own data", "report": ""}
	unreadable := submitArgs("CVSS:4.0/AV:N", 0)
	for i, args := range []map[string]any{reject, reject, unreadable, unreadable, unreadable, reject} {
		out, _ := call(f, args)
		if status, _, _, report := storedVerification(t, s, f.FindingID); status != db.VerificationVerified || report != before {
			t.Fatalf("call %d took the proven report away: %s\n%s\n%s", i, out, status, report)
		}
	}
	if waitsForReport(t, s, f) {
		t.Fatal("asked again after the run answered")
	}
}

// What a worker binds while a run goes on was not in what the run has read.
func TestEvidenceBoundDuringAReportRun(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	call := newReportCaller(t, s)
	const vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
	if out, bad := call(f, submitArgs(vector, 0)); bad {
		t.Fatal(out)
	}
	followUp(t, s, f, true, "Higher impact", "verified", "more")
	laterMaterial(t, s, f)
	bind := func(id string) {
		t.Helper()
		seedServerEvidenceFlow(t, s, id, []byte("rows of "+id))
		if _, err := s.evidenceStore().Bind(t.Context(), f.FindingID, []db.TrafficRef{{TrafficID: id, Role: "proof"}}); err != nil {
			t.Fatal(err)
		}
	}
	run := withReportFindings(t.Context(), []int64{f.FindingID})
	bind("b")
	s.reportRunDone(run)
	if !needsReport(t, s, f) {
		t.Fatal("a proof nobody read counts as reported")
	}
	laterMaterial(t, s, f)
	bind("c")
	full := submitArgs("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 0)
	if out, bad := call(f, full); !bad || !strings.Contains(out, "get_finding_traffic") {
		t.Fatalf("saved over traffic the run has not read: %s", out)
	}
	res, err := s.toolGetFindingTraffic().Call(withReportFindings(findingTaskContext(t, s, f.NodeID), []int64{f.FindingID}), json.RawMessage(fmt.Sprintf(`{"finding_id":%d}`, f.FindingID)), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "rows of c") {
		t.Fatal(err, res.Flatten())
	}
	if out, bad := call(f, full); bad || !strings.Contains(out, "verification: verified") {
		t.Fatal(out)
	}
	if needsReport(t, s, f) {
		t.Fatal("asked again after a report about all of it")
	}
}

// A retest that reproduces a lead makes it proven, so it needs a full report.
func TestReproducedLeadGetsAFullReport(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	call := newReportCaller(t, s)
	if out, bad := call(f, leadInput()); bad {
		t.Fatal(out)
	}
	retest := func(verdict string) {
		t.Helper()
		var id int64
		if err := s.m.pg.QueryRow(`INSERT INTO finding_retests(finding_id, status, snapshot, verdict, summary, evidence) VALUES($1, 'running', '{}', $2, 'the victim''s row was read', 'GET /a answered with it') RETURNING id`, f.FindingID, verdict).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if err := s.m.pg.FinishFindingRetest(id, "completed", ""); err != nil {
			t.Fatal(err)
		}
	}
	retest("inconclusive")
	if waitsForReport(t, s, f) {
		t.Fatal("an inconclusive retest starts the writer")
	}
	retest("reproduced")
	if !waitsForReport(t, s, f) {
		t.Fatal("the reproduced lead keeps its unfinished report")
	}
	msg := laterMaterial(t, s, f)
	if !strings.Contains(msg, "A retest reproduced it. the victim's row was read") || !strings.Contains(msg, "THIS FINDING IS PROVEN, but its report is still the one of a lead") {
		t.Fatalf("the writer is not told about the retest:\n%s", msg)
	}
	if out, bad := call(f, leadInput()); bad || !strings.Contains(out, "keeps its report") {
		t.Fatal(out)
	}
	if status, _, _, _ := storedVerification(t, s, f.FindingID); status != db.VerificationVerified || waitsForReport(t, s, f) {
		t.Fatalf("the writer overruled the retest, or is asked again: %s", status)
	}
	// Proven later with the score it really has, below the one the lead claimed.
	followUp(t, s, f, true, "prove it", "verified", "the victim's row")
	laterMaterial(t, s, f)
	if out, bad := call(f, submitArgs("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 0)); bad || !strings.Contains(out, "verification: verified") {
		t.Fatal(out)
	}
	x, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || x.ReportLead || !strings.Contains(x.Report, "6.5") || x.ReportProofID == 0 {
		t.Fatalf("%v %+v", err, x)
	}
	retest("reproduced")
	if waitsForReport(t, s, f) {
		t.Fatal("a retest of a reported finding starts the writer")
	}
}
