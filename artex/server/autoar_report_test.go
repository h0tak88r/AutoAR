package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestCVSS31Score(t *testing.T) {
	for vector, want := range map[string]string{
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N":    "6.5 medium",
		"av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h":             "9.8 critical",
		"`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` ": "6.1 medium",
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N":    "8.1 high",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H":    "10.0 critical",
		"CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N":    "3.1 low",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N":    "0.0 none",
	} {
		_, score, rating, err := cvss31Score(vector)
		if got := fmt.Sprintf("%.1f %s", score, rating); err != nil || got != want {
			t.Errorf("%s = %s (%v), want %s", vector, got, err, want)
		}
	}
	for _, bad := range []string{"", "7.5", "CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:N/AC:L/PR:X/UI:N/S:U/C:H/I:N/A:N", "CVSS:3.1/AV:N/AV:N/PR:L/UI:N/S:U/C:H/I:N/A:N"} {
		if _, _, _, err := cvss31Score(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

const goodBountyReport = "## Summary\nAny logged-in user reads another customer's profile. `GET /api/users/{id}` checks the session, not the owner.\n\n" +
	"## Steps to Reproduce\n1. Attacker: user 101. Victim: user 102.\n2. As the attacker, send:\n\n```http\nGET /a HTTP/1.1\nHost: shop.acme.test\nAuthorization: Bearer <ATTACKER_TOKEN>\n```\n\n" +
	"3. The response holds the victim's data:\n\n```http\nHTTP/1.1 200 OK\n\nuser admin: x7\n```\n\n" +
	"## Impact\nThe attacker reads the victim's email and phone.\n\n## Recommended Fix\nCompare the id with the session's user.\n"

func bountyInput(kv ...string) bountyReportInput {
	in := bountyReportInput{Verdict: verdictSubmit, Title: "IDOR in GET /api/users/{id} allows any logged-in user to read other customers' profiles",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}
	for i := 0; i < len(kv); i += 2 {
		switch kv[i] {
		case "title":
			in.Title = kv[i+1]
		case "vector":
			in.CVSSVector = kv[i+1]
		}
	}
	return in
}

func TestBountyReportProblems(t *testing.T) {
	bound := []db.FindingTrafficBinding{{Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{URL: "https://shop.acme.test/a"}}}
	f := &db.DBFinding{VulnClass: "idor"}
	check := func(in bountyReportInput, report string) (string, string) {
		_, _, rating, err := cvss31Score(in.CVSSVector)
		proof, style := bountyReportProblems(in, report, f, bound, rating, err)
		return strings.Join(proof, "|"), strings.Join(style, "|")
	}
	if proof, style := check(bountyInput(), goodBountyReport); proof+style != "" {
		t.Fatalf("a good report is refused: %s / %s", proof, style)
	}
	for name, c := range map[string]struct {
		in          bountyReportInput
		report      string
		proof, want string
	}{
		"never submit":  {bountyInput("title", "Missing HSTS header in GET / allows attackers to read traffic", "vector", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"), goodBountyReport, "never-submit", ""},
		"no request":    {bountyInput(), strings.Replace(goodBountyReport, "GET /a HTTP/1.1", "the request", 1), "exact request is missing", ""},
		"no response":   {bountyInput(), strings.Replace(goodBountyReport, "HTTP/1.1 200 OK", "", 1), "real response is missing", ""},
		"other request": {bountyInput(), strings.Replace(goodBountyReport, "GET /a ", "GET /invented ", 1), "not the captured proof request", ""},
		"one account":   {bountyInput(), strings.ReplaceAll(strings.ReplaceAll(goodBountyReport, "Victim", "Other"), "victim", "other"), "name both accounts", ""},
		"theory":        {bountyInput(), goodBountyReport + "\nThis could potentially lead to takeover.", "", "could, potentially"},
		"title":         {bountyInput("title", "IDOR vulnerability found"), goodBountyReport, "", "title must read"},
		"email":         {bountyInput("title", "IDOR in GET /a allows alice@acme.test to read orders"), goodBountyReport, "", "account names"},
		"long":          {bountyInput(), goodBountyReport + strings.Repeat("word ", 600), "", "stay under 450"},
		"vector":        {bountyInput("vector", "6.5"), goodBountyReport, "", "not a CVSS 3.1"},
		"privileges":    {bountyInput("vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), goodBountyReport, "", "use PR:L"},
		"no fix":        {bountyInput(), strings.Split(goodBountyReport, "## Recommended")[0], "", "fix section"},
	} {
		proof, style := check(c.in, c.report)
		if !strings.Contains(proof, c.proof) || !strings.Contains(style, c.want) || proof+style == "" {
			t.Errorf("%s: %q / %q", name, proof, style)
		}
	}
	// A chain with high impact is not held back for its first step, and "could not" states a fact.
	in := bountyInput("title", "Open redirect in GET /a allows any logged-in user to take over other accounts", "vector", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N")
	if proof, style := check(in, goodBountyReport+"\nThe anonymous request could not read it."); proof+style != "" {
		t.Errorf("a proven chain is refused: %s / %s", proof, style)
	}
}

func TestMaskReportSecrets(t *testing.T) {
	bound := []db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{ReqHead: "GET / HTTP/1.1\nAuthorization: Bearer SECRETTOKEN1\nCookie: sid=SECRETCOOKIE; a=b\n"}}}
	got := maskReportSecrets("Use SECRETTOKEN1.\nAuthorization: Bearer OTHERSECRET\nCookie: sid=SECRETCOOKIE; x=SECRETX\nX-Api-Key: SECRETKEY\nAuthorization: Bearer <ATTACKER_TOKEN>\n"+
		`{"password":"SECRETPW","token":"<VICTIM_TOKEN>","id":102}`+"\neyJhbGciOiJI.eyJTRUNSRVQi.abc", boundSecrets(bound))
	if strings.Contains(got, "SECRET") || strings.Contains(got, "eyJ") {
		t.Errorf("a secret is left:\n%s", got)
	}
	for _, keep := range []string{"Authorization: Bearer <ATTACKER_TOKEN>", `"token":"<VICTIM_TOKEN>"`, `"id":102`} {
		if !strings.Contains(got, keep) {
			t.Errorf("%s is gone:\n%s", keep, got)
		}
	}
}

func bountyArgs(verdict, title, report, extra string) string {
	raw, _ := json.Marshal(map[string]any{"verdict": verdict, "title": title, "report": report, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"})
	return "," + strings.Trim(string(raw), "{}") + extra
}

func TestBountyReportSaved(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	call := func(extra string) (string, bool, *db.DBFinding) {
		t.Helper()
		ctx := findingTaskContext(t, s, f.NodeID)
		res, err := s.toolUpdateFindingReport().Call(ctx, json.RawMessage(fmt.Sprintf(`{"finding_id":%d%s}`, f.NodeID, extra)), nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.m.pg.GetFinding(f.FindingID)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError, got
	}
	title := bountyInput().Title
	if out, bad, got := call(`,"report":"# x"`); !bad || !strings.Contains(out, "verdict is required") || got.Report != "" {
		t.Fatalf("saved without a verdict: %s", out)
	}
	if out, bad, got := call(bountyArgs(verdictSubmit, title, "It could be bad.", "")); !bad || !strings.Contains(out, "report not saved") || got.Report != "" {
		t.Fatalf("a bad report was saved: %s", out)
	}
	report := strings.Replace(goodBountyReport, "## Steps", "Severity: Critical, CVSS 9.9\n\n## Steps", 1)
	out, bad, got := call(bountyArgs(verdictSubmit, title, report, `,"poe_level":3,"evidence_quotes":["user admin: x7"]`))
	if bad || got.VerificationStatus != db.VerificationVerified || got.Severity != "medium" || got.Name != title || got.ReportHash == "" ||
		!strings.Contains(got.Report, "**CVSS 3.1:** 6.5 (Medium), `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`\n\n## Steps") || strings.Contains(got.Report, "9.9") {
		t.Fatalf("%s\n%+v", out, got)
	}
	if got.EvidenceVersion != got.ReportEvidenceVersion {
		t.Error("a report saved without a version is marked as outdated")
	}
	if out, bad, got = call(bountyArgs(verdictLead, title, "## Summary\nSeen once.\n", `,"verdict_reason":"only one account was used"`)); bad || got.VerificationStatus != db.VerificationUnverified || got.VerificationNote != "Lead: only one account was used" {
		t.Fatalf("lead: %s\n%+v", out, got)
	}
	if out, bad, _ = call(bountyArgs(verdictReject, "", "", "")); !bad {
		t.Fatalf("rejected without a reason: %s", out)
	}
	if out, bad, got = call(bountyArgs(verdictReject, "", "", `,"verdict_reason":"a missing header alone is not a bug"`)); bad || got.VerificationStatus != db.VerificationFalsePositive ||
		got.VerificationNote != "Not reported: a missing header alone is not a bug" || got.Status != db.FindingPending {
		t.Fatalf("reject: %s\n%+v", out, got)
	}
	// A person's decision stands.
	if _, err := s.m.pg.SetFindingStatus(f.FindingID, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, bad, _ = call(bountyArgs(verdictReject, "", "", `,"verdict_reason":"a missing header alone is not a bug"`)); !bad {
		t.Fatal("a confirmed finding was rejected by the model")
	}
	// A model that cannot satisfy the checks leaves a lead, not nothing.
	for i := 1; i <= bountyReportTries; i++ {
		if out, bad, got = call(bountyArgs(verdictSubmit, title, "## Summary\nNo proof here.", "")); bad == (i == bountyReportTries) {
			t.Fatalf("try %d: %s", i, out)
		}
	}
	if !strings.HasPrefix(got.VerificationNote, "Lead: the report misses proof") || !strings.Contains(got.Report, "No proof here") {
		t.Fatalf("%+v", got)
	}
}

func TestReportRetry(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	now := time.Now()
	ids := func(from, to time.Duration) int {
		list, err := s.m.pg.FindingsWithoutReport(now.Add(from), now.Add(to))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, x := range list {
			if x.ID == f.FindingID {
				n++
			}
		}
		return n
	}
	if ids(-time.Hour, time.Hour) != 1 || ids(-time.Hour, -time.Minute) != 0 {
		t.Fatal("a new finding without a report is not found in its time")
	}
	version := int64(0)
	if _, err := s.m.pg.SetFindingReportVersionByNodeID(t.Context(), f.NodeID, "done", &version); err != nil {
		t.Fatal(err)
	}
	if ids(-time.Hour, time.Hour) != 0 {
		t.Fatal("a finding with a current report is due again")
	}
	// Rejected, then proven by a retest: the reason for the rejection is no report.
	closed := &db.FindingVerdict{Status: db.VerificationFalsePositive, Note: "Not reported: public data"}
	if _, err := s.m.pg.SaveFindingReport(t.Context(), f.NodeID, closed.Note, &version, closed); err != nil {
		t.Fatal(err)
	}
	if ids(-time.Hour, -time.Minute) != 0 {
		t.Fatal("a rejected finding is due again")
	}
	if err := s.m.pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, "retest"); err != nil {
		t.Fatal(err)
	}
	if ids(-time.Hour, -time.Minute) != 1 {
		t.Fatal("a rejected finding a retest proved gets no report")
	}
	var tries reportTries
	at := now
	for _, wait := range []time.Duration{reportRetryAfter, 2 * reportRetryAfter, 4 * reportRetryAfter} {
		if !tries.due(1, reportInput{}, at) || tries.due(1, reportInput{}, at.Add(wait-time.Second)) {
			t.Fatalf("wrong wait %s", wait)
		}
		at = at.Add(wait)
	}
}

// A report saved without its verdict looks finished: nothing would judge the
// finding again. Both are stored, or none.
func TestReportAndVerdictAreOneStep(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	if _, err := s.m.pg.SaveFindingReport(t.Context(), f.NodeID, "text", nil, &db.FindingVerdict{Status: "nonsense"}); err == nil {
		t.Fatal("an unknown verdict was stored")
	}
	stale := int64(99)
	if _, err := s.m.pg.SaveFindingReport(t.Context(), f.NodeID, "text", &stale, &db.FindingVerdict{Status: db.VerificationVerified, PoE: 3}); err == nil {
		t.Fatal("a report for other evidence was stored")
	}
	got, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || got.Report != "" || got.VerificationStatus == db.VerificationVerified {
		t.Fatalf("half a report is stored: %+v %v", got, err)
	}
	if _, err := s.m.pg.SaveFindingReport(t.Context(), f.NodeID, "text", nil, &db.FindingVerdict{Status: db.VerificationVerified, PoE: 3, Note: "n"}); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.m.pg.GetFinding(f.FindingID); got.Report != "text" || got.VerificationStatus != db.VerificationVerified || got.PoELevel != 3 || got.VerificationNote != "n" {
		t.Fatalf("%+v", got)
	}
}

func TestBountyReporterPromptIsUsed(t *testing.T) {
	s, _, _ := verificationFixture(t, "")
	if a, _ := s.m.pg.GetAgentByKey("reporter"); a == nil {
		s.seedOrchestrationTools()
	}
	a, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || a == nil {
		t.Skipf("no report writer in this database: %v", err)
	}
	set := func(text string) {
		t.Helper()
		if _, err := s.m.pg.SavePrompt(a.ID, text, "test", "test"); err != nil {
			t.Fatal(err)
		}
	}
	set(agent.ReporterDefaultPrompt)
	t.Cleanup(func() { set(agent.ReporterDefaultPrompt) })
	s.useBountyReporter()
	if cur, _ := s.m.pg.CurrentPrompt(a.ID); cur != agent.ReporterDefaultPrompt {
		t.Fatal("upstream mode changed the prompt")
	}
	s.autoar = testAutoARMode("")
	s.useBountyReporter()
	if cur, _ := s.m.pg.CurrentPrompt(a.ID); cur != agent.BountyReporterPrompt {
		t.Fatal("AutoAR mode kept the upstream prompt")
	}
	set("edited by a person")
	s.useBountyReporter()
	if cur, _ := s.m.pg.CurrentPrompt(a.ID); cur != "edited by a person" {
		t.Fatal("an edited prompt was replaced")
	}
}

// Two report writers that run at once must not close two findings as duplicates
// of each other: the bug would be gone.
func TestBountyReportDuplicateKeepsOne(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	var node, id int64
	if err := s.m.pg.QueryRow(`INSERT INTO exploration_nodes (exploration_id,kind,payload,state,origin) SELECT exploration_id,kind,payload,state,origin FROM exploration_nodes WHERE id=$1 RETURNING id`, f.NodeID).Scan(&node); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.QueryRow(`INSERT INTO findings (task_id,node_id,vulnclass,name,severity,summary) SELECT task_id,$2,vulnclass,'the same bug again',severity,summary FROM findings WHERE id=$1 RETURNING id`, f.FindingID, node).Scan(&id); err != nil {
		t.Fatal(err)
	}
	call := func(node int64, of any) (string, bool) {
		t.Helper()
		args := map[string]any{"finding_id": node, "report": "", "verdict": verdictDuplicate, "verdict_reason": "the same missing owner check on the same route", "duplicate_of": of, "compared": "same"}
		raw, _ := json.Marshal(args)
		res, err := s.toolUpdateFindingReport().Call(findingTaskContext(t, s, node), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	for _, c := range []struct {
		node int64
		of   any
		want string
	}{{node, nil, "duplicate_of is required"}, {node, id, "itself"}, {node, int64(1 << 40), "no finding"}, {f.NodeID, id, "keep this one"}} {
		if out, bad := call(c.node, c.of); !bad || !strings.Contains(out, c.want) {
			t.Fatalf("duplicate of %v: want %q, got %s", c.of, c.want, out)
		}
	}
	if out, bad := call(node, f.FindingID); bad {
		t.Fatal(out)
	}
	if status, _, note, _ := storedVerification(t, s, id); status != db.VerificationFalsePositive || !strings.HasPrefix(note, fmt.Sprintf("Duplicate: of finding %d. ", f.FindingID)) {
		t.Fatalf("%s %q", status, note)
	}
	// Nor in a ring when neither has traffic: the kept one stays.
	if _, err := s.m.pg.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	if out, bad := call(f.NodeID, id); !bad || !strings.Contains(out, "is closed itself") {
		t.Fatalf("both findings were closed: %s", out)
	}
}

// secondFinding is another finding of the same task with proof of its own.
func secondFinding(t *testing.T, s *Server, first *db.RecordedFinding, traffic string) *db.RecordedFinding {
	t.Helper()
	a, err := s.m.pg.GetFinding(first.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	task := s.m.ResolveTask(fmt.Sprint(*a.TaskID))
	seedServerEvidenceFlow(t, s, traffic, []byte(verificationBody))
	f, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: *a.TaskID, ExplorationID: task.ExpID, Worker: "test", VulnClass: "bac", Name: "again", Summary: "the same bug", Severity: "low"},
		[]db.TrafficRef{{TrafficID: traffic, Role: "proof"}})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// Of two findings about one bug the one that proves more is reported, also when
// the other one had its report first.
func TestBountyReportKeepsTheStrongerFinding(t *testing.T) {
	s, weak, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	strong, third := secondFinding(t, s, weak, "b"), secondFinding(t, s, weak, "c")
	call := func(f *db.RecordedFinding, args map[string]any) (string, bool) {
		t.Helper()
		args["finding_id"] = f.NodeID
		raw, _ := json.Marshal(args)
		res, err := s.toolUpdateFindingReport().Call(findingTaskContext(t, s, f.NodeID), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	submit := func(vector string, replaces int64) map[string]any {
		return map[string]any{"verdict": verdictSubmit, "title": bountyInput().Title, "report": strings.ReplaceAll(goodBountyReport, "GET /a ", "GET / "), "cvss_vector": vector,
			"replaces": replaces, "poe_level": 3, "evidence_quotes": []string{"user admin: x7"}}
	}
	duplicate := func(of int64, compared, vector string) map[string]any {
		return map[string]any{"verdict": verdictDuplicate, "verdict_reason": "the same missing role check on the route", "duplicate_of": of, "compared": compared, "cvss_vector": vector, "report": ""}
	}
	const low, high = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
	must := func(want string, wantBad bool) func(string, bool) {
		return func(out string, bad bool) {
			t.Helper()
			if bad != wantBad || !strings.Contains(out, want) {
				t.Fatalf("want %q (refused %v), got %s", want, wantBad, out)
			}
		}
	}
	must("verification: verified", false)(call(weak, submit(low, 0)))
	must("is closed as duplicate", false)(call(third, duplicate(weak.FindingID, "same", low)))
	must("compared is required", true)(call(strong, duplicate(weak.FindingID, "", "")))
	must("proves more than finding", true)(call(strong, duplicate(weak.FindingID, "stronger", "")))
	must("proves more than finding", true)(call(strong, duplicate(weak.FindingID, "same", high)))
	must("no finding", true)(call(strong, submit(high, 1<<40)))
	must("is closed as a duplicate of this one", false)(call(strong, submit(high, weak.FindingID)))

	want := fmt.Sprintf("Duplicate: of finding %d. ", strong.FindingID)
	for _, f := range []*db.RecordedFinding{weak, third} {
		if status, _, note, report := storedVerification(t, s, f.FindingID); status != db.VerificationFalsePositive || !strings.HasPrefix(note, want) || report != note {
			t.Fatalf("finding %d: %s %q %q", f.FindingID, status, note, report)
		}
	}
	if got, _ := s.m.pg.GetFinding(strong.FindingID); got.VerificationStatus != db.VerificationVerified || got.Severity != "high" {
		t.Fatalf("%+v", got)
	}
	// The writer of the other one cannot take it back.
	must("is closed as a duplicate of finding", true)(call(weak, submit(low, 0)))
	must("is reported with CVSS 8.1", true)(call(weak, submit(low, strong.FindingID)))
	must("is reported with CVSS 8.1", true)(call(weak, submit(high, strong.FindingID)))

	// What a person confirmed stays, beside the stronger one.
	if _, err := s.m.pg.SetFindingStatus(strong.FindingID, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	other := secondFinding(t, s, weak, "d")
	out, bad := call(other, submit(high, strong.FindingID))
	if got, _ := s.m.pg.GetFinding(strong.FindingID); bad || strings.Contains(out, "is closed as") || got.VerificationStatus != db.VerificationVerified {
		t.Fatalf("%s\n%+v", out, got)
	}
}

// The planner is told what a lead still needs, once.
func TestLeadAsksThePlannerForItsProof(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	for range 2 {
		in := bountyArgs(verdictLead, bountyInput().Title, "## Summary\nSeen once.\n", `,"verdict_reason":"Another request set the role too. Put it back and send this one alone."`)
		if res, err := s.toolUpdateFindingReport().Call(findingTaskContext(t, s, f.NodeID), json.RawMessage(fmt.Sprintf(`{"finding_id":%d%s}`, f.NodeID, in)), nil); err != nil || res.IsError {
			t.Fatal(err, res.Flatten())
		}
	}
	a, _ := s.m.pg.GetFinding(f.FindingID)
	hints, err := s.m.ResolveTask(fmt.Sprint(*a.TaskID)).Store.ListByKind(db.KindHint, 0)
	if err != nil || len(hints) != 1 || !strings.Contains(string(hints[0].Payload), "send this one alone") {
		t.Fatalf("%d hints, %v", len(hints), err)
	}
}

// A worker's finding is not swallowed by one that proves less or is not proven.
func TestCoversFinding(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	a, _ := s.m.pg.GetFinding(f.FindingID)
	store := s.m.ResolveTask(fmt.Sprint(*a.TaskID)).Store
	check := func(severity string, want bool) {
		t.Helper()
		if got := store.CoversFinding(f.FindingID, severity); got != want {
			t.Errorf("%s: %v", severity, got)
		}
	}
	check("low", true)
	check("High", false)
	if _, err := s.m.pg.SaveFindingReport(t.Context(), f.NodeID, "text", nil, &db.FindingVerdict{Status: db.VerificationUnverified, Note: leadNotePrefix + "x"}); err != nil {
		t.Fatal(err)
	}
	check("low", false)
	if _, err := s.m.pg.SaveFindingReport(t.Context(), f.NodeID, "text", nil, &db.FindingVerdict{Status: db.VerificationVerified, PoE: 3}); err != nil {
		t.Fatal(err)
	}
	check("low", true)
}
