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
	var tries reportTries
	at := now
	for _, wait := range []time.Duration{reportRetryAfter, 2 * reportRetryAfter, 4 * reportRetryAfter} {
		if !tries.due(1, at) || tries.due(1, at.Add(wait-time.Second)) {
			t.Fatalf("wrong wait %s", wait)
		}
		at = at.Add(wait)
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
