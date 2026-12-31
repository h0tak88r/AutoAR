package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

const (
	testAliceToken = "tok-alice-5f0c9d2b7e"
	testBobPass    = "Bob's pass&word 9"
)

func testJWT(claims string) string {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	return enc(`{"alg":"HS256","typ":"JWT"}`) + "." + enc(claims) + "." + enc("a signature of some bytes")
}

// writeupFinding is a proven hunt finding with its captured requests and two test accounts.
func writeupFinding(t *testing.T) (*fakeEngine, int64) {
	t.Helper()
	huntTestDB(t)
	e := newFakeEngine(t)
	huntCatchNotifications(t)
	for _, a := range []db.TargetTestAccount{
		{Host: "app.acme.example", Program: "acme", Platform: "h1", Role: "attacker", Login: "alice@example.com", Secret: "alice-pass-1", LoginURL: "https://app.acme.example/login", Note: "account id acc_alice0001, API token " + testAliceToken},
		{Host: "app.acme.example", Program: "acme", Platform: "h1", Role: "victim", Login: "bob@example.com", Secret: testBobPass, Note: "account id acc_bob000002"},
		{Host: "other.example", Program: "beta", Role: "user", Login: "carol@example.com", Secret: "carol-pass-1"},
	} {
		if _, _, err := db.SaveTargetTestAccount(a); err != nil {
			t.Fatal(err)
		}
	}
	h1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/hackers/hacktivity" && r.URL.Query().Get("queryString") == `disclosed:true AND team_handle:"acme"`:
			_, _ = w.Write([]byte(`{"data":[{"id":55,"attributes":{"title":"Invoice titles can be changed by other users","substate":"resolved","url":"https://hackerone.com/reports/55"},"relationships":{"program":{"data":{"attributes":{"handle":"acme"}}}}}]}`))
		case r.URL.Path == "/v1/hackers/reports/55":
			_, _ = w.Write([]byte(`{"data":{"id":"55","attributes":{"vulnerability_information":"The title of an invoice can be changed by anybody."}}}`))
		default:
			http.Error(w, "no", http.StatusNotFound)
		}
	}))
	oldBase, oldAccounts := submissionsH1Base, submissionsAccounts
	submissionsH1Base = h1.URL
	submissionsAccounts = func(p string) []accounts.Account {
		return map[string][]accounts.Account{"h1": {{Username: "u", Token: "t"}}}[p]
	}
	t.Cleanup(func() {
		h1.Close()
		submissionsH1Base, submissionsAccounts = oldBase, oldAccounts
		h1DisclosedMu.Lock()
		h1DisclosedCache = map[string]h1DisclosedEntry{}
		h1DisclosedMu.Unlock()
	})
	e.reports, e.bodies = true, map[string]string{}
	bob := testJWT(`{"sub":"acc_bob000002","exp":1766500000}`)
	var bindings []any
	add := func(id, role, note, method, path, reqHead, reqBody string, status int, respHead, respBody string) {
		b := map[string]any{"id": id, "role": role, "note": note, "position": len(bindings), "snapshot": map[string]any{"source_traffic_id": "1797000000-" + id, "captured_at": time.Date(2026, 12, 1, 10, 0, len(bindings), 0, time.UTC).Unix(),
			"url": "https://app.acme.example" + path, "method": method, "status": status, "req_head": method + " " + path + " HTTP/1.1\r\nHost: app.acme.example\r\n" + reqHead, "resp_head": respHead}}
		bindings = append(bindings, b)
		e.bodies[id+"/request"], e.bodies[id+"/response"] = reqBody, respBody
		part := func(s string) map[string]any {
			n := min(len(s), 8192)
			return map[string]any{"content": s[:n], "total": len(s), "next_offset": n, "truncated": n < len(s)}
		}
		e.traffic["1/"+id] = map[string]any{"binding": b, "request": part(reqBody), "response": part(respBody)}
	}
	add("4", "supporting", "Bob creates the invoice", "POST", "/v1/invoices", "Authorization: Bearer "+bob+"\r\nContent-Type: application/json", `{"title":"first"}`, 201,
		"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nX-Request-Id: req-setup-1", `{"id":"inv_7","owner":"acc_bob000002"}`)
	add("5", "proof", "Alice changes Bob's invoice", "PUT", "/v1/invoices/inv_7", "X-Api-Key: "+testAliceToken+"\r\nContent-Type: application/json", `{"title":"changed"}`, 200,
		"HTTP/1.1 200 OK\r\nSet-Cookie: sid=cookie-value-123; Path=/; HttpOnly", `{"id":"inv_7","title":"changed","pad":"`+strings.Repeat("x", 40000)+`"}`)
	add("6", "verification", "Bob reads the changed title", "GET", "/v1/invoices/inv_7", "Authorization: Bearer "+bob, "", 200, "HTTP/1.1 200 OK", `{"id":"inv_7","title":"changed","note":"was `+testAliceToken+`"}`)
	add("7", "supporting", "Control: without a session the request is refused", "PUT", "/v1/invoices/inv_7", "Content-Type: application/json", `{"title":"no"}`, 401, "HTTP/1.1 401 Unauthorized", `{"error":"sign in"}`)
	e.traffic["1"] = map[string]any{"version": 3, "bindings": bindings}
	e.tasks = append(e.tasks, map[string]any{"id": "3"})
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 3, Platform: "h1", Handle: "acme", StartedBy: "u-admin", StartedRole: "admin"}); err != nil {
		t.Fatal(err)
	}
	e.findings = []map[string]any{huntTestFinding(1, "verification_status", "verified", "traffic_count", 4, "severity", "low", "task_id", "3", "report_hash", "h1",
		"name", "Missing authorization on API", "report", "## Overview\nAny user changes invoices of others (evidence 5).\n\n## Evidence\n| ID | Observation |\n|---|---|\n| 5 | Alice changes the title |\n\nSee /app/data/tasks/3/i537/run.py, intent 417, step 11161.\n\n## Remediation\nCheck the owner of the invoice.")}
	huntSync(t)
	list := huntAllFindings(t)
	if len(list) != 1 {
		t.Fatalf("findings = %+v", list)
	}
	return e, list[0].ID
}

// writeupAI answers like the two roles of the AI; verdicts are the triage's, one after the other.
func writeupAI(t *testing.T, triage ...string) *[]string {
	t.Helper()
	old, seen := writeupBrain, &[]string{}
	t.Cleanup(func() { writeupBrain = old })
	writeupBrain = func(_ context.Context, system, user string) (string, error) {
		*seen = append(*seen, system+"\n"+user)
		if strings.Contains(system, "Skill: report-writing") {
			raw, _ := json.Marshal(map[string]any{
				"title": "Broken object-level authorization in PUT /v1/invoices/{id} allows any signed-in user to change another customer's invoice",
				"class": "idor", "cwe": "CWE-639", "severity": "medium", "severity_reason": "The change crosses the account boundary and needs one free account.",
				"cvss40": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N", "cvss31": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
				"affected": []string{"https://app.acme.example/v1/invoices/{id}"}, "description": "PUT /v1/invoices/{id} does not compare the owner of the invoice with the caller.",
				"impact": "Alice changed the title of invoice inv_7, which belongs to Bob.", "not_shown": "Deleting an invoice was not tried.",
				"setup": "Bob created invoice inv_7 with {{request-1}}.", "left": []map[string]string{{"what": "Invoice", "id": "inv_7", "cleanup": "Delete it as Bob."}},
				"steps": []string{"Sign in as Alice.", "Send {{request-2}}.", "Read the invoice as Bob with {{request-3}}."}, "recommendation": "Check the owner before the update.", "why_changed": "One free account is needed."})
			return string(raw), nil
		}
		answer := `{"verdict":"READY TO SUBMIT","good":["The owner's read-back is there."]}`
		if len(triage) > 0 {
			answer, triage = triage[0], triage[1:]
		}
		return answer, nil
	}
	return seen
}

func nextWriteup(t *testing.T, id int64, ask string) *db.FindingWriteup {
	t.Helper()
	w, err := db.NextFindingWriteup()
	if err != nil || w == nil || w.FindingID != id || w.Ask != ask {
		t.Fatalf("queue = %+v %v, want %s", w, err, ask)
	}
	runFindingWriteup(w)
	if w, err = db.GetFindingWriteup(id); err != nil || w.State != "" || w.Error != "" {
		t.Fatalf("after %s: %+v %v", ask, w, err)
	}
	return w
}

func writeupGet(t *testing.T, role string, id int64) (f db.Finding, w writeupView) {
	t.Helper()
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", role) })
	r.GET("/f/:id", apiGetFinding)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/f/%d", id), nil))
	var out struct {
		Finding struct {
			db.Finding
			Writeup writeupView `json:"writeup"`
		} `json:"finding"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return out.Finding.Finding, out.Finding.Writeup
}

func TestProvenHuntFindingGetsAReportReadyToSubmit(t *testing.T) {
	e, id := writeupFinding(t)
	seen := writeupAI(t, `{"verdict":"NEEDS FIXES","major":[{"issue":"The control is not named in the steps.","fix":"Name it.","by":"report"},{"issue":"Tokens are visible, redact them.","fix":"Redact","by":"report"}]}`)
	w := nextWriteup(t, id, db.WriteupWrite)
	if !w.ByAdmin || !w.Ready || w.Verdict != writeup.Ready {
		t.Fatalf("admin %v, %s: %s", w.ByAdmin, w.Verdict, writeupMissing(id))
	}
	// Switched on after the report was queued, it still leaves the Claude plan alone; one the
	// admin asks for may use it.
	if !w.ForHunt || claudeMayWrite(&db.FindingWriteup{ByAdmin: false}) {
		t.Fatalf("for a hunt %v", w.ForHunt)
	}
	t.Setenv(huntllm.AgentModelsEnv, "planner=claudecode:claude-opus-5-6") // that is for the planner
	for _, on := range []string{"on", ""} {
		t.Setenv(huntllm.CommandCodeEnv, on)
		if claudeMayWrite(w) != (on == "") {
			t.Fatalf("Command Code %q: Claude may write: %v", on, on != "")
		}
	}
	if len(*seen) != 4 { // written, checked, corrected, checked again
		t.Fatalf("%d questions", len(*seen))
	}
	if q := (*seen)[1]; !strings.Contains(q, "Invoice titles can be changed by other users") || !strings.Contains(q, "can be changed by anybody") {
		t.Error("the triage did not see the disclosed report")
	}
	bob := testJWT(`{"sub":"acc_bob000002","exp":1766500000}`)
	for _, q := range *seen {
		for _, secret := range []string{testAliceToken, testBobPass, bob, "cookie-value-123", "alice-pass-1"} {
			if strings.Contains(q, secret) {
				t.Fatalf("the AI saw %q", secret)
			}
		}
	}

	f, view := writeupGet(t, "admin", id)
	if f.ReportState != "ready" || f.BugStatus != "confirmed" || !view.Ready || !view.Checked || view.Own || f.Severity != "medium" || f.CVSS != 6.5 || !strings.HasPrefix(f.Title, "Broken object-level") {
		t.Fatalf("finding = %s %s %s %v %q, %+v", f.ReportState, f.BugStatus, f.Severity, f.CVSS, f.Title, view)
	}
	for _, want := range []string{
		"# Broken object-level authorization in PUT /v1/invoices/{id} allows", "### Preconditions & testing accounts", "alice@example.com", "alice-pass-1", testBobPass, "X-Api-Key: " + testAliceToken,
		"Authorization: Bearer " + bob, "Set-Cookie: sid=cookie-value-123; Path=/; HttpOnly", "X-Request-Id: req-setup-1", "HTTP/1.1 401 Unauthorized", "### Captured evidence", "bytes total)", "inv_7", "was " + testAliceToken} {
		if !strings.Contains(f.ReportMD, want) {
			t.Errorf("the report has no %q", want)
		}
	}
	for _, internal := range []string{"evidence 5", "1797000000", "intent 417", "/app/data", "Open in AutoAR", "{{", "carol"} {
		if strings.Contains(f.ReportMD, internal) {
			t.Errorf("the report has %q", internal)
		}
	}
	if !strings.Contains(f.Notes, "Duplicate check ") || !strings.Contains(f.Notes, "Open in AutoAR Hunt") {
		t.Errorf("notes = %q", f.Notes)
	}
	if member, view := writeupGet(t, "user", id); view.Secrets || member.ReportMD != f.ReportMD {
		t.Error("a member reads another report")
	}
	if stored, err := db.GetFinding(id); err != nil || !strings.Contains(stored.ReportMD, "{{secret-") || strings.Contains(stored.ReportMD, testBobPass) {
		t.Errorf("the report is stored with its passwords: %v", err)
	}
	if t.Failed() {
		t.Log(f.ReportMD[:min(len(f.ReportMD), 6000)])
	}

	// The hunt says it again: the report stays, and nothing is left to do.
	stored, _ := db.GetFinding(id)
	e.findings[0]["status"] = "confirmed"
	huntSync(t)
	if again, _ := db.GetFinding(id); again.ReportMD != stored.ReportMD || again.Title != stored.Title || again.Severity != stored.Severity || again.Notes != stored.Notes {
		t.Fatalf("the sync changed the finding:\n%+v", again)
	}
	if w, _ := db.NextFindingWriteup(); w != nil {
		t.Fatalf("queued again: %+v", w)
	}
	// Its own report changed: written again, from the new facts.
	e.findings[0]["report_hash"], e.findings[0]["report"] = "h2", "## Overview\nAny user changes and deletes invoices of others."
	huntSync(t)
	nextWriteup(t, id, db.WriteupWrite)
	if q := (*seen)[4]; !strings.Contains(q, "changes and deletes invoices") {
		t.Error("the new facts did not reach the writer")
	}
}

func TestEditedReportIsCheckedAndNotOverwritten(t *testing.T) {
	e, id := writeupFinding(t)
	writeupAI(t)
	nextWriteup(t, id, db.WriteupWrite)
	f, _ := writeupGet(t, "admin", id)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", "admin") })
	r.PATCH("/f/:id", apiUpdateFinding)
	mine := strings.Replace(f.ReportMD, "does not compare the owner", "never compares the owner", 1)
	body, _ := json.Marshal(map[string]string{"report_md": mine})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/f/%d", id), bytes.NewReader(body)))
	if rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	stored, _ := db.GetFinding(id)
	if strings.Contains(stored.ReportMD, testAliceToken) || strings.Contains(stored.ReportMD, testBobPass) || !strings.Contains(stored.ReportMD, "never compares") || stored.ReportState != "none" {
		t.Fatalf("stored: state %s", stored.ReportState)
	}
	if res := mcpCallTool("set_finding_label", map[string]any{"id": float64(id), "label": "reportable"}); res["isError"] != true {
		t.Fatal("reportable although the new text was not checked")
	}
	if w := nextWriteup(t, id, db.WriteupCheck); !w.Ready {
		t.Fatalf("%s: %s", w.Verdict, writeupMissing(id))
	}
	f, view := writeupGet(t, "admin", id)
	if f.ReportMD != mine || !view.Own || f.ReportState != "ready" {
		t.Fatalf("after the check: own %v, state %s", view.Own, f.ReportState)
	}
	mcpOK(t, mcpCallTool("set_finding_label", map[string]any{"id": float64(id), "label": "reportable"}))
	e.findings[0]["report_hash"] = "h9"
	huntSync(t)
	if again, _ := db.GetFinding(id); again.ReportMD != stored.ReportMD {
		t.Fatal("the hunt overwrote a person's report")
	}
}

func TestUnprovenFindingGetsACleanDraftWithoutAnAI(t *testing.T) {
	e, id := writeupFinding(t)
	nextQueued, _ := db.NextFindingWriteup()
	_ = db.FinishFindingWriteup(nextQueued.FindingID, "")
	e.findings[0]["verification_status"] = "unverified"
	if err := askWriteup(id, db.WriteupDraft, false); err != nil {
		t.Fatal(err)
	}
	seen := writeupAI(t)
	w := nextWriteup(t, id, db.WriteupDraft)
	f, view := writeupGet(t, "admin", id)
	if len(*seen) != 0 || w.Ready || view.Checked || f.ReportState != "none" {
		t.Fatalf("draft: %d questions, %+v", len(*seen), view)
	}
	for _, want := range []string{"### Captured evidence", testAliceToken, testBobPass, "Any user changes invoices of others", "Check the owner of the invoice."} {
		if !strings.Contains(f.ReportMD, want) {
			t.Errorf("the draft has no %q", want)
		}
	}
	if bad := writeup.InternalRefs(f.ReportMD); len(bad) != 0 {
		t.Errorf("internal: %q", bad)
	}
	if f.Title != "Missing authorization on API" {
		t.Errorf("title = %q", f.Title)
	}
}

func TestReportOfADuplicateIsNotReady(t *testing.T) {
	_, id := writeupFinding(t)
	if err := db.CreateFinding(&db.Finding{Title: "IDOR in PUT /v1/invoices/{id}/title changes invoices of others", Host: "app.acme.example", Platform: "h1", Program: "acme", Module: "platform-report",
		Status: "dup", ReportRef: "https://hackerone.com/reports/1000001", MatchedAt: "https://app.acme.example/v1/invoices/9/title"}); err != nil {
		t.Fatal(err)
	}
	writeupAI(t, `{"verdict":"DO NOT SUBMIT","critical":[{"issue":"Same root cause as report 1.","by":"operator"}],"same_as":1,"same_why":"Both update an invoice without the owner check."}`)
	w := nextWriteup(t, id, db.WriteupWrite)
	f, view := writeupGet(t, "admin", id)
	if w.Ready || w.Verdict != writeup.DoNot || view.Dedup.Same == nil || !strings.Contains(f.Notes, "https://hackerone.com/reports/1000001") || !strings.Contains(f.Notes, "same root cause") {
		t.Fatalf("writeup %s, %+v, notes %q", w.Verdict, view.Dedup, f.Notes)
	}
	if missing := writeupMissing(id); !strings.Contains(missing, "root cause") {
		t.Errorf("missing = %q", missing)
	}
}

func TestReportFromAScanOrAnAgent(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t)
	out := mcpOK(t, mcpCallTool("create_finding", map[string]any{"title": "Admin API answers anyone", "host": "app.acme.example", "program": "acme", "platform": "h1", "severity": "medium",
		"matched_at": "https://app.acme.example/admin/users", "notes": "Any visitor reads the list of users.",
		"request": "GET /admin/users HTTP/1.1\r\nHost: app.acme.example\r\n\r\n", "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[{\"id\":1}]"}))
	var id int64
	if _, err := fmt.Sscanf(out, "created finding #%d", &id); err != nil {
		t.Fatal(err)
	}
	nextWriteup(t, id, db.WriteupDraft)
	f, _ := writeupGet(t, "admin", id)
	for _, want := range []string{"No authentication required", "GET /admin/users HTTP/1.1", "HTTP/1.1 200 OK", `[{"id":1}]`, "Any visitor reads the list of users."} {
		if !strings.Contains(f.ReportMD, want) {
			t.Errorf("the draft has no %q", want)
		}
	}
	if t.Failed() {
		t.Log(f.ReportMD)
	}
}

func TestWriteupSecrets(t *testing.T) {
	s := newWriteupSecrets([]string{"kept-from-before"}, []*db.TargetTestAccount{{Secret: `p"a ss/1`}})
	jwt := testJWT(`{"exp":1766500000}`)
	for _, text := range []string{
		"GET / HTTP/1.1\nHost: a.example\nAuthorization: Bearer abcdefghijkl\nCookie: a=1; b=2\nX-Trace: 5",
		"HTTP/1.1 200 OK\nSet-Cookie: sid=abc12345; Path=/\nDate: Wed, 23 Dec 2026 01:00:00 GMT",
		`{"password":"p\"a ss/1","token":"t9k2m4x7p1q8","ok":true,"token_count":3,"token":null}`,
		"user=1&password=p%22a+ss%2F1&x=" + jwt, "kept-from-before", "curl -H 'Authorization: Bearer " + "abcdefghijkl' https://a.example",
	} {
		hidden := s.hide(text)
		if s.vault.Fill(hidden) != text {
			t.Errorf("%q came back as %q", text, s.vault.Fill(hidden))
		}
		if hidden == text || strings.Contains(hidden, "abcdefghijkl") || strings.Contains(hidden, jwt) || strings.Contains(hidden, "a ss/1") || strings.Contains(hidden, "t9k2m4x7p1q8") {
			t.Errorf("not hidden: %q", hidden)
		}
		if again := s.hide(hidden); again != hidden {
			t.Errorf("hidden twice: %q", again)
		}
	}
	if s.vault.Values[0] != "kept-from-before" {
		t.Errorf("the numbers changed: %q", s.vault.Values)
	}
}
