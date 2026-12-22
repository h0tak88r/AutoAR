package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func TestCompareReplay(t *testing.T) {
	quotes := []string{`"email": "b@acme.test"`, `"phone": "1"`}
	for name, c := range map[string]struct {
		status        int
		location      string
		body          string
		problem, note string
	}{
		"same":            {200, "", `{"email":  "b@acme.test", "time": 9}`, "", "the same answer, HTTP 200"},
		"fixed":           {403, "", `{"error":"forbidden"}`, "now it is HTTP 403", ""},
		"other body":      {200, "", `{"error":"no such user"}`, "no longer shows the bug", ""},
		"gone":            {404, "", "", "now it is HTTP 404", ""},
		"session ended":   {401, "", "", "", "session has ended"},
		"sent to login":   {302, "https://acme.test/login?next=/a", "", "", "session has ended"},
		"other redirect":  {302, "https://acme.test/home", "", "now it is HTTP 302", ""},
		"target down":     {503, "", "", "", "HTTP 503"},
		"limited":         {429, "", "", "", "HTTP 429"},
		"token is hidden": {403, "", "token SECRETVALUE", "body: token <TOKEN>", ""},
	} {
		res := traffic.ReplayResult{Status: c.status, Headers: []traffic.ReplayHeader{{Name: "Location", Value: c.location}}}
		got := compareReplay(200, res, c.body, quotes, []string{"SECRETVALUE"})
		if !strings.Contains(got.problem, c.problem) || !strings.Contains(got.note, c.note) || (c.problem == "") != (got.problem == "") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestFixReportExchange(t *testing.T) {
	bound := []db.FindingTrafficBinding{{Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{URL: "https://shop.acme.test:8443/a"}}}
	got := fixReportExchange("Host: <X> stays in text\n```http\nGET /a HTTP/1.1\nHost: <SHOP_HOST>\n```\n```http\nHTTP 200\n\nHTTP 200 is text\n```", bound)
	want := "Host: <X> stays in text\n```http\nGET /a HTTP/1.1\nHost: shop.acme.test:8443\n```\n```http\nHTTP/1.1 200 OK\n\nHTTP 200 is text\n```"
	if got != want {
		t.Fatalf("got\n%s", got)
	}
}

// The report shows the request as it was sent.
func TestFixReportRequestTarget(t *testing.T) {
	bound := []db.FindingTrafficBinding{{Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{Method: "GET", URL: "https://a.test/w?name=%3Cscript%3Ea(1)%3C/script%3E"}}}
	in := "```http\nGET /w?name=<script>a(1)%3C%2Fscript%3E HTTP/1.1\n```\n```http\nGET /w?name=other HTTP/1.1\n```"
	want := "```http\nGET /w?name=%3Cscript%3Ea(1)%3C/script%3E HTTP/1.1\nHost: a.test\n```\n```http\nGET /w?name=other HTTP/1.1\n```"
	if got := fixReportExchange(strings.Replace(in, "HTTP/1.1\n", "HTTP/1.1\nHost: <HOST>\n", 1), bound); got != want {
		t.Fatalf("got\n%s", got)
	}
}

// The first message of the report writer holds all it needs, without a session.
func TestReportMaterial(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence='GET https://shop.acme.test/a as user 101' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	msg := fmt.Sprintf(`%s {"finding_id":"%d","finding_node_id":"%d","summary":"\"finding_id\":\"99\""}`, reporterToolCallMessage, f.FindingID, f.NodeID)
	if got := s.reportFindings("worker", msg); got != nil {
		t.Error("another agent gets the material")
	}
	ids := s.reportFindings("reporter", msg)
	if len(ids) != 1 || ids[0] != f.FindingID {
		t.Fatalf("the run is about %v", ids)
	}
	msg = s.addReportMaterial(t.Context(), ids, msg)
	for _, want := range []string{fmt.Sprintf("FINDING finding_id %d, evidence_version ", f.FindingID),
		"as user 101", "--- proof, binding_id ", "admin:\tx7", "OTHER FINDINGS OF THIS TASK\nnone"} {
		if !strings.Contains(msg, want) {
			t.Errorf("%q is missing in:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "get_finding_traffic") || strings.Contains(msg, "finding_node_id") {
		t.Error("the message still asks for the calls the material replaces")
	}
	// get_finding_traffic answers with the same after new traffic was bound.
	res, err := s.toolGetFindingTraffic().Call(findingTaskContext(t, s, f.NodeID), json.RawMessage(fmt.Sprintf(`{"finding_id":"%d"}`, f.FindingID)), &actool.ToolContext{})
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "--- proof, binding_id ") {
		t.Fatalf("%v %s", err, res.Flatten())
	}
}

// Without a bound proof the material shows the captured exchanges the worker names.
func TestReportMaterialCandidates(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	s.autoar = testAutoARMode("")
	meta, err := s.m.Traffic().Meta("a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence=$2 WHERE id=$1`, f.FindingID, "curl '"+meta.URL+"' shows it."); err != nil {
		t.Fatal(err)
	}
	fnd, _ := s.m.pg.GetFinding(f.FindingID)
	text, _, err := s.reportMaterial(t.Context(), fnd)
	if err != nil || !strings.Contains(text, "--- traffic_id a\n") || !strings.Contains(text, "admin:\tx7") {
		t.Fatalf("%v\n%s", err, text)
	}
}

// A busy route has many exchanges. The one the worker quotes is shown with those of
// the other accounts, however old it is, and repetitions are not.
func TestReportMaterialShowsTheQuotedRequest(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	s.autoar = testAutoARMode("")
	const route = "https://desk.acme.test/api/orgs/a/invitations"
	record := func(method, url, session, body string, status int, answer string) {
		t.Helper()
		if err := s.m.Traffic().RecordExternal(traffic.ExternalExchange{Method: method, URL: url, RequestBody: body, Status: status, ResponseBody: answer,
			RequestHeaders:  map[string]string{"Cookie": "sid=" + session, "User-Agent": "curl/8", "Accept": "*/*"},
			ResponseHeaders: map[string]string{"Content-Type": "application/json", "X-Frame-Options": "DENY", "Content-Security-Policy": "default-src 'self'"}}); err != nil {
			t.Fatal(err)
		}
	}
	invitation := func(by, second string) string {
		return `{"id": 5, "role": "admin", "invited_by": "` + by + `", "created_at": "2026-12-22T04:48:` + second + `Z"}`
	}
	record("POST", route, "SESSIONMEMBER", `{"role":"guest"}`, 201, `{"id": 5, "role": "guest", "invited_by": "Mia Castell"}`)
	record("POST", route, "SESSIONMEMBER", `{"role":"admin"}`, 201, invitation("Mia Castell", "58"))
	record("DELETE", route+"/5", "SESSIONADMIN", "", 204, "")
	record("POST", route, "SESSIONADMIN", `{"role":"owner"}`, 403, `{"error": "Only an owner can invite another owner."}`)
	for i := 10; i < 40; i++ {
		record("POST", route, "SESSIONADMIN", `{"role":"admin"}`, 201, invitation("Adam Reyes", fmt.Sprint(i)))
		record("GET", route, "SESSIONADMIN", "", 200, `{"invitations": [`+invitation("Adam Reyes", fmt.Sprint(i))+`]}`)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence=$2 WHERE id=$1`, f.FindingID, "Request (mia, member): POST /api/orgs/a/invitations body {\"role\":\"admin\"}\nResponse: HTTP/1.1 201 Created\n"+
		invitation("Mia Castell", "58")+"\nCleanup: adam DELETE /api/orgs/a/invitations/{id} returned 204."); err != nil {
		t.Fatal(err)
	}
	fnd, _ := s.m.pg.GetFinding(f.FindingID)
	text, _, err := s.reportMaterial(t.Context(), fnd)
	if err != nil {
		t.Fatal(err)
	}
	_, shown, _ := strings.Cut(text, "CAPTURED, NOT BOUND YET")
	mia, adam := strings.Index(shown, "04:48:58Z"), strings.Index(shown, `"Adam Reyes"`)
	if mia < 0 || adam < mia || strings.Count(shown, `{"role":"admin"}`) != 2 || strings.Count(shown, "--- traffic_id ") != 5 || !strings.Contains(shown, "DELETE /api/orgs/a/invitations/5") {
		t.Fatalf("the quoted request, one of the admin, the refused one, the guest one and the cleanup are expected:\n%s", shown)
	}
	if !strings.Contains(shown, "Cookie: sid=<SESSION_2>") || strings.Contains(shown, "curl/8") || strings.Contains(shown, "DENY") || strings.Contains(shown, "default-src") {
		t.Fatalf("sessions are named and headers without a meaning left out:\n%s", shown)
	}
}

func TestLeanHeaders(t *testing.T) {
	in := "HTTP/1.1 200 OK\r\nServer: x\r\nContent-Type: text/html\r\nContent-Security-Policy: script-src 'self'\r\nAccess-Control-Allow-Origin: https://evil.test\r\n\r\nServer: stays in the body"
	if got, want := leanHeaders(in), "HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Security-Policy: script-src 'self'\nAccess-Control-Allow-Origin: https://evil.test\n\nServer: stays in the body"; got != want {
		t.Fatal(got)
	}
	if got := leanHeaders("GET /a HTTP/1.1\nAccept: */*\nAccept: application/xml\nHost: a.test"); got != "GET /a HTTP/1.1\nAccept: application/xml\nHost: a.test" {
		t.Fatal(got)
	}
}

func TestSessionNames(t *testing.T) {
	n := newSessionNames([]db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{ReqHead: "GET / HTTP/1.1\nAuthorization: Bearer SECRETONE1\n"}}})
	n.learn("GET / HTTP/1.1\nCookie: sid=SECRETTWO22; a=b\n")
	got := n.replace("Authorization: Bearer SECRETONE1 / sid=SECRETTWO22 / SECRETONE1")
	if strings.Contains(got, "SECRET") || strings.Count(got, "<SESSION_1>") != 2 || !strings.Contains(got, "sid=<SESSION_2>") {
		t.Fatal(got)
	}
}

// The proof is sent again inside the scope of the hunt only, and the owner reads
// when it was not.
func TestProofOutOfScopeIsNotSentAgain(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	if err := s.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.SetTrafficEnabled(false) })
	if _, err := s.m.pg.Exec(`UPDATE traffic_evidence_snapshots SET method='GET' WHERE id IN (SELECT snapshot_id FROM finding_traffic_bindings WHERE finding_id=$1)`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	msg, bad := updateReport(t, s, f.NodeID, bountyArgs("submit", bountyInput().Title, strings.NewReplacer("GET /a ", "GET / ").Replace(goodBountyReport), `,"poe_level":3,"evidence_quotes":["admin: x7"]`))
	status, _, note, _ := storedVerification(t, s, f.FindingID)
	if bad || status != db.VerificationVerified || !strings.HasPrefix(note, "The proof request was not sent again: it is not in the scope") || strings.Contains(msg, "again:") {
		t.Fatalf("%s\n%s %q", msg, status, note)
	}
}

// The first proof of a lead read the attacker's own data, the one bound later the
// victim's, from the same URL.
func TestTheQuotedProofIsSentAgain(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	seedServerEvidenceFlow(t, s, "b", []byte(`{"id": 1007, "handle": "mara"}`))
	seedServerEvidenceFlow(t, s, "c", []byte(`{"id": 1008, "handle": "tess"}`))
	if err := s.m.pg.SetSetting(settingAgentTrafficBinding, "true"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"b", "c"} {
		res, err := s.toolBindFindingTraffic().Call(findingTaskContext(t, s, f.NodeID), json.RawMessage(fmt.Sprintf(`{"finding_id":%d,"traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, f.FindingID, id)), nil)
		if err != nil || res.IsError {
			t.Fatal(err, res.Flatten())
		}
	}
	tr, err := s.m.pg.GetFindingTraffic(t.Context(), f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	const code = "```http\nPOST / HTTP/1.1\n```"
	for quote, want := range map[string]string{`"handle": "mara"`: "b", "user admin: x7": "a", `"handle":  "tess"`: "c", "not in any answer": "c"} {
		if got := s.reportedProof(tr.Bindings, code, []string{quote}); got == nil || got.Snapshot.SourceTrafficID != want {
			t.Errorf("%s: %+v, want %s", quote, got, want)
		}
	}
	if got := s.reportedProof(tr.Bindings[:0], code, nil); got != nil {
		t.Error("a proof out of nothing")
	}
}

func TestTrimSentence(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.test/x?q=alert(1).":      "https://a.test/x?q=alert(1)",
		"https://a.test/x),":                "https://a.test/x",
		"https://a.test/x?q=a(b)%3C/script": "https://a.test/x?q=a(b)%3C/script",
		"/a/{id}":                           "/a/{id}",
	} {
		if got := trimSentence(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

// The login that handed out a session says whose it is, without its values.
func TestReportMaterialNamesTheSessions(t *testing.T) {
	s, f, req := verificationFixture(t, "")
	for _, e := range []traffic.ExternalExchange{
		{Method: "POST", URL: "https://shop.acme.test/api/login", RequestBody: `{"email":"a@acme.test","password":"SECRETPW"}`, Status: 200, ResponseBody: `{"token": "SECRETSESSION1", "user_id": 101}`},
		{Method: "GET", URL: "https://shop.acme.test/api/orders/5", RequestHeaders: map[string]string{"Authorization": "Bearer SECRETSESSION1"}, Status: 200, ResponseBody: `{"id": 5, "user_id": 102}`},
	} {
		if err := s.m.Traffic().RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}
	rows, _, err := s.m.Traffic().Page(traffic.PageQuery{Path: "/api/orders", RespMin: -1, RespMax: -1}, 0, 1)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), fmt.Sprintf(`{"traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, rows[0].ID)); w.Code != 200 {
		t.Fatalf("bind: %d %s", w.Code, w.Body)
	}
	s.autoar = testAutoARMode("")
	fnd, _ := s.m.pg.GetFinding(f.FindingID)
	text, _, err := s.reportMaterial(t.Context(), fnd)
	if err != nil || strings.Contains(text, "SECRET") || !strings.Contains(text, "Authorization: Bearer <SESSION_1>") ||
		!strings.Contains(text, `- <SESSION_1>: POST /api/login HTTP/1.1 {"email":"a@acme.test"`) || !strings.Contains(text, `{"token": "<SESSION_1>", "user_id": 101}`) {
		t.Fatalf("%v\n%s", err, text)
	}
}

// Findings and nodes are numbered apart. A run that takes the wrong number must
// not write its verdict to another finding: that happened with small numbers.
func TestReportRunWritesToItsFindingOnly(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	s.autoar = testAutoARMode("")
	fnd, _ := s.m.pg.GetFinding(f.FindingID)
	other, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: *fnd.TaskID, ExplorationID: s.m.ResolveTask(fmt.Sprint(*fnd.TaskID)).ExpID,
		Worker: "test", VulnClass: "TEST", Summary: "another", Name: "Another", Severity: "low"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := withReportFindings(findingTaskContext(t, s, f.NodeID), []int64{f.FindingID})
	reject := func(id int64) (string, bool) {
		res, err := s.toolUpdateFindingReport().Call(ctx, json.RawMessage(fmt.Sprintf(`{"finding_id":%d,"verdict":"reject","verdict_reason":"this is not a bug at all"}`, id)), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	for _, id := range []int64{other.FindingID, other.NodeID} {
		if msg, bad := reject(id); !bad || !strings.Contains(msg, fmt.Sprintf("about finding_id %d only", f.FindingID)) {
			t.Fatalf("wrote to %d: %s", id, msg)
		}
	}
	for _, id := range []int64{f.FindingID, f.NodeID} { // either number of its own finding is right
		if err := s.m.pg.SetFindingVerification(f.FindingID, db.VerificationUnverified, 0, ""); err != nil {
			t.Fatal(err)
		}
		msg, bad := reject(id)
		if got, _ := s.m.pg.GetFinding(f.FindingID); bad || got.VerificationStatus != db.VerificationFalsePositive {
			t.Fatalf("%d: %s", id, msg)
		}
	}
	if got, _ := s.m.pg.GetFinding(other.FindingID); got.VerificationStatus == db.VerificationFalsePositive {
		t.Fatal("the other finding was closed")
	}
}
