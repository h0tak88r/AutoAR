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
	text, err := s.reportMaterial(t.Context(), fnd)
	if err != nil || !strings.Contains(text, "--- traffic_id a\n") || !strings.Contains(text, "admin:\tx7") {
		t.Fatalf("%v\n%s", err, text)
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
	text, err := s.reportMaterial(t.Context(), fnd)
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
