package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// step builds a captured request: "METHOD /path status session role body".
func step(id int, text string) orderStep {
	f := strings.SplitN(text, " ", 6)
	for len(f) < 6 {
		f = append(f, "")
	}
	head := f[0] + " " + f[1] + " HTTP/1.1\nHost: app.example.test"
	if f[3] != "-" {
		head += "\nCookie: session=" + f[3] + "-session-value; _ga=GA1.1.1111111\nX-Api-Key: public-client-key"
	}
	status := 0
	fmt.Sscan(f[2], &status)
	return newOrderStep(traffic.HuntRequest{ID: fmt.Sprint("t", id), Method: f[0], URL: "https://app.example.test" + f[1], Status: status, ReqHead: head, Body: f[5]}, strings.Trim(f[4], "-"))
}

func TestProofOrder(t *testing.T) {
	const admin = `"workspace": "one", "role": "admin"`
	for name, c := range map[string]struct {
		steps       []string
		quote       string
		refuse, ask string // a part of the text, "" for none
	}{
		"another request set the value": {[]string{
			"GET /api/me 200 mia baseline", `PATCH /api/teams/one/members/4 200 mia - {"role":"admin"}`,
			`PATCH /api/me 200 mia proof {"role":"admin"}`, "GET /api/me 200 mia verification"}, admin, "PATCH /api/teams/one/members/4", ""},
		"the same, bound as a step": {[]string{
			"GET /api/me 200 mia baseline", `PATCH /api/teams/one/members/4 200 mia supporting {"role":"admin"}`,
			`PATCH /api/me 200 mia proof {"role":"admin"}`}, admin, "PATCH /api/teams/one/members/4", ""},
		"the same without a baseline, the read is the proof": {[]string{
			`PATCH /api/teams/one/members/4 200 mia - {"role":"admin"}`,
			`PATCH /api/me 200 mia supporting {"role":"admin"}`, "GET /api/me 200 mia proof"}, admin, "PATCH /api/teams/one/members/4", ""},
		"the real one of the two": {[]string{
			"GET /api/me 200 mia baseline", `PATCH /api/teams/one/members/4 200 mia proof {"role":"admin"}`, "GET /api/teams/one/members 200 adam verification",
			`PATCH /api/me 200 mia - {"role":"admin"}`, "GET /api/me 200 mia supporting"}, admin, "", ""},
		"put back in between": {[]string{
			"GET /api/me 200 mia baseline", `PATCH /api/teams/one/members/4 200 mia - {"role":"admin"}`, `PATCH /api/teams/one/members/4 200 adam - {"role":"member"}`,
			`PATCH /api/me 200 mia proof {"role":"admin"}`, "GET /api/me 200 mia verification"}, admin, "", ""},
		"read back in between": {[]string{
			`PATCH /api/teams/one/members/4 200 mia - {"role":"admin"}`, "GET /api/me 200 mia baseline",
			`PATCH /api/me 200 mia proof {"role":"admin"}`}, admin, "", ""},
		"the other change was refused": {[]string{
			"GET /api/me 200 mia baseline", `PATCH /api/teams/one/members/4 403 mia - {"role":"admin"}`,
			`PATCH /api/me 200 mia proof {"role":"admin"}`}, admin, "", ""},
		"signing in and searching": {[]string{
			"GET /api/me 200 mia baseline", `POST /api/login 200 mia - {"email":"a","role":"admin"}`, `POST /api/_search 200 mia - {"role":"admin"}`,
			`POST /graphql 200 mia - {"query":"{ me { role } }","role":"admin"}`, `PATCH /api/me 200 mia proof {"role":"admin"}`}, admin, "", ""},
		"another worker with another account": {[]string{
			"GET /api/orders/7 200 tim baseline", `PATCH /api/tickets/9 200 adam - {"status":"open"}`, `POST /api/orders 201 adam - {"total":5}`,
			`PATCH /api/orders/7 200 mia proof {"total":1}`, "GET /api/orders/7 200 tim verification"}, `"id": 7, "total": 1`, "", ""},
		"another account set the same value": {[]string{
			"GET /api/me 200 mia baseline", `PATCH /api/teams/one/members/4 200 adam - {"role":"admin"}`,
			`PATCH /api/me 200 mia proof {"role":"admin"}`}, admin, "", "another session sent PATCH /api/teams/one/members/4"},
		"own object first, then the other one": {[]string{
			"GET /api/orders/8 200 tim baseline", `PATCH /api/orders/7 200 mia - {"note":"checked by mia"}`,
			`PATCH /api/orders/8 200 mia proof {"note":"checked by mia"}`}, `"note":"checked by mia"`, "", ""},
		"own workspace first, by name": {[]string{
			"GET /api/teams/two/settings 200 tim baseline", `PATCH /api/teams/one/settings 200 mia - {"public":true}`,
			`PATCH /api/teams/two/settings 200 mia proof {"public":true}`}, `"public": true, "team": "two"`, "", ""},
		"another object on another route": {[]string{
			`PATCH /v1/tickets/19/status 200 mia - {"status":"closed"}`, `PATCH /api/tickets/20 200 mia proof {"status":"closed"}`}, `"id":20,"status":"closed"`, "", ""},
		"a coupon used twice": {[]string{
			"GET /api/cart 200 mia baseline", `POST /api/cart/coupon 200 mia supporting {"code":"TEN"}`, `POST /api/cart/coupon 200 mia proof {"code":"TEN"}`},
			`"code":"TEN","discount":20`, "", ""},
		"a step that is bound": {[]string{
			"GET /api/cart 200 mia baseline", `POST /api/cart/items 201 mia supporting {"id":5}`, `PATCH /api/cart 200 mia proof {"total":0}`}, `"total": 0, "x": 1`, "", ""},
		"a step nobody mentions": {[]string{
			"GET /api/cart 200 mia baseline", `POST /api/cart/items 201 mia - {"id":5}`, `PATCH /api/cart 200 mia proof {"total":0}`}, `"total": 0, "x": 1`, "", "POST /api/cart/items"},
		"reading another account's object": {[]string{
			`POST /api/files 201 adam supporting {"name":"private note"}`, `PATCH /api/me 200 mia - {"title":"x"}`, "GET /api/files/9 200 adam baseline", "GET /api/files/9 200 mia proof"},
			`"name": "private note"`, "", ""},
		"a read that was refused before": {[]string{
			"GET /api/admin/users 403 mia -", `PATCH /api/teams/one/members/4 200 mia - {"role":"admin"}`, "GET /api/admin/users 200 mia proof"},
			`"email": "adam@example.test"`, "was refused this request before", ""},
		"a request that was wrong before": {[]string{
			"GET /api/export 400 mia -", `POST /api/notes 200 mia - {"text":"x"}`, "GET /api/export 200 mia proof"},
			`"email": "adam@example.test"`, "", ""},
		"another GraphQL query was refused before": {[]string{
			`POST /graphql 403 mia - {"query":"{ audit { id } }"}`, `POST /graphql 200 mia - {"query":"mutation { addNote(text:\"x\"){ id } }"}`,
			`POST /graphql 200 mia proof {"query":"{ user(id:7) { email } }"}`}, `"email": "adam@example.test"`, "", ""},
		"a chain that names its step": {[]string{
			"GET /api/admin/users 403 mia baseline", `PATCH /api/teams/one/members/4 200 mia supporting {"role":"admin"}`, "GET /api/admin/users 200 mia proof"},
			`"email": "adam@example.test"`, "", ""},
		"no session at all": {[]string{
			"GET /api/state 200 - baseline", `POST /api/a 200 - - {"on":true}`, `POST /api/b 200 - proof {"on":true}`}, `"state": {"on": true}`, "", ""},
		"two GraphQL mutations": {[]string{
			"GET /api/me 200 mia baseline", `POST /graphql 200 mia - {"query":"mutation($r:String){ setMemberRole(role:$r){ id } }","variables":{"role":"admin"}}`,
			`POST /graphql 200 mia proof {"query":"mutation($r:String){ updateMe(role:$r){ role } }","variables":{"role":"admin"}}`}, admin, "setMemberRole", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var steps []orderStep
			for i, s := range c.steps {
				steps = append(steps, step(i, s))
			}
			got := judgeProofOrder(steps, []string{c.quote})
			for _, x := range []struct {
				what, want string
				got        []string
			}{{"refused", c.refuse, got.refuse}, {"asked", c.ask, got.ask}} {
				if text := strings.Join(x.got, "|"); (x.want == "") != (text == "") || !strings.Contains(text, x.want) {
					t.Errorf("%s: %q, want %q", x.what, text, x.want)
				}
			}
		})
	}
}

// The whole way: the capture, the bound evidence and update_finding_report.
func TestBountyReportOfAChangeMadeByAnotherRequest(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	s.autoar = testAutoARMode("")
	add := func(id, method, path, body, answer string) {
		t.Helper()
		if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,1,'app.example.test',?,'/',?,200,'application/json',?,?,'','7')`,
			id, method, "https://app.example.test"+path, len(body), len(answer)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,'HTTP/1.1 200 OK',?,?)`,
			id, method+" "+path+" HTTP/1.1\nAuthorization: Bearer MIASTOKEN123", []byte(body), []byte(answer)); err != nil {
			t.Fatal(err)
		}
	}
	add("before", "GET", "/api/me", "", `{"id": 4, "role": "member"}`)
	add("other", "PATCH", "/api/members/4", `{"role":"admin"}`, `{"id": 4, "role": "admin"}`)
	add("proof", "PATCH", "/api/me", `{"role":"admin"}`, `{"id": 4, "role": "admin"}`)
	bind := func(before, proof string) {
		t.Helper()
		if _, err := s.evidenceStore().Bind(t.Context(), f.FindingID, []db.TrafficRef{{TrafficID: before, Role: "baseline"}, {TrafficID: proof, Role: "proof"}}); err != nil {
			t.Fatal(err)
		}
	}
	bind("before", "proof")
	report := strings.NewReplacer("GET /a HTTP/1.1", "PATCH /api/me HTTP/1.1", "user admin: x7", `{"id": 4, "role": "admin"}`).Replace(goodBountyReport)
	save := func() (string, bool) {
		t.Helper()
		in := bountyArgs(verdictSubmit, "Mass assignment in PATCH /api/me allows any member to become admin", report, `,"poe_level":3,"evidence_quotes":["\"id\": 4, \"role\": \"admin\""]`)
		res, err := s.toolUpdateFindingReport().Call(findingTaskContext(t, s, f.NodeID), json.RawMessage(fmt.Sprintf(`{"finding_id":%d%s}`, f.NodeID, in)), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	out, bad := save()
	if !bad || !strings.Contains(out, "PATCH /api/members/4") || !strings.Contains(out, "traffic_id other") || strings.Contains(out, "MIASTOKEN") {
		t.Fatalf("saved, or the request is not named: %s", out)
	}
	// Repeated until the tries are used up, it is a lead and never proven.
	for range bountyReportTries {
		out, _ = save()
	}
	if status, _, note, _ := storedVerification(t, s, f.FindingID); status != db.VerificationUnverified || !strings.HasPrefix(note, leadNotePrefix) {
		t.Fatalf("%s %q\n%s", status, note, out)
	}
	// Repeated alone after the value was put back, it is proven.
	add("back", "PATCH", "/api/members/4", `{"role":"member"}`, `{"id": 4, "role": "member"}`)
	add("before2", "GET", "/api/me", "", `{"id": 4, "role": "member" }`)
	add("proof2", "PATCH", "/api/me", `{"role":"admin"}`, `{"id": 4, "role": "admin" }`)
	bind("before2", "proof2")
	if out, bad = save(); bad || !strings.Contains(out, "verification: verified") {
		t.Fatal(out)
	}
}

// The names of the requests around a proof reach the note, the log and AutoAR:
// what was typed into a password field does not.
func TestProofOrderHidesPasswords(t *testing.T) {
	for _, body := range []string{`{"current_password":"Hidden-1","newPassword":"Hidden-2","role":"admin"}`, `role=admin&new_password=Hidden-1&otp=Hidden-2`,
		`{"role":"admin","query":"mutation { setRole(role:\"admin\", password:\"Hidden-1\"){ id } }"}`} {
		got := judgeProofOrder([]orderStep{step(0, "GET /api/me 200 mia baseline"), step(1, "PATCH /api/account 200 mia - "+body),
			step(2, `PATCH /api/me 200 mia proof {"role":"admin"}`)}, []string{`"role": "admin"`})
		if text := maskReportSecrets(strings.Join(got.refuse, "|"), nil); !strings.Contains(text, "PATCH /api/account") || strings.Contains(text, "Hidden") {
			t.Errorf("%s:\n%s", body, text)
		}
	}
}
