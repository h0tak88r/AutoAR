package writeup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const huntReport = "## Overview\n\nThe bulk route lets one account overwrite another account's label (evidence 32 and 33). The single route refuses it (evidence 35).\n\n" +
	"## Impact\n\nThe recorded severity is **medium**. An attacker who knows a label id replaces it.\n\n" +
	"## Reproduction steps\n\n1. As Beta, create a label.\n2. As Alpha, send the bulk PUT (evidence 32).\n\n```http\nPUT /api/labels/bulk HTTP/1.1\n# not a heading\nX-Evidence: evidence 32\n```\n\n" +
	"## Evidence\n\nNumbers are bound traffic evidence IDs (evidence version 1).\n\n| ID | Observation |\n|---|---|\n| 31 | Beta creates the label. |\n| 32 | Alpha's bulk PUT returns 200. |\n\n- 33: Beta reads it and gets nothing.\n\n" +
	"No other finding in this task covers this route.\n\n## Remediation\n\nCheck that every id belongs to the caller's account.\n"

func labels() []Exchange {
	auth := "Host: app.example.com\nAuthorization: Bearer {{secret-1}}"
	return []Exchange{
		{Kind: KindSetup, Method: "POST", URL: "https://app.example.com/api/labels", Status: 200, ReqHead: "POST /api/labels HTTP/1.1\nHost: app.example.com\nAuthorization: Bearer {{secret-3}}",
			ReqBody: `{"name":"zz-label"}`, RespHead: "HTTP/1.1 200 OK\nContent-Type: application/json", RespBody: `{"id":"label-4711-beta"}`, Ref: "evidence:31 traffic:1797900000-1", At: 1797900000},
		{Kind: KindControl, Method: "PUT", URL: "https://app.example.com/api/labels/bulk", Status: 401, ReqHead: "PUT /api/labels/bulk HTTP/1.1\nHost: app.example.com",
			RespHead: "HTTP/1.1 401 Unauthorized", RespBody: `{"error":"sign in"}`, Ref: "evidence:35 traffic:1797900000-5", At: 1797900300},
		{Kind: KindExploit, Method: "PUT", URL: "https://app.example.com/api/labels/bulk", Status: 200, ReqHead: "PUT /api/labels/bulk HTTP/1.1\n" + auth,
			ReqBody: `[{"id":"label-4711-beta","name":"taken"}]`, RespHead: "HTTP/1.1 200 OK\nDate: Tue, 22 Dec 2026 18:25:50 GMT\nX-Request-Id: abc", RespBody: `{"account":"alpha","name":"taken"}`, Ref: "evidence:32 traffic:1797900000-2", At: 1797900100},
		{Kind: KindReadback, Method: "GET", URL: "https://app.example.com/api/labels/label-4711-beta", Status: 200, ReqHead: "GET /api/labels/label-4711-beta HTTP/1.1\nHost: app.example.com\nAuthorization: Bearer {{secret-3}}",
			RespHead: "HTTP/1.1 200 OK", RespBody: `{"data":null}`, Ref: "evidence:33 traffic:1797900000-3", At: 1797900200},
	}
}

func input() Input {
	list := labels()
	Describe(huntReport, list)
	return Input{ID: 40, Program: "h1 example", Title: "Bulk label update crosses accounts", Class: "idor", Severity: "medium", Notes: huntReport, Policy: "High: change of another customer's data. Low: missing headers.", Scope: "in scope",
		Material: Material{Exchanges: Order(list), Owners: map[string]int64{"{{secret-1}}": 1, "{{secret-3}}": 2}, Expires: map[string]int64{"{{secret-1}}": 1798000000}, Accounts: []Account{
			{ID: 1, Role: "attacker", Login: "alpha@example.com", Password: "{{secret-2}}", LoginURL: "https://app.example.com/login", Note: "account id acc-alpha-1, owner"},
			{ID: 2, Role: "victim", Login: "beta@example.com", Password: "{{secret-4}}", Mailbox: true},
		}}, Dedup: Dedup{Done: true, Looked: []string{"own reports"}}}
}

func TestReportFromAHuntsNotes(t *testing.T) {
	in := input()
	res := Make(context.Background(), nil, in, FromNotes(in.Title, in.Class, in.Severity, "short", in.Notes, in.Material.Exchanges))
	r := res.Report
	for _, want := range []string{
		"# Bulk label update crosses accounts\n", "**Severity:** Medium · **CWE:** CWE-639", "**Affected:** PUT https://app.example.com/api/labels/bulk",
		"overwrite another account's label (Proof 1, Verification 1). The single route refuses it (Control 1).",
		"An attacker who knows a label id replaces it.", "### Preconditions & testing accounts", "- **Attacker account**\n  - Login: `alpha@example.com`\n  - Password: `{{secret-2}}`\n  - Login URL: https://app.example.com/login\n  - Role and ids: account id acc-alpha-1, owner\n  - Used in the requests: `Authorization: Bearer {{secret-1}}` (Proof 1), valid until 2026-12-23 04:26 UTC",
		"- **Victim account**\n  - Login: `beta@example.com`", "(Setup 1, Verification 1)", "Sign-in codes go to this mailbox", "- Tested between 2026-12-22 00:40 UTC and 2026-12-22 00:45 UTC.",
		"- **Setup 1**: `POST /api/labels` → 200. Beta creates the label.", "### Recommendation\n\nCheck that every id",
		"#### Proof 1: PUT https://app.example.com/api/labels/bulk → 200\n\nAlpha's bulk PUT returns 200.\n\n```http\nPUT /api/labels/bulk HTTP/1.1\nHost: app.example.com\nAuthorization: Bearer {{secret-1}}\n\n[{\"id\":\"label-4711-beta\",\"name\":\"taken\"}]\n```\n",
		"X-Request-Id: abc\n\n{\"account\":\"alpha\",\"name\":\"taken\"}\n```", "#### Control 1: PUT https://app.example.com/api/labels/bulk → 401", "X-Evidence: evidence 32",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in\n%s", want, r)
		}
	}
	for _, no := range []string{"recorded severity", "evidence version", "this task", "1797900000-", "evidence 33"} {
		if strings.Contains(r, no) {
			t.Errorf("%q is in the report", no)
		}
	}
	if order := []string{"#### Setup 1", "#### Proof 1", "#### Verification 1", "#### Control 1"}; !slices.IsSortedFunc(order, func(a, b string) int { return strings.Index(r, a) - strings.Index(r, b) }) {
		t.Error("the requests are not in order")
	}
	if res.Verdict != NeedsFix || res.NoAI == "" {
		t.Errorf("verdict %q, %q", res.Verdict, res.NoAI)
	}
}

func TestInternalReferences(t *testing.T) {
	for in, want := range map[string]string{
		"It returns 200 (evidence 445–458).":                              "It returns 200.",
		"See evidence 12, 13 and 14 for it.":                              "for it.",
		"Captured as `1797967665-9290` by intent 417, step 11161.":        "Captured as.",
		"The script /app/data/tasks/3/i537/poc.py sends it.":              "The script sends it.",
		"a\nOpen in AutoAR Hunt: https://x.example/hunts?finding=9\nb":    "a\n\nb",
		"Evidence version: 3 · bindings: 12\nText":                        "\nText",
		"Recorded state: pending\nRecorded severity: low\nText":           "\nText",
		"Two of two labels, HTTP 200, at step 3, in 2026, took 445 ms.":   "Two of two labels, HTTP 200, at step 3, in 2026, took 445 ms.",
		"The evidence shows node 18 and React 19.":                        "The evidence shows node 18 and React 19.",
		"```http\nGET /a?id=1797967665-9290 HTTP/1.1\n```\nevidence 5 it": "```http\nGET /a?id=1797967665-9290 HTTP/1.1\n```\n it",
	} {
		if got := StripInternal(in); strings.TrimSpace(got) != strings.TrimSpace(want) {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
		if left := InternalRefs(StripInternal(in)); len(left) > 0 {
			t.Errorf("%q still has %v", in, left)
		}
	}
}

func TestLongBodies(t *testing.T) {
	long := strings.Repeat("é", 40_000)
	e := Exchange{Kind: KindControl, Method: "GET", URL: "https://a.example/x", Status: 200, ReqHead: "GET /x HTTP/1.1", RespHead: "HTTP/1.1 200 OK", RespBody: long, RespSize: 80_000}
	r := Compose(Draft{Title: "t"}, Material{Exchanges: []Exchange{e}})
	if !strings.Contains(r, "\n... (truncated, 80000 bytes total)\n```") || len(r) > 12_000 || strings.Contains(r, "\uFFFD") {
		t.Errorf("not cut well: %d characters", len(r))
	}
	e.RespBody, e.RespSize = "has ``` in it", 13
	if r = Compose(Draft{Title: "t"}, Material{Exchanges: []Exchange{e}}); !strings.Contains(r, "````http\nHTTP/1.1 200 OK\n\nhas ``` in it\n````") || strings.Contains(r, "truncated") {
		t.Error("the fence is too short, or a whole body is called cut")
	}
	if got := cutText("abc {{secret-12}} d", 9); got != "abc " {
		t.Errorf("cut in the middle of a secret: %q", got)
	}
}

func TestVault(t *testing.T) {
	var v Vault
	a, b := v.Put("hunter2"), v.Put("tok`en")
	if a != "{{secret-1}}" || b != "{{secret-2}}" || v.Put("hunter2") != a {
		t.Fatal(a, b)
	}
	if got := v.Fill("p=" + a + "&t=" + b + " {{secret-9}}"); got != "p=hunter2&t=tok`en {{secret-9}}" {
		t.Error(got)
	}
}

func TestTitles(t *testing.T) {
	for _, bad := range []string{"", "IDOR vulnerability", "Missing authorization on API", "Invoice service issue", "XSS in user input", "Broken access control in the invoice listing of the admin API"} {
		if TitleProblem(bad) == "" {
			t.Errorf("%q passes", bad)
		}
	}
	for _, good := range []string{
		"Broken object-level authorization in PUT /api/v2/groups/{id} allows a user of one account to modify another account's group",
		"IDOR in /api/reports/{account} allows authenticated users to read and redirect cross-tenant reports",
		"Trigger history (v1 and v2) is readable by a service key with no role",
	} {
		if p := TitleProblem(good); p != "" {
			t.Errorf("%q: %s", good, p)
		}
	}
}

func TestCVSS(t *testing.T) {
	for vector, want := range map[string]string{
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N":                    "6.5 Medium",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                    "9.8 Critical",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": "9.3 Critical",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N": "7.1 High",
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N/E:P":                "",
		"CVSS:3.1/AV:N/AC:L":                                              "",
		"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N":                    "",
		"AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N":                             "",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N":      "",
		"CVSS:4.0/AV:_/AC:_/AT:_/PR:_/UI:_/VC:_/VI:_/VA:_/SC:_/SI:_/SA:_": "",
	} {
		s, err := ParseCVSS(vector)
		got := ""
		if err == nil {
			got = strings.TrimSpace(strings.Join([]string{trim(s.Score), s.Rating}, " "))
		}
		if got != want {
			t.Errorf("%s: %q (%v), want %q", vector, got, err, want)
		}
	}
}

func trim(f float64) string { raw, _ := json.Marshal(f); return string(raw) }

func TestNearestGoesByTheRootCause(t *testing.T) {
	others := []Similar{
		{Ref: "h1 1", Title: "getLabelService and updateLabelService lack an account check", Filed: true},
		{Ref: "h1 2", Title: "Stored XSS in the profile page", Filed: true},
		{Ref: "h1 3", Title: "IDOR in /api/invoices/{id} allows a user to read invoices", Filed: true},
	}
	got := Nearest("IDOR in PUT /api/labels/bulk allows changing another account's label", "idor", []string{"https://app.example.com/api/labels/bulk"}, others, 5)
	if len(got) == 0 || got[0].Ref != "h1 1" || slices.ContainsFunc(got, func(s Similar) bool { return s.Ref == "h1 3" }) {
		t.Errorf("%+v", got)
	}
}

// An answer as an AI gives it, with the numbers of the requests in the order of the input.
func draftJSON(change map[string]any) string {
	m := map[string]any{
		"title": "IDOR in PUT /api/labels/bulk allows a user of one account to overwrite another account's label", "class": "IDOR", "cwe": "CWE-639",
		"severity": "High", "severity_reason": "The guide rates a change of another customer's data High.", "policy_quote": "High: change of another customer's data",
		"cvss40": "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N", "cvss31": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
		"affected": []string{"https://app.example.com/api/labels/bulk"}, "description": "The bulk route does not check whose label it is ({{request-2}}).",
		"impact": "Alpha replaces the name of Beta's label.", "not_shown": "No label id was guessed.", "setup": "Beta made label-4711-beta.",
		"left_in_place":  []map[string]string{{"what": "Label of Beta", "id": "label-4711-beta", "cleanup": "DELETE /api/labels/label-4711-beta"}, {"what": "Made up", "id": "label-9999"}},
		"requests":       []map[string]any{{"n": 1, "kind": "setup", "shows": "Beta makes the label."}, {"n": 2, "kind": "exploit", "shows": "Alpha changes it."}, {"n": 3, "kind": "readback"}, {"n": 4, "kind": "control"}},
		"steps":          []string{"Sign in as alpha@example.com.", "1. Send {{request-2}} with {{secret-1}}."},
		"recommendation": "Check the account of every id in the bulk route.",
	}
	for k, v := range change {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	return "Here it is:\n```json\n" + string(raw) + "\n```"
}

type talk struct {
	t       *testing.T
	replies []string
	asked   []string
	systems []string
}

func (a *talk) ask(_ context.Context, system, user string) (string, error) {
	a.asked, a.systems = append(a.asked, user), append(a.systems, system)
	if len(a.replies) == 0 {
		return "", errors.New("no more answers")
	}
	r := a.replies[0]
	a.replies = a.replies[1:]
	return r, nil
}

const allGood = `{"verdict":"READY TO SUBMIT","good":["clear"]}`

func TestFixedAndCheckedAgain(t *testing.T) {
	a := &talk{t: t, replies: []string{
		draftJSON(map[string]any{"title": "IDOR vulnerability"}),
		`{"verdict":"NEEDS FIXES","critical":[{"issue":"Live tokens stand in the text","fix":"Redact the tokens"}],"major":[{"issue":"The title is vague","fix":"Name the impact","by":"report"}],"minor":[{"issue":"Clean-up of the label is missing"}]}`,
		draftJSON(nil), allGood,
	}}
	in := input()
	res := Make(context.Background(), a.ask, in, Draft{Title: in.Title})
	if res.Verdict != Ready || res.Rounds != 2 || len(res.Critical)+len(res.Major)+len(res.Minor) > 0 {
		t.Fatalf("%s after %d rounds: %+v %+v\n%s", res.Verdict, res.Rounds, res.Critical, res.Major, Missing(res.Points))
	}
	if fix := a.asked[2]; !strings.Contains(fix, "The title is vague") || strings.Contains(fix, "Redact the tokens") {
		t.Error("the second version was asked for with the wrong issues")
	}
	if !strings.Contains(a.systems[1], "Self-Triage") || !strings.Contains(a.systems[1], "AI-Slop") || !strings.Contains(a.systems[1], "## IDOR / BOLA") || !strings.Contains(a.systems[1], "Never ask for redaction") {
		t.Error("the triage does not have all of its skills")
	}
	for _, want := range []string{"**Severity:** High · **CWE:** CWE-639 · **CVSS 4.0:** ", "> Program policy: High: change of another customer's data", "2. Send Proof 1 with {{secret-1}}.",
		"`label-4711-beta`: Label of Beta. To remove it after triage: DELETE /api/labels/label-4711-beta", "replaces the name of Beta's label. No label id was guessed."} {
		if !strings.Contains(res.Report, want) {
			t.Errorf("missing %q in\n%s", want, res.Report)
		}
	}
	if strings.Contains(res.Report, "label-9999") {
		t.Error("an object that was never seen is in the report")
	}
}

func TestWhatOnlyThePersonCanDoStopsTheLoop(t *testing.T) {
	in := input()
	in.Material.Exchanges = slices.DeleteFunc(in.Material.Exchanges, func(e Exchange) bool { return e.Kind == KindControl })
	a := &talk{t: t, replies: []string{draftJSON(nil), allGood}}
	res := Make(context.Background(), a.ask, in, Draft{})
	if res.Verdict != NeedsFix || len(a.asked) != 2 || !strings.Contains(Missing(res.Points), "no control request") {
		t.Errorf("%s after %d calls\n%s", res.Verdict, len(a.asked), Missing(res.Points))
	}
}

func TestInventedFactsAreFound(t *testing.T) {
	a := &talk{t: t, replies: []string{draftJSON(map[string]any{"impact": "Also POST /api/admin/purge and CVE-2024-99999 work, see https://other.example/x."}), allGood}}
	res := Make(context.Background(), a.ask, input(), Draft{})
	if res.Verdict != NeedsFix || len(res.Critical) != 1 {
		t.Fatalf("%s %+v", res.Verdict, res.Critical)
	}
	for _, want := range []string{"/api/admin/purge", "CVE-2024-99999", "https://other.example/x"} {
		if !strings.Contains(res.Critical[0].Issue, want) {
			t.Errorf("%s is not named in %q", want, res.Critical[0].Issue)
		}
	}
}

func TestSameRootCause(t *testing.T) {
	in := input()
	in.Dedup.Near = []Similar{{Ref: "h1 4000001", Title: "Label routes lack an account check", Filed: true, From: "own report"}, {Ref: "finding 44", Finding: 44, Title: "Label delete"}}
	a := &talk{t: t, replies: []string{draftJSON(nil), `{"verdict":"READY TO SUBMIT","same_as":1,"same_why":"The same missing check in the label service."}`}}
	if res := Make(context.Background(), a.ask, in, Draft{}); res.Verdict != DoNot || res.Dedup.Same == nil || res.Dedup.Same.Ref != "h1 4000001" {
		t.Errorf("%s %+v", res.Verdict, res.Dedup.Same)
	}
	a = &talk{t: t, replies: []string{draftJSON(nil), `{"verdict":"READY TO SUBMIT","same_as":2}`}}
	if res := Make(context.Background(), a.ask, in, Draft{}); res.Verdict != Ready {
		t.Errorf("a later finding with the same cause stops this one: %s", res.Verdict)
	}
}

func TestAReportOfAPersonIsOnlyChecked(t *testing.T) {
	in := input()
	a := &talk{t: t, replies: []string{`{"verdict":"NEEDS FIXES","major":[{"issue":"No steps","fix":"Write them","by":"report"}]}`}}
	res := Triage(context.Background(), a.ask, in, Draft{Title: in.Title}, "# My own text\n")
	if res.Report != "# My own text\n" || res.Verdict != NeedsFix || len(a.asked) != 1 {
		t.Errorf("%q %s, %d calls", res.Report, res.Verdict, len(a.asked))
	}
}

func TestNamesForBareNumbers(t *testing.T) {
	list := []Exchange{{Kind: KindExploit, Status: 200, Ref: "evidence:267"}, {Kind: KindReadback, Status: 200, Ref: "evidence:268"},
		{Kind: KindControl, Status: 403, Ref: "evidence:403"}, {Kind: KindOther, Status: 200, Ref: "evidence:270", Skip: true}}
	for in, want := range map[string]string{
		"It is gone (268).":                "It is gone ({{request-2}}).",
		"Both (267, 268) and one (270).":   "Both ({{request-1}}, {{request-2}}) and one.",
		"Refused (403), in (2026), (266).": "Refused (403), in (2026), (266).",
		"| What | Number | Source |\n|---|---|---|\n| PUTs | 268 | 267, 270 |\n| Lists | 1 | 270 |": "| What | Number | Source |\n|---|---|---|\n| PUTs | 268 | {{request-1}} |\n| Lists | 1 | - |",
	} {
		if got := NameRequests(in, list); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestAccountNote(t *testing.T) {
	for in, want := range map[string]string{
		"accountId abc; user uuid 1; PAT in ~/work/acme/.tokens.env; created 2026-12-12. Admin.": "accountId abc; user uuid 1; created 2026-12-12. Admin.",
		"key: /Users/me/notes.txt; free plan":                                                    "free plan",
		"Dashboard: https://app.example/home/x/y/z":                                              "Dashboard: https://app.example/home/x/y/z",
	} {
		if got := AccountNote(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestStatusLine(t *testing.T) {
	for in, want := range map[string]string{
		"HTTP 200\nServer: x":          "HTTP/1.1 200 OK\nServer: x",
		"HTTP 403":                     "HTTP/1.1 403 Forbidden\n",
		"HTTP 599\r\nServer: x":        "HTTP/1.1 599\nServer: x",
		"HTTP/2 200\nServer: x":        "HTTP/2 200\nServer: x",
		"HTTP/1.1 404 Nope\nServer: x": "HTTP/1.1 404 Nope\nServer: x",
	} {
		if got := statusLine(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestSessionsOfRedactedCommands(t *testing.T) {
	list := []Exchange{
		{Method: "POST", URL: "https://a.example/v1/labels?acc=beta", ReqHead: "POST /v1/labels HTTP/1.1\nAuthorization: Bearer {{secret-1}}"},
		{Method: "PUT", URL: "https://a.example/v1/labels/7?acc=alpha", ReqHead: "PUT /v1/labels/7 HTTP/1.1\nAuthorization: Bearer {{secret-2}}"},
		{Method: "GET", URL: "https://a.example/v1/me", ReqHead: "GET /v1/me HTTP/1.1\nAuthorization: Bearer {{secret-1}}\nX-Api-Key: {{secret-3}}"},
		{Method: "GET", URL: "https://a.example/v1/me", ReqHead: "GET /v1/me HTTP/1.1\nAuthorization: Bearer {{secret-2}}"},
	}
	got := fillMarks("B=https://a.example/v1\nL=\"$B/labels\"\ncurl -X POST \"$L?acc=beta\" \\\n  -H 'Authorization: Bearer [REDACTED]' -d '{}'\n"+
		"curl -X PUT \"${L}/7?acc=other\" -H \"Authorization: Bearer [REDACTED]\"\ncurl $B/me -H 'Authorization: Bearer [REDACTED]'\ncurl $B/x -H 'x-api-key: [REDACTED]'", list)
	want := "B=https://a.example/v1\nL=\"$B/labels\"\ncurl -X POST \"$L?acc=beta\" \\\n  -H 'Authorization: Bearer {{secret-1}}' -d '{}'\n" +
		"curl -X PUT \"${L}/7?acc=other\" -H \"Authorization: Bearer {{secret-2}}\"\ncurl $B/me -H 'Authorization: Bearer [REDACTED]'\ncurl $B/x -H 'x-api-key: {{secret-3}}'"
	if got != want {
		t.Errorf(" got %s\nwant %s", got, want)
	}
}

func TestAnswersThatAreNoVerdict(t *testing.T) {
	for answer, ready := range map[string]bool{
		`{}`: false, `{"error":{"message":"overloaded"}}`: false, `{"verdict":"DO NOT SUBMIT"}`: false, `{"verdict":"NEEDS FIXES"}`: false, `{"verdict":"LOOKS FINE"}`: false,
		`{"verdict":"DO NOT SUBMIT","critical":[{"issue":"Only a hash is shown, never the victim's password in plain text.","fix":"Sign in as the victim.","by":"operator"}]}`:             false,
		`{"verdict":"NEEDS FIXES","critical":[{"issue":"The old token still works after sign-out is not shown.","fix":"Send the request with the revoked token again.","by":"operator"}]}`: false,
		`{"verdict":"NEEDS FIXES","minor":[{"issue":"Step 2 is hard to follow","fix":"Split it"}]}`:                                                                                        false,
		`{"verdict":"NEEDS FIXES","critical":[{"issue":"Live credentials in the report","fix":"Redact the password and the token."}]}`:                                                     true,
	} {
		a := &talk{t: t, replies: []string{draftJSON(nil), answer, answer, draftJSON(nil), answer, answer, draftJSON(nil), answer, answer}}
		if res := Make(context.Background(), a.ask, input(), Draft{}); (res.Verdict == Ready) != ready {
			t.Errorf("%s after %s", res.Verdict, answer)
		}
	}
}

const byHand = "# Broken object-level authorization in PUT /api/labels/bulk allows a user of one account to rename another account's label\n\n" +
	"Severity: High, because the program rates a change of another customer's data as high.\nCVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N and CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N\n\n" +
	"Accounts: alpha@example.com, password: {{secret-2}}\n\n## Exploit\n\n```\nPUT /api/labels/bulk HTTP/2\nHost: app.example.com\nAuthorization: Bearer {{secret-1}}\n\n[{\"id\":\"label-4711-beta\"}]\n```\n\n" +
	"```http\nHTTP/2 200 OK\n\n{\"phone\":\"[hidden]\",\"note\":\"[not provided]\"}\n```\n\n## Without a session\n\n```http\nPUT /api/labels/bulk HTTP/1.1\nHost: app.example.com\n\nHTTP/1.1 401 Unauthorized\n\n{}\n```\n"

func TestATextByHandIsJudgedAsItIs(t *testing.T) {
	list := ReadExchanges(byHand)
	if len(list) != 2 || list[0].Kind != KindExploit || list[0].Status != 200 || list[0].URL != "https://app.example.com/api/labels/bulk" || list[1].Kind != KindControl || list[1].Status != 401 {
		t.Fatalf("%+v", list)
	}
	check := func(text string) Result {
		in := input()
		in.Notes, in.ByHand = "", true // what gatherWriteup leaves of it for such a text
		return Triage(context.Background(), (&talk{t: t, replies: []string{allGood}}).ask, in, ReadDraft(text, Draft{Title: in.Title, SeverityReason: "of the draft before"}), text)
	}
	if res := check(byHand); res.Verdict != Ready || len(res.Material.Exchanges) != 4 {
		t.Errorf("%s: %s %+v", res.Verdict, Missing(res.Points), res.Critical)
	}
	// A severity needs no reason, and what only the writer knows holds nothing back.
	for text, says := range map[string]string{
		strings.Replace(byHand, "Severity: High, because the program rates", "Severity: High\n\nThe program", 1):                  "[]",
		byHand + "\nServe the page on http://localhost:8000 and see https://docs.example.org/roles (evidence 11-cleanup-list).\n": "http://localhost:8000, https://docs.example.org/roles",
	} {
		if res := check(text); res.Verdict != Ready || !strings.Contains(fmt.Sprint(res.Minor), says) {
			t.Errorf("%s, not %q: %s %+v %+v", res.Verdict, says, Missing(res.Points), res.Critical, res.Minor)
		}
	}
	for bad, says := range map[string]string{
		"Please see POST https://evil.invalid/v9/admin/drop-all.":                             "evil.invalid",
		strings.Replace(byHand, "Accounts: alpha@example.com, password: {{secret-2}}", "", 1): "which test accounts",
		strings.Replace(byHand, "PUT /api/labels/bulk HTTP/2", "the bulk request", 1):         "full request and response that show the bug",
		strings.Replace(byHand, "{{secret-1}}", "[REDACTED]", 1):                              "redacted",
	} {
		res := check(bad)
		if all := Missing(res.Points) + fmt.Sprint(res.Minor); res.Verdict != NeedsFix || !strings.Contains(all, says) {
			t.Errorf("%s, not %q: %s", res.Verdict, says, all)
		}
	}
}

func TestVeryLongRequestsFit(t *testing.T) {
	var list []Exchange
	for range 24 {
		list = append(list, Exchange{Kind: KindExploit, Method: "POST", URL: "https://a.example/x", Status: 200, ReqHead: "POST /x HTTP/1.1", RespHead: "HTTP/1.1 200 OK", ReqBody: strings.Repeat("b", 24<<10), RespBody: strings.Repeat("c", 24<<10)})
	}
	if r := Compose(Draft{Title: "t"}, Material{Exchanges: list}); len(r) > reportLimit+10_000 || !strings.Contains(r, "bytes total)") {
		t.Errorf("%d bytes", len(r))
	}
}

// The examples of a severity guide do not say what they are, only their heading does.
func TestPolicyForKeepsTheSeverityGuide(t *testing.T) {
	filler := strings.Repeat("Thank you for reading about our company and its many offices.\n\n", 700)
	guide := "### Severity Examples\n\n**High**\n\n- Reading invoices of another customer\n\n#### Notes\n\n- One endpoint is one bug"
	got := policyFor("# Welcome\n\n" + filler + guide + "\n\n### Contact\n\n" + filler + "Load tests are out of scope.")
	for _, want := range []string{"# Welcome", guide, "Load tests are out of scope.", "(…)"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing", want)
		}
	}
	if len(got) > 31_000 {
		t.Errorf("%d bytes", len(got))
	}
	if got := policyFor(strings.Repeat("word ", 9000)); len(got) > 31_000 || !strings.HasPrefix(got, "word word") {
		t.Errorf("one long paragraph: %d bytes", len(got))
	}
	if short := "# Rules\n\nBe kind."; policyFor(short) != short {
		t.Error("a short one stays as it is")
	}
}
