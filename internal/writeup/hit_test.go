package writeup

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const templateTalk = "Unauthenticated GET /users against the Acme Mail admin API returns the full account list as JSON, proving missing authentication (CWE-1188). " +
	"Sink: public PoC https://github.com/nobody/acme-poc evidence/01-probe.txt:16-26 (verbatim curl request) and poc.py:110-115. " +
	"The full chain in poc.py:117 adds PUT /domains; this template uses only the read request. " +
	"Preconditions: Acme Mail before 3.9.1 without authentication. Caveats: an empty list is not flagged. Authorized testing only."

func hitSample(answer string) (Hit, []Exchange) {
	e := Exchange{Kind: KindExploit, Method: "GET", URL: "https://mail.acme.example/users", ReqHead: "GET /users HTTP/1.1\nHost: mail.acme.example"}
	if answer != "" {
		e.Status, e.RespHead, e.RespBody = 200, "HTTP/1.1 200 OK\nContent-Type: application/json", answer
	}
	return Hit{Name: "Acme Mail User List Disclosure", CVE: "CVE-2026-1000001", URL: e.URL, Host: "mail.acme.example", About: templateTalk, Severity: "critical"}, []Exchange{e}
}

func parts(report string) (out []string) {
	eachProse(report, func(s string) string {
		for _, line := range strings.Split(s, "\n") {
			if strings.HasPrefix(line, "#") {
				out = append(out, line)
			}
		}
		return s
	})
	return out
}

func TestAHitWithoutAnAI(t *testing.T) {
	h, list := hitSample(`[{"username":"user01@acme.example"}]`)
	got := HitReport(h, list)
	want := "# Acme Mail User List Disclosure on mail.acme.example|## Summary|## Steps to reproduce|## PoC|## Impact"
	if s := strings.Join(parts(got), "|"); s != want {
		t.Errorf("parts = %s", s)
	}
	if !strings.HasSuffix(strings.TrimSpace(got), "## Impact\n\n*Not written yet.*") || !notProvided.MatchString(got) {
		t.Error("an impact nobody wrote is not marked")
	}
	for _, s := range []string{"returns the full account list as JSON", "GET /users HTTP/1.1", "HTTP/1.1 200 OK", `[{"username":"user01@acme.example"}]`, "1. Send the request under PoC to `mail.acme.example`."} {
		if !strings.Contains(got, s) {
			t.Errorf("no %q", s)
		}
	}
	for _, s := range []string{"Sink", "poc.py", "github.com", "Precondition", "Caveat", "template", "Authorized", "CWE-1188). Sink"} {
		if strings.Contains(got, s) {
			t.Errorf("it still says %q", s)
		}
	}
	if t.Failed() {
		t.Log(got)
	}
}

func TestAHitOfAModule(t *testing.T) {
	h := Hit{Name: "Acme Buckets  VULNERABLE", URL: "https://files.acme.example/app.js", Host: "files.acme.example", About: "misconfig-vulnerabilities.json", Found: []string{"Acme Buckets  VULNERABLE"},
		Record: `{"matched_at":"https://files.acme.example/app.js","url":"https://files.acme.example/app.js","service_name":"Acme Buckets","severity":"medium","vulnerable":true,"nested":{"Data":{"file":"/etc/app.conf"}}}`}
	got := HitReport(h, nil)
	for _, s := range []string{"# Acme Buckets on files.acme.example", "service_name: Acme Buckets", "file: /etc/app.conf", "matched_at: https://files.acme.example/app.js", "1. Open `https://files.acme.example/app.js`."} {
		if !strings.Contains(got, s) {
			t.Errorf("no %q", s)
		}
	}
	for _, s := range []string{"VULNERABLE", ".json", "severity", "\nurl:"} {
		if strings.Contains(got, s) {
			t.Errorf("it still says %q", s)
		}
	}
	if t.Failed() {
		t.Log(got)
	}
}

func hitJSON(over map[string]any) string {
	m := map[string]any{"shown": true, "title": "Acme Mail admin API on mail.acme.example lists every mail account without a login",
		"summary": "The admin API answers GET /users without a login. The answer names the account user01@acme.example.",
		"steps":   []string{"Send GET /users to mail.acme.example without a cookie.", "Read the usernames in the JSON answer."},
		"impact":  "Anyone reads the names of the mail accounts."}
	for k, v := range over {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	return "Here it is:\n```json\n" + string(raw) + "\n```"
}

func TestAHitWrittenByAnAI(t *testing.T) {
	h, list := hitSample(`[{"username":"user01@acme.example"}]`)
	run := func(unchecked bool, answers ...string) (Result, []string) {
		var asked []string
		in := Input{Hit: &h, Unchecked: unchecked, Notes: strings.Join([]string{h.Name, h.About, h.URL}, "\n"), Severity: "critical", Material: Material{Exchanges: list}, Dedup: Dedup{Done: true}}
		return Make(t.Context(), func(_ context.Context, system, user string) (string, error) {
			asked = append(asked, system+"\n"+user)
			if len(answers) == 0 {
				t.Fatal("asked too often")
			}
			a := answers[0]
			answers = answers[1:]
			return a, nil
		}, in, Draft{}), asked
	}

	res, asked := run(true, hitJSON(nil))
	if s := strings.Join(parts(res.Report), "|"); s != "# Acme Mail admin API on mail.acme.example lists every mail account without a login|## Summary|## Steps to reproduce|## PoC|## Impact" {
		t.Errorf("parts = %s", s)
	}
	if len(asked) != 1 || !strings.Contains(asked[0], "user01@acme.example") || res.NoAI != "" || !res.Looked || !res.Shown {
		t.Errorf("asked %d times, %q", len(asked), res.NoAI)
	}

	// What stands in nothing it was given, and what only may be, is corrected once.
	res, asked = run(true, hitJSON(map[string]any{"summary": "See https://evil.example/files/list for all."}), hitJSON(nil))
	if len(asked) != 2 || !strings.Contains(asked[1], "evil.example") || strings.Contains(res.Report, "evil.example") {
		t.Errorf("asked %d times: %s", len(asked), res.Report)
	}
	res, _ = run(true, hitJSON(map[string]any{"impact": "An attacker could read mail."}), hitJSON(map[string]any{"impact": "An attacker may read the names."}))
	if !strings.Contains(res.Report, "An attacker may read the names.") {
		t.Error("the second answer is not used")
	}
	// A sentence about the template goes, the rest stays.
	res, _ = run(true, hitJSON(map[string]any{"summary": "This template sends one request. The admin API answers without a login."}))
	if strings.Contains(res.Report, "template") || !strings.Contains(res.Report, "The admin API answers without a login.") {
		t.Error(res.Report)
	}
	// Useless twice: the plain text, and why.
	res, _ = run(true, "I cannot help with that.", "{}")
	if res.NoAI == "" || res.Looked || !strings.Contains(res.Report, "returns the full account list as JSON") {
		t.Errorf("%q %s", res.NoAI, res.Report)
	}

	// The answer is not the bug.
	res, _ = run(false, hitJSON(map[string]any{"shown": false, "why_not": "It is a login page."}))
	if res.Verdict != DoNot || !strings.Contains(Missing(res.Points), "It is a login page.") || strings.Contains(Missing(res.Points), "other reports") || !res.Looked || res.Shown {
		t.Errorf("%s %+v", res.Verdict, res.Points)
	}
	// Asked for, it is checked too, by rules that want no more than these parts.
	res, asked = run(false, hitJSON(nil), `{"verdict":"READY TO SUBMIT","good":["the answer"]}`)
	if res.Verdict != Ready || !strings.Contains(asked[1], "never ask for a severity") {
		t.Errorf("%s %+v", res.Verdict, res.Points)
	}
	h, list = hitSample("")
	res, _ = run(false, hitJSON(nil), `{"verdict":"READY TO SUBMIT"}`)
	if res.Verdict != NeedsFix || !strings.Contains(Missing(res.Points), "no request with its answer") || !res.Looked || res.Shown {
		t.Errorf("%s %+v", res.Verdict, res.Points)
	}
	// Without an answer nothing is proven, and only what the scan wrote down can rule a bug out.
	if res, _ = run(true, hitJSON(map[string]any{"shown": false, "why_not": "It is an example."})); res.NotShown != "" || !res.Looked || res.Shown {
		t.Errorf("%+v", res)
	}
	h.Record = `{"key":"EXAMPLE"}`
	if res, _ = run(true, hitJSON(map[string]any{"shown": false, "why_not": "It is an example."})); res.NotShown != "It is an example." || !strings.Contains(Missing(res.Points), "What the scan wrote down does not show this bug: It is an example.") {
		t.Errorf("%+v", res)
	}
}

func TestPlainAbout(t *testing.T) {
	for in, want := range map[string]string{
		"js-secrets-vulnerabilities.json": "",
		"Proof-of-concept detection for CVE-2026-1000002 in Acme.\n\nSteps (as in the public PoC):\n  1. GET /api/health":                    "",
		"Acme 12.2.0 to < 15.5.16 contains a broken access control. An attacker reads pages. References: https://a.example. Third sentence.": "Acme 12.2.0 to < 15.5.16 contains a broken access control. An attacker reads pages.",
		"One. Two. Three. Four.": "One. Two. Three.",
	} {
		if got := PlainAbout(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

// The AI compares the hit with a request that has no payload.
func TestAHitAndItsControl(t *testing.T) {
	page := func(path, nonce string) Exchange {
		return Exchange{Kind: KindControl, Method: "GET", URL: "https://mail.acme.example" + path, Status: 200, ReqHead: "GET " + path + " HTTP/1.1\nHost: mail.acme.example",
			RespHead: "HTTP/1.1 200 OK", RespBody: `<html><script nonce="` + nonce + `"></script>` + path + ` shell</html>`}
	}
	hit, same, other := page("/users", "abcdefghijklmnop1"), page("/nothing", "qrstuvwxyzabcdef2"), page("/nothing", "x")
	other.RespBody = "Not Found"
	if !samePage(hit, same) || samePage(hit, other) || samePage(Exchange{}, Exchange{}) {
		t.Error("the pages are compared wrongly")
	}
	long, cut := hit, same
	long.RespBody, cut.RespBody, cut.RespCut = strings.Repeat("a b ", 1000), strings.Repeat("a b ", 300), true
	if !samePage(long, cut) {
		t.Error("the beginning of a cut page is the same")
	}
	if cut.RespBody = "a b "; samePage(long, cut) {
		t.Error("a few characters prove nothing")
	}

	hit.Kind = KindExploit
	h := Hit{Name: "Acme Users", URL: hit.URL, Host: "mail.acme.example", Control: &same, ControlIs: "An address that does not exist."}
	in := Input{Hit: &h, Unchecked: true, Material: Material{Exchanges: []Exchange{hit}}}
	asked := ""
	ask := func(_ context.Context, system, user string) (string, error) {
		asked = system + user
		return hitJSON(map[string]any{"shown": false, "why_not": "Every address has this page, /nothing too."}), nil
	}
	if res := Make(t.Context(), ask, in, Draft{}); !strings.HasPrefix(res.NotShown, "Every address") || !strings.Contains(asked, "GET /nothing HTTP/1.1") ||
		!strings.Contains(asked, h.ControlIs) || !strings.Contains(asked, "the same page, apart from values") {
		t.Errorf("%+v\n%s", res.NotShown, asked)
	}
	if h.Control = nil; true {
		if Make(t.Context(), ask, in, Draft{}); !strings.Contains(asked, "None could be sent.") {
			t.Error("the AI is not told that there is no control")
		}
	}
	// What AutoAR knows for sure takes no AI.
	asked, h.Control, h.RuledOut = "", &same, "There is no login."
	if res := Make(t.Context(), ask, in, Draft{}); res.NotShown != "There is no login." || !res.Looked || asked != "" {
		t.Errorf("%+v, asked %q", res.NotShown, asked)
	}
}
