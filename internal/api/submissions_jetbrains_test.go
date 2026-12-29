package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestJBStatus(t *testing.T) {
	for state, want := range map[string]string{
		"Submitted": "submitted", "Open": "submitted", "Some new word": "submitted", "": "submitted", "In progress": "triaged", "Reopened": "triaged",
		"Wait for reply": "needs_info", "Incomplete +": "needs_info", "Fixed +": "resolved", "Verified +": "resolved", "Verification Pending +": "resolved",
		"Duplicate +": "duplicate", "Can't reproduce +": "na", "Can’t Reproduce +": "na", "Third Party Problem +": "na", "As Designed +": "informative", "Won't fix +": "informative", "A new end +": "informative",
	} {
		name, closed := strings.CutSuffix(state, " +")
		if got := jbStatus(name, closed); got != want {
			t.Errorf("jbStatus(%q, %v) = %q, want %q", name, closed, got, want)
		}
	}
}

// Two accounts at JetBrains: what is new in their reports is told once, a report that got
// another number stays one finding, and an agent reads the whole report.
func TestJetBrainsReports(t *testing.T) {
	ms := func(ago time.Duration) int64 { return time.Now().Add(-ago).UnixMilli() }
	day := 24 * time.Hour
	id, state, resolved, comments := "TW-90210", "Submitted", "null", ""
	comment := func(login, text string, at int64) string {
		return fmt.Sprintf(`{"created":%d,"deleted":false,"text":%q,"author":{"login":%q,"name":"N %s"}}`, at, text, login, login)
	}
	comments = comment("tester-1", "my own", ms(time.Hour))
	issue := func() string {
		return fmt.Sprintf(`{"idReadable":%q,"summary":"SSRF in builds","description":"Steps","created":%d,"updated":%d,"resolved":%s,"reporter":{"login":"tester-1"},"project":{"name":"TeamCity"},
			"customFields":[{"name":"Priority","value":{"name":"Critical"}},{"name":"State","value":{"name":%q}},{"name":"Severity","value":{"name":"High"}},{"name":"Affected versions","value":[{"name":"1.0"},{"name":"2.0"}]},{"name":"Assignee","value":null}],
			"comments":[%s],"attachments":[{"name":"poc.png"}]}`, id, ms(10*day), ms(time.Hour), resolved, state, comments)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := map[string]string{"Bearer one": "tester-1", "Bearer two": "tester-2"}[r.Header.Get("Authorization")]
		q := r.URL.Query()
		switch {
		case r.Header.Get("Authorization") == "Bearer old":
			http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
		case r.URL.Path == "/api/users/me" && who == "":
			_, _ = w.Write([]byte(`{"login":"guest","guest":true}`))
		case r.URL.Path == "/api/users/me":
			_, _ = fmt.Fprintf(w, `{"login":%q,"guest":false}`, who)
		case r.URL.Path == "/api/issues" && who == "tester-1" && strings.HasPrefix(q.Get("query"), "reporter: me") && q.Get("$skip") == "0":
			_, _ = w.Write([]byte("[" + issue() + "]"))
		case r.URL.Path == "/api/issues" && who == "tester-2" && q.Get("$skip") == "0": // more than one page
			rows := make([]string, jbPage)
			for i := range rows {
				rows[i] = fmt.Sprintf(`{"idReadable":"JT-%d","summary":"XSS","created":%d,"updated":%d,"customFields":[{"name":"State","value":{"name":"Fixed"}},{"name":"CVSS","value":7.5}],"resolved":1}`, 1000+i, ms(90*day), ms(60*day))
			}
			_, _ = w.Write([]byte("[" + strings.Join(rows, ",") + "]"))
		case r.URL.Path == "/api/issues" && who == "tester-2":
			_, _ = w.Write([]byte(`[{"idReadable":"JT-2000","summary":"The last","created":1,"updated":1}]`))
		case who == "tester-1" && (r.URL.Path == "/api/issues/TW-90210" || r.URL.Path == "/api/issues/"+id): // the old number still works
			_, _ = w.Write([]byte(issue()))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	old := submissionsJBBase
	submissionsJBBase = srv.URL
	t.Cleanup(func() { submissionsJBBase = old })
	accts := map[string][]accounts.Account{"jb": {{Label: "main", Token: "one"}, {Label: "second", Token: "two"}, {Label: "same again", Token: "one"}}}
	changes := withSubmissionFakes(t, http.NotFound, http.NotFound, accts)
	sync := func(want ...string) {
		t.Helper()
		*changes = nil
		if !runSubmissionsSync() {
			t.Fatal("no sync")
		}
		var got []string
		for _, c := range *changes {
			got = append(got, c.Submission.ReportID+" "+submissionsNews(c, ""))
		}
		if strings.Join(got, "; ") != strings.Join(want, "; ") {
			t.Errorf("news %q, want %q", got, want)
		}
	}
	findings := func() (list []*db.Finding) {
		t.Helper()
		list, n, err := db.ListFindings(db.FindingFilter{Finder: "reports", Limit: 500})
		if err != nil || n != jbPage+2 {
			t.Fatalf("%d findings, %v; want %d", n, err, jbPage+2)
		}
		return list
	}

	sync() // the first look: nothing is news, and my own comment is none
	for _, f := range findings() {
		if strings.HasSuffix(f.ReportRef, "/TW-90210") {
			if attachCollabs(f); f.Title != "SSRF in builds" || f.Severity != "high" || f.Program != "jetbrains" || f.Platform != "jb" || f.Collab.PlatformStatus != "submitted" || f.Collab.Reporter != "tester-1" {
				t.Errorf("finding %+v, %+v", f, f.Collab)
			}
		}
	}
	comments += "," + comment("triager", "Which version?", ms(time.Minute))
	state = "Wait for reply"
	sync("TW-90210 Submitted → Wait for reply (high), new comment")
	sync() // once

	id, state, resolved = "TCC-77", "Fixed", "1" // moved to another product, and closed
	sync("TCC-77 Wait for reply → Fixed (high)")
	moved := 0
	for _, f := range findings() {
		if strings.HasSuffix(f.ReportRef, "/TW-90210") {
			t.Error("a finding still has the old number")
		}
		if strings.HasSuffix(f.ReportRef, "/TCC-77") {
			if attachCollabs(f); f.Collab.PlatformStatus != "resolved" || f.FKey != "jb:report:tcc-77" {
				t.Errorf("finding %+v, %+v", f, f.Collab)
			}
			moved++
		}
	}
	if moved != 1 {
		t.Errorf("%d findings of the moved report", moved)
	}

	for _, ref := range []string{"TW-90210", "tcc-77", "https://youtrack.jetbrains.com/issue/TCC-77/SSRF-in-builds"} {
		res := mcpCallToolRole(mcpRoleMember, "submissions", map[string]any{"action": "read", "report_id": ref})
		text := fmt.Sprint(res["content"])
		for _, want := range []string{`"report_id": "TCC-77"`, `"text": "Steps"`, "Which version?", `"by": "N triager"`, `"mine": true`, "1.0, 2.0", "poc.png", `"status": "resolved"`} {
			if res["isError"] == true || !strings.Contains(text, want) {
				t.Errorf("read %s has no %s: %s", ref, want, text)
			}
		}
	}
	for ref, want := range map[string]string{"TW-1": "none of your accounts", "": "is not a JetBrains report", "https://hackerone.com/reports/2401337": "is not a JetBrains report"} {
		if _, err := readJBReport(ref); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("read %q: %v, want %q", ref, err, want)
		}
	}

	accts["jb"] = []accounts.Account{{Label: "main", Token: "old"}, {Label: "typo", Token: "nothing"}, {Label: "second", Token: "two"}}
	sync() // two that are not taken leave what is stored, and say so
	submissionsStateMu.Lock()
	st := submissionsState["jb"]
	submissionsStateMu.Unlock()
	if st.Accounts != 3 || st.Count != jbPage+1 || !strings.Contains(st.Error, "main: JetBrains does not take this token") {
		t.Errorf("state %+v", st)
	}
	findings()
	for token, want := range map[string]string{"one": "valid", "old": "invalid", "nothing": "invalid", "": "invalid"} {
		if got, detail := checkAccountCredential(db.BBPAccount{Platform: "jetbrains", Token: token}, false); got != want {
			t.Errorf("check of %q: %s (%s), want %s", token, got, detail, want)
		}
	}
}
