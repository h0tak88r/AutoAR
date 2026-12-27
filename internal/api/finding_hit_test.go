package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/triage"
)

func hitFinding(t *testing.T, key, severity, module, matched string, change func(*triage.Finding)) *db.Finding {
	t.Helper()
	ev := triage.Finding{ScanID: "scan-1", TemplateID: "acme-users", Name: "Acme Mail User List Disclosure", Severity: severity, Host: db.HostOf(matched), MatchedAt: matched,
		Description: "GET /users returns the account list without a login. Sink: public PoC poc.py:12.", Curl: "curl -X 'GET' -d '' -H 'Host: " + strings.Split(matched, "/")[2] + "' -H 'User-Agent: Test' '" + matched + "'"}
	if change != nil {
		change(&ev)
	}
	raw, _ := json.Marshal(ev)
	f := &db.Finding{Title: ev.Name, Host: ev.Host, Severity: severity, Source: "scan:scan-1", Status: "discovered", FKey: key, ScanID: "scan-1", Module: module, TemplateID: ev.TemplateID, MatchedAt: matched, Evidence: string(raw)}
	if created, err := db.RecordScanFinding(f); err != nil || !created || f.ID == 0 {
		t.Fatalf("created %v, id %d, %v", created, f.ID, err)
	}
	return f
}

func hitAI(t *testing.T, answer func(user string) string) *[]string {
	t.Helper()
	old, seen := writeupBrain, &[]string{}
	t.Cleanup(func() { writeupBrain = old })
	writeupBrain = func(_ context.Context, system, user string) (string, error) {
		if !strings.Contains(system, "one hit of a scan") {
			return `{"verdict":"READY TO SUBMIT","good":["the answer"]}`, nil
		}
		*seen = append(*seen, user)
		return answer(user), nil
	}
	return seen
}

const hitWritten = `{"shown":true,"title":"Acme Mail admin API lists every account without a login","summary":"The admin API answers GET /users without a login.","steps":["Send GET /users.","Read the usernames."],"impact":"Anyone reads the account names."}`

func TestAScanHitHasFiveParts(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t)
	f := hitFinding(t, "k1", "critical", "nuclei", "https://mail.acme.example/users", nil)
	draft := withReport(f, true).Draft
	for _, want := range []string{"# Acme Mail User List Disclosure on mail.acme.example", "## Summary", "## Steps to reproduce", "## PoC", "## Impact", "GET /users HTTP/1.1\nHost: mail.acme.example\nUser-Agent: Test"} {
		if !strings.Contains(draft, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	if strings.Contains(draft, "Sink") {
		t.Error("it repeats what the template says about itself")
	}
	if t.Failed() {
		t.Log(draft)
	}

	// An AI writes it unasked, and it is not called checked.
	hitAI(t, func(string) string { return hitWritten })
	queueHitReports("scan-1", []*db.Finding{f, hitFinding(t, "k2", "low", "nuclei", "https://mail.acme.example/a", nil), hitFinding(t, "k3", "high", "exposure", "https://mail.acme.example/b.js", nil)})
	nextWriteup(t, f.ID, db.WriteupHit)
	if w, err := db.NextFindingWriteup(); w != nil || err != nil {
		t.Fatalf("also queued: %+v %v", w, err)
	}
	now, err := db.GetFinding(f.ID)
	if err != nil || !strings.HasPrefix(now.ReportMD, "# Acme Mail admin API lists every account without a login\n") || now.Title != f.Title || now.Severity != "critical" {
		t.Fatalf("%v %+v", err, now)
	}
	if v := fillWriteup(now, true); v == nil || v.Checked || v.Ready || v.Own {
		t.Errorf("view = %+v", v)
	}
	if writeupMissing(f.ID) == "" {
		t.Error("a report nobody checked makes a finding reportable")
	}
}

func TestAnAskedHitReportGetsTheAnswer(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t)
	var got []string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, fmt.Sprintf("%s %s %s", r.Method, r.URL.Path, r.UserAgent()))
		w.Header().Set("X-From", "acme")
		if status == http.StatusFound {
			w.Header().Set("Location", "/login")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`[{"username":"user01"}]`))
	}))
	defer srv.Close()
	oldURL := retestValidateURL
	oldClient := retestClient
	retestValidateURL, retestClient = func(string) error { return nil }, func() *http.Client { return &http.Client{} }
	t.Cleanup(func() { retestValidateURL, retestClient = oldURL, oldClient })

	asked := hitAI(t, func(string) string { return hitWritten })
	f := hitFinding(t, "k1", "high", "nuclei", srv.URL+"/users", nil)
	if err := askWriteup(f.ID, db.WriteupWrite, true); err != nil {
		t.Fatal(err)
	}
	nextWriteup(t, f.ID, db.WriteupWrite)
	now, _ := db.GetFinding(f.ID)
	if len(got) != 1 || got[0] != "GET /users Test" || !strings.Contains(now.ReportMD, "X-From: acme") || !strings.Contains(now.ReportMD, `[{"username":"user01"}]`) || !strings.Contains((*asked)[0], "user01") {
		t.Errorf("sent %v\n%s", got, now.ReportMD)
	}
	for _, no := range []string{"CVSS", "Recommendation", "Preconditions", "Severity"} {
		if strings.Contains(now.ReportMD, no) {
			t.Errorf("the report has %q", no)
		}
	}

	// Not the bug: it says so, keeps the finding's title, and follows no redirect.
	status = http.StatusFound
	hitAI(t, func(string) string { return `{"shown":false,"why_not":"It sends the visitor to a login page."}` })
	f = hitFinding(t, "k2", "high", "nuclei", srv.URL+"/admin", nil)
	_ = askWriteup(f.ID, db.WriteupWrite, true)
	nextWriteup(t, f.ID, db.WriteupWrite)
	now, _ = db.GetFinding(f.ID)
	if v := fillWriteup(now, true); v.Verdict != "DO NOT SUBMIT" || !strings.Contains(writeupMissing(f.ID), "login page") || now.Title != f.Title || len(got) != 2 {
		t.Errorf("%+v, sent %v, title %q", v, got, now.Title)
	}

	// Anything but a plain GET is not sent again.
	f = hitFinding(t, "k3", "high", "nuclei", srv.URL+"/write", func(ev *triage.Finding) {
		ev.Curl = "curl -X 'PUT' -d 'x=1' '" + srv.URL + "/write'"
	})
	hitAI(t, func(string) string { return hitWritten })
	_ = askWriteup(f.ID, db.WriteupWrite, true)
	nextWriteup(t, f.ID, db.WriteupWrite)
	if now, _ = db.GetFinding(f.ID); len(got) != 2 || !strings.Contains(now.ReportMD, "PUT /write HTTP/1.1") {
		t.Errorf("sent %v\n%s", got, now.ReportMD)
	}
}
