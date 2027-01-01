package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/brain"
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
	draft := withReport(f).Draft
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
	if v := fillWriteup(now); v == nil || v.Checked || v.Ready || v.Own {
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
		if r.URL.Path == "/no-such-page" {
			http.NotFound(w, r)
			return
		}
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
	noSuchPage(t)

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
	if v := fillWriteup(now); v.Verdict != "DO NOT SUBMIT" || !strings.Contains(writeupMissing(f.ID), "login page") || now.Title != f.Title || len(got) != 2 {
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

// onUnlimitedPlan makes OpenScale's Unlimited plan AutoAR's AI.
func onUnlimitedPlan(t *testing.T) {
	t.Helper()
	t.Setenv(brain.ProviderEnv, "openscale")
	t.Setenv("OPENSCALE_API_KEY", "sk-"+"openscale-plan-x1")
}

func TestUnlimitedAI(t *testing.T) {
	plan, balance := "sk-"+"openscale-plan-x1", "sk-"+"openscale-x2"
	for _, c := range []struct {
		provider, keys string
		want           bool
	}{{"openscale", plan, true}, {"openscale", plan + "\n" + plan + "2", true}, {"openscale", balance, false}, {"openscale", plan + "\n" + balance, false},
		{"openscale", "", false}, {"deepseek", plan, false}, {"", plan, false}} {
		t.Setenv(brain.ProviderEnv, c.provider)
		t.Setenv("OPENSCALE_API_KEY", c.keys)
		if got := unlimitedAI(); got != c.want {
			t.Errorf("%q with %d keys: %v", c.provider, len(strings.Fields(c.keys)), got)
		}
	}
}

// queuedHits empties the queue and says whose reports were in it, in their order.
func queuedHits(t *testing.T) (ids []int64) {
	t.Helper()
	for {
		w, err := db.NextFindingWriteup()
		if err != nil {
			t.Fatal(err)
		}
		if w == nil {
			return ids
		}
		if w.Ask != db.WriteupHit {
			t.Errorf("finding %d: %s", w.FindingID, w.Ask)
		}
		ids = append(ids, w.FindingID)
		_ = db.FinishFindingWriteup(w.FindingID, "")
	}
}

func TestAnUnlimitedPlanLooksAtEveryHit(t *testing.T) {
	huntTestDB(t)
	const at = "https://mail.acme.example/"
	low, info := hitFinding(t, "low", "low", "misconfig", at+"a", nil), hitFinding(t, "info", "info", "nuclei", at+"b", nil)
	high, medium := hitFinding(t, "high", "high", "js-secrets", at+"c.js", nil), hitFinding(t, "medium", "medium", "nuclei", at+"d", nil)
	list := []*db.Finding{low, info, high, medium, {ID: 999, Module: "hunt", Severity: "high", Source: "hunt"}}

	queueHitReports("scan-1", list)
	if got := queuedHits(t); !slices.Equal(got, []int64{medium.ID}) {
		t.Errorf("on a paid AI: %v, want only the template's hit %d", got, medium.ID)
	}
	onUnlimitedPlan(t)
	queueHitReports("scan-1", list)
	if got, want := queuedHits(t), []int64{high.ID, medium.ID, low.ID}; !slices.Equal(got, want) {
		t.Errorf("on the plan: %v, want %v", got, want)
	}

	// The caps of one scan: the worst ones stay.
	var many []*db.Finding
	for i := range hitReportsUnlimited + 4 {
		many = append(many, hitFinding(t, fmt.Sprint("many", i), "medium", "nuclei", at+fmt.Sprint("many/", i), nil))
	}
	many = append(many, hitFinding(t, "worst", "critical", "nuclei", at+"worst", nil))
	queueHitReports("scan-1", many)
	if got := queuedHits(t); len(got) != hitReportsUnlimited || got[0] != many[len(many)-1].ID {
		t.Errorf("%d queued on the plan", len(got))
	}
	t.Setenv(brain.ProviderEnv, "deepseek")
	queueHitReports("scan-1", many)
	if got := queuedHits(t); len(got) != hitReportsPerScan+hitReportsNew || got[0] != many[len(many)-1].ID {
		t.Errorf("%d queued on a paid AI, of a template nobody judged", len(got))
	}
	said := "false_positive"
	if err := db.UpdateFindingFields(many[0].ID, db.FindingEdit{BugStatus: &said}); err != nil {
		t.Fatal(err)
	}
	queueHitReports("scan-1", many)
	if got := queuedHits(t); len(got) != hitReportsPerScan {
		t.Errorf("%d queued on a paid AI, of a judged template", len(got))
	}
}

// noSuchPage gives the control requests of hits a name that the pretend servers know.
func noSuchPage(t *testing.T) {
	t.Helper()
	old := controlName
	t.Cleanup(func() { controlName = old })
	controlName = func() string { return "no-such-page" }
}

// hitAnswers has every request of a report answered by a pretend server, and says which were
// sent, apart from the control requests: those are answered with a 404.
func hitAnswers(t *testing.T) *[]string {
	t.Helper()
	var mu sync.Mutex
	noSuchPage(t)
	oldURL, oldClient, sent := retestValidateURL, retestClient, &[]string{}
	t.Cleanup(func() { retestValidateURL, retestClient = oldURL, oldClient })
	retestValidateURL, retestClient = func(string) error { return nil }, func() *http.Client {
		return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/no-such-page" {
				return &http.Response{StatusCode: 404, Status: "404 Not Found", Header: http.Header{}, Body: io.NopCloser(strings.NewReader("no such page"))}, nil
			}
			mu.Lock()
			*sent = append(*sent, r.Method+" "+r.URL.String())
			mu.Unlock()
			return &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{"X-From": {"acme"}}, Body: io.NopCloser(strings.NewReader(`[{"username":"user01"}]`))}, nil
		})}
	}
	return sent
}

func TestWhatTheAISaysAboutAHit(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t)
	onUnlimitedPlan(t)
	sent := hitAnswers(t)
	const at = "https://mail.acme.example/"
	const notThis = `{"shown":false,"why_not":"It is an example key."}`
	look := func(f *db.Finding, answer string) *db.Finding {
		t.Helper()
		hitAI(t, func(string) string { return answer })
		queueHitReports("scan-1", []*db.Finding{f})
		nextWriteup(t, f.ID, db.WriteupHit)
		return reportOf(t, f.ID)
	}

	// Of medium severity and up the plan asks for the answer the scan did not keep, once.
	f := look(hitFinding(t, "k1", "medium", "nuclei", at+"users", nil), hitWritten)
	if !slices.Equal(*sent, []string{"GET " + at + "users"}) || !strings.Contains(f.ReportMD, "user01") || f.AILook != db.LookConfirmed || f.AILookWhy != "" {
		t.Errorf("sent %v, %q %q\n%s", *sent, f.AILook, f.AILookWhy, f.ReportMD)
	}
	if f.BugStatus != "pending" || f.AI != nil || f.Status != "discovered" {
		t.Errorf("the AI set a label: %q %+v %q", f.BugStatus, f.AI, f.Status)
	}
	if f = look(hitFinding(t, "k2", "low", "nuclei", at+"low", nil), hitWritten); len(*sent) != 1 || f.AILook != db.LookUndecided {
		t.Errorf("a low one: sent %v, %q", *sent, f.AILook)
	}
	if f = look(hitFinding(t, "k3", "high", "nuclei", "https://careers.acme.example/out", nil), hitWritten); len(*sent) != 1 || f.AILook != db.LookUndecided {
		t.Errorf("out of scope: sent %v, %q", *sent, f.AILook)
	}
	if f = look(hitFinding(t, "k4", "high", "nuclei", at+"write", func(ev *triage.Finding) { ev.Curl = "curl -X 'PUT' -d 'x=1' '" + at + "write'" }), hitWritten); len(*sent) != 1 {
		t.Errorf("not a GET: sent %v", *sent)
	}

	// Not this bug: also when only the scan's own record says so. The label of a person stays.
	person := hitFinding(t, "k5", "high", "js-secrets", at+"app.js", func(ev *triage.Finding) { ev.Curl, ev.Response = "", `{"service":"Acme","key":"EXAMPLE"}` })
	confirmed := "confirmed"
	if err := db.UpdateFindingFields(person.ID, db.FindingEdit{BugStatus: &confirmed}); err != nil {
		t.Fatal(err)
	}
	f = look(person, notThis)
	if f.AILook != db.LookNotThisBug || f.AILookWhy != "It is an example key." || f.BugStatus != "confirmed" || !f.BugStatusSet || strings.Contains(f.Notes, writeupNotesLine) {
		t.Errorf("%q %q, status %q, notes %q", f.AILook, f.AILookWhy, f.BugStatus, f.Notes)
	}
	if v := fillWriteup(f); v == nil || v.Verdict != "DO NOT SUBMIT" || !strings.Contains(writeupMissing(f.ID), "It is an example key.") {
		t.Errorf("view = %+v", v)
	}
	// A look at a text that somebody wrote leaves it as it is.
	hitAI(t, func(string) string { return hitWritten })
	saveReport(t, f.ID, "# Mine\n\nPERSON-TEXT")
	runWriteups(t)
	if f = reportOf(t, f.ID); f.AILook != db.LookNotThisBug || f.AILookWhy != "It is an example key." || !strings.Contains(f.ReportMD, "PERSON-TEXT") {
		t.Errorf("after a check: %q %q", f.AILook, f.AILookWhy)
	}

	// The page and the tools filter by it and show it.
	_ = hitFinding(t, "k6", "high", "nuclei", at+"new", nil)
	r := gin.New()
	r.GET("/api/findings", apiListFindings)
	for value, want := range map[string]float64{"confirmed": 1, "not_this_bug": 1, "not_looked": 1, "undecided": 3} {
		if code, out := coverageDo(t, r, http.MethodGet, "/api/findings?brief=1&ai_look="+value, nil); code != 200 || out["total"] != want {
			t.Errorf("%s: %d, %v findings, want %v", value, code, out["total"], want)
		}
	}
	if code, _ := coverageDo(t, r, http.MethodGet, "/api/findings?ai_look=nope", nil); code != http.StatusBadRequest {
		t.Errorf("an unknown one: %d", code)
	}
	for tool, args := range map[string]map[string]any{"list_findings": {"ai_look": "not_this_bug"}, "get_finding": {"id": float64(f.ID)}} {
		if out := mcpOK(t, mcpCallTool(tool, args)); !strings.Contains(out, `"ai_look": "not_this_bug"`) || !strings.Contains(out, `"ai_look_why": "It is an example key."`) {
			t.Errorf("%s: %s", tool, out)
		}
	}
}

// What is in the queue when the plan ends costs nothing on the AI that comes after it.
func TestQueuedHitsAfterThePlan(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t)
	onUnlimitedPlan(t)
	f := hitFinding(t, "k1", "low", "misconfig", "https://mail.acme.example/a", nil)
	queueHitReports("scan-1", []*db.Finding{f})
	t.Setenv(brain.ProviderEnv, "deepseek")
	asked := hitAI(t, func(string) string { return hitWritten })
	nextWriteup(t, f.ID, db.WriteupHit)
	if now := reportOf(t, f.ID); len(*asked) != 0 || now.ReportMD != "" || now.AILook != "" {
		t.Errorf("asked %d times, %q", len(*asked), now.ReportMD)
	}
}

// An agent that wants the report of a hit that is still in the queue asks for it, and so gets
// it before the hits nobody asked for.
func TestAnAgentAsksForAWaitingHit(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t)
	onUnlimitedPlan(t)
	hitAnswers(t)
	hitAI(t, func(string) string { return hitWritten })
	const at = "https://mail.acme.example/"
	worse, f := hitFinding(t, "k1", "critical", "nuclei", at+"a", nil), hitFinding(t, "k2", "low", "nuclei", at+"b", nil)
	queueHitReports("scan-1", []*db.Finding{worse, f})
	done := make(chan map[string]any, 1)
	go func() {
		done <- mcpCallToolRole(mcpRoleMember, "write_finding_report", map[string]any{"id": float64(f.ID)})
	}()
	for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
		if w, err := db.GetFindingWriteup(f.ID); err == nil && w.Ask == db.WriteupWrite {
			break
		}
		if time.Now().After(end) {
			t.Fatal("it was not asked for")
		}
	}
	nextWriteup(t, f.ID, db.WriteupWrite)
	if out := mcpOK(t, <-done); !strings.Contains(out, "# Acme Mail admin API lists every account without a login") {
		t.Error(out)
	}
	nextWriteup(t, worse.ID, db.WriteupHit)
}

// Three reports are written side by side on the plan and one otherwise, a finding never twice
// at once, and what somebody asks for comes before the hits.
func TestReportsSideBySide(t *testing.T) {
	for _, c := range []struct {
		name string
		plan bool
		most int
	}{{"on the plan", true, writeupsAtOnce}, {"on a paid AI", false, 1}} {
		t.Run(c.name, func(t *testing.T) {
			huntTestDB(t)
			newFakeEngine(t)
			hitAnswers(t)
			t.Setenv(brain.ProviderEnv, "deepseek")
			if c.plan {
				onUnlimitedPlan(t)
			}
			var mu sync.Mutex
			now, peak, order := map[string]int{}, 0, []string{}
			began, release := make(chan string, 100), make(chan struct{})
			old := writeupBrain
			t.Cleanup(func() { writeupBrain = old })
			writeupBrain = func(ctx context.Context, system, user string) (string, error) {
				if !strings.Contains(system, "one hit of a scan") {
					return `{"verdict":"READY TO SUBMIT","good":["the answer"]}`, nil
				}
				_, name, _ := strings.Cut(user, "Address: https://mail.acme.example/")
				name, _, _ = strings.Cut(name, "\n")
				mu.Lock()
				now[name]++
				order = append(order, name)
				if now[name] > 1 {
					t.Errorf("%s has two turns at once", name)
				}
				peak = max(peak, len(now))
				unasked := name != "asked" && !slices.Contains(order[:len(order)-1], name)
				if only := ctx.Value(noFallback{}) != nil; only != (c.plan && unasked) {
					t.Errorf("%s: only the plan answers: %v", name, only)
				}
				mu.Unlock()
				began <- name
				<-release
				mu.Lock()
				delete(now, name)
				mu.Unlock()
				return hitWritten, nil
			}
			var hits []*db.Finding
			for i := range 6 {
				hits = append(hits, hitFinding(t, fmt.Sprint("k", i), "high", "nuclei", fmt.Sprint("https://mail.acme.example/", i), nil))
			}
			asked := hitFinding(t, "asked", "low", "nuclei", "https://mail.acme.example/asked", nil)
			queueHitReports("scan-1", hits)
			ctx, stop := context.WithCancel(context.Background())
			ended := make(chan struct{})
			go func() { defer close(ended); writeQueued(ctx) }()
			defer func() { stop(); <-ended }()
			for range c.most {
				<-began
			}
			// The first one is asked for again in its turn, and a person asks for another one.
			for _, id := range []int64{hits[0].ID, asked.ID} {
				if err := askWriteup(id, db.WriteupWrite, false); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case name := <-began:
				t.Errorf("%s began too: more than %d at once", name, c.most)
			case <-time.After(300 * time.Millisecond):
			}
			close(release)
			for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
				open := 0
				for _, f := range append(slices.Clone(hits), asked) {
					if w, err := db.GetFindingWriteup(f.ID); err != nil || w == nil || w.State != "" {
						open++
					}
				}
				if open == 0 {
					break
				}
				if time.Now().After(end) {
					t.Fatalf("%d reports are not written", open)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if peak != c.most || len(order) != 8 {
				t.Errorf("%d at once, want %d; %v", peak, c.most, order)
			}
			if at := slices.Index(order, "asked"); at < 0 || at > c.most+2 {
				t.Errorf("the one somebody asked for came at place %d: %v", at+1, order)
			}
		})
	}
}
