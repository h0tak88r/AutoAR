package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

func TestSubmissionsNews(t *testing.T) {
	s := db.PlatformSubmission{State: "needs-more-info", Severity: "high"}
	for want, c := range map[string]db.SubmissionChange{
		"new → *needs more info* (high)": {Submission: s, Moved: true, From: "new", FromSeverity: "high"},
		"*needs more info* (high)":       {Submission: s, Moved: true},
		"severity medium → *high*":       {Submission: s, Rated: true, From: "new", FromSeverity: "medium"},
		"severity *high*":                {Submission: s, Rated: true, From: "new"},
		"pending program review → *needs more info*, severity medium → *high*, *bounty awarded*": {Submission: s, Moved: true, Rated: true, Awarded: true, From: "pending_program_review", FromSeverity: "medium"},
	} {
		if got := submissionsNews(c, "*"); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// A message leads to the finding with the report, and names no amount.
func TestSubmissionsAnnounceLinksTheFinding(t *testing.T) {
	dbtest.Open(t)
	f := &db.Finding{Title: "IDOR", Severity: "low", Status: "submitted", ReportRef: "https://hackerone.com/reports/2401337"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ id, link string }{{"2401337", fmt.Sprintf("/findings?id=%d", f.ID)}, {"2401338", "/findings?view=submissions"}} {
		submissionsAnnounce(db.SubmissionChange{Awarded: true, Submission: db.PlatformSubmission{Platform: "h1", ReportID: c.id, Title: "IDOR in orders", Program: "Example", State: "triaged", Bounty: 777, Currency: "USD"}})
		list, _, err := db.ListNotifications(1)
		if err != nil || len(list) != 1 {
			t.Fatalf("%v, %v", list, err)
		}
		if n := list[0]; n.Link != c.link || n.Title != "HackerOne report: bounty awarded" || n.Body != "Example · IDOR in orders" {
			t.Errorf("message %+v, want the link %s", n, c.link)
		}
	}
}

// The people on a report and the reports of teammates come from the single reports.
func TestSubmissionsReadSingleReports(t *testing.T) {
	const listed = `{"id":"%s","type":"report","attributes":{"title":"IDOR","state":"triaged","created_at":"2026-01-01T10:00:00Z","last_activity_at":"%s"},
		"relationships":{"reporter":{"data":{"type":"user","attributes":{"username":"hunter0"}}},"severity":{"data":{"attributes":{"rating":"high"}}}}}`
	person := func(name string) string {
		return `{"data":{"type":"user","attributes":{"username":"` + name + `"}}}`
	}
	joined := func(at, name string) string {
		return `{"type":"activity-report-collaborator-joined","attributes":{"created_at":"` + at + `"},"relationships":{"actor":` + person(name) + `}}`
	}
	activity, friendState, asked := "2026-01-02T10:00:00Z", "new", []string{}
	h1 := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/hackers/reports/") {
			asked = append(asked, strings.TrimPrefix(r.URL.Path, "/v1/hackers/reports/"))
		}
		switch r.URL.Path {
		case "/v1/hackers/me/reports":
			_, _ = fmt.Fprintf(w, `{"data":[`+listed+`,`+listed+`],"links":{}}`, "1000001", activity, "1000002", "2026-01-02T10:00:00Z")
		case "/v1/hackers/me":
			_, _ = w.Write([]byte(person("Hunter0")))
		case "/v1/hackers/payments/earnings":
			earning := func(kind, report string) string {
				return `{"type":"` + kind + `","relationships":{"bounty":{"data":{"relationships":{"report":{"data":{"id":"` + report + `","type":"report"}}}}}}}`
			}
			_, _ = w.Write([]byte(`{"data":[` + earning("earning-bounty-earned", "1000001") + `,` + earning("earning-bounty-earned", "1000005") + `,` + earning("earning-retest-completed", "1000009") + `]}`))
		case "/v1/hackers/reports/1000005": // a teammate's with a bounty, that nothing here has a link to
			_, _ = w.Write([]byte(`{"data":{"id":"1000005","attributes":{"title":"RCE","state":"resolved","created_at":"2026-01-01T10:00:00Z"},"relationships":{"reporter":` + person("noor") + `,
				"program":{"data":{"attributes":{"handle":"example"}}},"activities":{"data":[` + joined("2026-01-02T00:00:00Z", "hunter0") + `,` + joined("2026-01-02T00:00:00Z", "mia") + `]}}}}`))
		case "/v1/hackers/reports/1000001":
			_, _ = w.Write([]byte(`{"data":{"id":"1000001","attributes":{"title":"IDOR","state":"triaged"},"relationships":{"reporter":` + person("hunter0") + `,"activities":{"data":[` +
				joined("2026-01-03T00:00:00Z", "noor") + `,` + joined("2026-01-02T00:00:00Z", "mia") + `,` + joined("2026-01-04T00:00:00Z", "MIA") + `,
				{"type":"activity-report-collaborator-invited","relationships":{"actor":` + person("hunter0") + `}},{"type":"activity-comment","relationships":{"actor":` + person("triager") + `}}]}}}}`))
		case "/v1/hackers/reports/1000002":
			_, _ = w.Write([]byte(`{"data":{"id":"1000002","attributes":{"title":"IDOR","state":"triaged"},"relationships":{"reporter":` + person("hunter0") + `}}}`))
		case "/v1/hackers/reports/1000003": // a teammate's
			_, _ = w.Write([]byte(`{"data":{"id":"1000003","attributes":{"title":"SSRF","state":"` + friendState + `","created_at":"2026-01-01T10:00:00Z"},"relationships":{"reporter":` + person("mia") + `,
				"severity":{"data":{"attributes":{"rating":"critical"}}},"activities":{"data":[` + joined("2026-01-02T00:00:00Z", "hunter0") + `]}}}}`))
		default:
			http.Error(w, "no", http.StatusNotFound)
		}
	}
	changes := withSubmissionFakes(t, h1, http.NotFound, map[string][]accounts.Account{"h1": {{Label: "main", Username: "api-name", Token: "tok"}}})
	finding := func(report string) int64 {
		t.Helper()
		f := &db.Finding{Title: "bug " + report, Severity: "low", Status: "submitted", Platform: "h1", ReportRef: "https://hackerone.com/reports/" + report}
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	mine, friends, secret := finding("1000001"), finding("1000003"), finding("1000004")
	is := func(id int64, want string) {
		t.Helper()
		f, err := db.GetFinding(id)
		if err != nil {
			t.Fatal(err)
		}
		got := f.Severity
		if attachCollabs(f); f.Collab != nil {
			got += " " + f.Collab.PlatformStatus
			for _, p := range f.Collab.Collaborators {
				got += " " + p.Name
			}
		}
		if got != want {
			t.Errorf("%s is %q, want %q", f.Title, got, want)
		}
	}
	sync := func(want ...string) {
		t.Helper()
		asked = nil
		if !runSubmissionsSync() {
			t.Fatal("no sync")
		}
		if !slices.Equal(asked, want) {
			t.Errorf("read the reports %v, want %v", asked, want)
		}
	}
	sync("1000003", "1000004", "1000005", "1000002", "1000001") // the teammates' first
	made, _, err := db.ListFindings(db.FindingFilter{Finder: "reports"})
	if err != nil || len(made) != 2 {
		t.Fatalf("findings made of reports: %d, %v; want 1000002 and 1000005", len(made), err)
	}
	for _, f := range made {
		attachCollabs(f)
		got := fmt.Sprintf("%s %s %s %s by %s, we are %s, with %v", f.Title, f.Status, f.Program, f.Collab.PlatformStatus, f.Collab.Reporter, f.Collab.Me, f.Collab.Collaborators)
		want := map[string]string{
			"https://hackerone.com/reports/1000002": "IDOR submitted  triaged by hunter0, we are hunter0, with []",
			"https://hackerone.com/reports/1000005": "RCE resolved example resolved by noor, we are Hunter0, with [{noor 0} {mia 0}]",
		}[f.ReportRef]
		if !strings.EqualFold(got, want) {
			t.Errorf("%s is %q, want %q", f.ReportRef, got, want)
		}
	}
	is(mine, "high triaged mia noor")
	is(friends, "critical submitted mia")
	is(secret, "low")
	if len(*changes) != 0 {
		t.Fatalf("old reports announced: %+v", *changes)
	}

	friendState = "resolved" // the list never says this
	sync("1000003")
	is(friends, "critical resolved mia")
	if len(*changes) != 1 || !(*changes)[0].Moved || (*changes)[0].Submission.ReportID != "1000003" || (*changes)[0].From != "new" {
		t.Fatalf("changes = %+v", *changes)
	}
	sync() // a closed one is not asked again so soon

	activity = time.Now().Add(time.Hour).UTC().Format(time.RFC3339) // something happened in it
	sync("1000001")
	is(mine, "high triaged mia noor")
}

// HackerOne asking to slow down ends the reading, the next sync goes on.
func TestSubmissionsStopWhenHackerOneIsBusy(t *testing.T) {
	asked := 0
	h1 := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/hackers/me/reports":
			_, _ = w.Write([]byte(`{"data":[{"id":"1000001","attributes":{"title":"a","state":"new"}},{"id":"1000002","attributes":{"title":"b","state":"new"}}],"links":{}}`))
		case "/v1/hackers/me":
			_, _ = w.Write([]byte(`{"data":{"attributes":{"username":"me"}}}`))
		default:
			asked++
			http.Error(w, "slow down", http.StatusTooManyRequests)
		}
	}
	withSubmissionFakes(t, h1, http.NotFound, map[string][]accounts.Account{"h1": {{Label: "main", Username: "me", Token: "tok"}}})
	runSubmissionsSync()
	runSubmissionsSync()
	if asked != 2 {
		t.Errorf("asked %d times in two syncs, want once in each", asked)
	}
}

// One report HackerOne has trouble with, or one account that fails, does not hold up the rest.
func TestSubmissionsGoOnPastTrouble(t *testing.T) {
	broken, asked := map[string]bool{"2000001": true}, []string{}
	list := `{"data":[{"id":"1000001","attributes":{"title":"a","state":"new"}}],"links":{}}`
	h1 := func(w http.ResponseWriter, r *http.Request) {
		user, _, _ := r.BasicAuth()
		id := strings.TrimPrefix(r.URL.Path, "/v1/hackers/reports/")
		switch {
		case user == "gone":
			http.Error(w, "no", http.StatusUnauthorized)
		case r.URL.Path == "/v1/hackers/me/reports":
			_, _ = w.Write([]byte(list))
		case r.URL.Path == "/v1/hackers/me":
			_, _ = w.Write([]byte(`{"data":{"attributes":{"username":"me"}}}`))
		case r.URL.Path == "/v1/hackers/payments/earnings":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case broken[id]:
			asked = append(asked, id)
			http.Error(w, "trouble", http.StatusInternalServerError)
		default:
			asked = append(asked, id)
			_, _ = fmt.Fprintf(w, `{"data":{"id":"%s","attributes":{"title":"b","state":"triaged"},"relationships":{"reporter":{"data":{"attributes":{"username":"mia"}}}}}}`, id)
		}
	}
	withSubmissionFakes(t, h1, http.NotFound, map[string][]accounts.Account{"h1": {{Label: "old", Username: "gone", Token: "t"}, {Label: "main", Username: "me", Token: "t"}}})
	// A report of the account that fails now, from when it worked: nobody else's.
	if _, err := db.UpsertPlatformSubmissions([]db.PlatformSubmission{{Platform: "h1", ReportID: "3000001", Account: "old", Title: "c", State: "new"}}); err != nil {
		t.Fatal(err)
	}
	for _, report := range []string{"2000001", "2000002", "3000001"} {
		if err := db.CreateFinding(&db.Finding{Title: "bug " + report, Severity: "low", Status: "submitted", Platform: "h1", ReportRef: "https://hackerone.com/reports/" + report}); err != nil {
			t.Fatal(err)
		}
	}
	sync := func(want ...string) {
		t.Helper()
		asked = nil
		runSubmissionsSync()
		if !slices.Equal(asked, want) {
			t.Errorf("read the reports %v, want %v", asked, want)
		}
	}
	sync("2000001", "2000002", "1000001")
	sync("2000002") // the broken one rests; an open one of a teammate is read every time

	// Without a report of one's own the teammates' are read too. And trouble with
	// everything is HackerOne's.
	list = `{"data":[],"links":{}}`
	h1NotBefore = map[string]time.Time{}
	sync("1000001", "2000001", "2000002")
	broken = map[string]bool{"1000001": true, "2000001": true, "2000002": true, "2000003": true}
	if err := db.CreateFinding(&db.Finding{Title: "bug", Severity: "low", Status: "submitted", Platform: "h1", ReportRef: "https://hackerone.com/reports/2000003"}); err != nil {
		t.Fatal(err)
	}
	h1NotBefore = map[string]time.Time{}
	sync("1000001", "2000001", "2000002")
	sync("2000003")
}

// withSubmissionFakes points every platform at fakes and returns the
// state changes the sync announced.
func withSubmissionFakes(t *testing.T, h1, ywh http.HandlerFunc, accts map[string][]accounts.Account) *[]db.SubmissionChange {
	t.Helper()
	dbtest.Open(t)
	h1Srv := httptest.NewServer(h1)
	ywhSrv := httptest.NewServer(ywh)
	t.Cleanup(h1Srv.Close)
	t.Cleanup(ywhSrv.Close)
	oldH1, oldYWH, oldLogin, oldAcc, oldNotify := submissionsH1Base, submissionsYWHBase, submissionsYWHLogin, submissionsAccounts, submissionsNotify
	oldList, oldEngs := submissionsBCList, submissionsBCEngs
	submissionsH1Base, submissionsYWHBase = h1Srv.URL, ywhSrv.URL
	submissionsYWHLogin = func(email, _, _ string) (string, error) { return "jwt-" + email, nil }
	submissionsAccounts = func(p string) []accounts.Account { return accts[p] }
	var changes []db.SubmissionChange
	submissionsNotify = func(c db.SubmissionChange) { changes = append(changes, c) }
	oldPause := submissionsH1Pause
	submissionsH1Pause, h1NotBefore = 0, map[string]time.Time{}
	ywhJWTMu.Lock()
	ywhJWTCache = map[string]ywhJWT{}
	ywhJWTMu.Unlock()
	t.Cleanup(func() {
		submissionsH1Pause = oldPause
		submissionsH1Base, submissionsYWHBase, submissionsYWHLogin, submissionsAccounts, submissionsNotify = oldH1, oldYWH, oldLogin, oldAcc, oldNotify
		submissionsBCList, submissionsBCEngs = oldList, oldEngs
	})
	return &changes
}

func TestSubmissionsSyncAllPlatforms(t *testing.T) {
	h1State := "triaged"
	h1 := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/hackers/me/reports" || r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"101","type":"report","attributes":{"title":"IDOR in example.com","state":"` + h1State + `",
			"created_at":"2026-11-01T10:00:00Z","last_activity_at":"2026-12-01T10:00:00Z"},
			"relationships":{"program":{"data":{"attributes":{"handle":"example","name":"Example"}}},
			"severity":{"data":{"attributes":{"rating":"high"}}},"weakness":{"data":{"attributes":{"name":"IDOR"}}},
			"bounties":{"data":[{"attributes":{"amount":"500.0","bonus_amount":"50.0","awarded_currency":"usd"}}]}}}],"links":{}}`))
	}
	ywhCalls := 0
	ywh := func(w http.ResponseWriter, r *http.Request) {
		ywhCalls++
		if r.Header.Get("Authorization") != "Bearer jwt-me@example.com" {
			http.Error(w, "no", 401)
			return
		}
		if r.URL.Path == "/user" {
			_, _ = w.Write([]byte(`{"username":"hunter-me"}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"id":555,"title":"SSRF","hunter":{"username":"mia"},"status":{"workflow_state":"accepted"},"reward":15000,"currency":"eur",
			"program":{"title":"Example YWH","slug":"example-ywh"},"cvss":{"criticity":"medium"},"bug_type":{"name":"SSRF"},
			"created_at":"2026-10-01T00:00:00+00:00"}],"pagination":{"nb_pages":1}}`))
	}
	changes := withSubmissionFakes(t, h1, ywh, map[string][]accounts.Account{
		"h1":  {{Label: "main", Username: "me", Token: "tok"}},
		"ywh": {{Label: "me", Email: "me@example.com", Password: "pw", MoneyShare: 100}, {Label: "friend", Email: "friend@example.com", Password: "pw", MoneyShare: 0}},
		"bc":  {{Label: "bc", Token: "AbCdEfGhIj:" + strings.Repeat("x", 20)}},
	})
	submissionsBCList = func(string) ([]bugcrowd.Submission, error) {
		return []bugcrowd.Submission{{ID: "bc-1", EngagementID: "e1", Title: "XSS", State: "unresolved", Severity: "p3_moderate",
			NeedsAction: true, LastActivityAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), URL: "https://bugcrowd.com/submissions/bc-1"}}, nil
	}
	submissionsBCEngs = func(string) ([]bugcrowd.Engagement, error) {
		return []bugcrowd.Engagement{{ID: "e1", Code: "example-bc", Name: "Example BC"}}, nil
	}

	finding := &db.Finding{Title: "IDOR", Severity: "low", Status: "submitted", Platform: "h1", ReportRef: "https://hackerone.com/reports/101"}
	if err := db.CreateFinding(finding); err != nil {
		t.Fatal(err)
	}
	answered := func(answer, report string) {
		t.Helper()
		f, err := db.GetFinding(finding.ID)
		if err != nil {
			t.Fatal(err)
		}
		if attachCollabs(f); f.ReportState != report || f.Collab == nil || f.Collab.PlatformStatus != answer {
			t.Errorf("the finding with that report is %s, %+v; want %s, %s", f.ReportState, f.Collab, report, answer)
		}
	}
	if !runSubmissionsSync() {
		t.Fatal("sync did not run")
	}
	answered("paid", "accepted") // there is a bounty
	rows, err := db.ListPlatformSubmissions()
	if err != nil || len(rows) != 3 {
		t.Fatalf("rows = %+v, %v; want h1, bc and ywh (the 0%% share account is not read)", rows, err)
	}
	by := map[string]db.PlatformSubmission{}
	for _, r := range rows {
		by[r.Platform] = r
	}
	if h := by["h1"]; h.Title != "IDOR in example.com" || h.Status != "triaged" || h.Program != "Example" || h.ProgramHandle != "example" ||
		h.Severity != "high" || h.Weakness != "IDOR" || h.Bounty != 550 || h.Currency != "USD" || h.URL != "https://hackerone.com/reports/101" {
		t.Errorf("h1 row = %+v", h)
	}
	if b := by["bc"]; b.Status != "triaged" || b.Program != "Example BC" || b.Severity != "P3" || !b.NeedsAction || b.LastActivityAt == 0 {
		t.Errorf("bc row = %+v", b)
	}
	if y := by["ywh"]; y.State != "accepted" || y.Status != "triaged" || y.Bounty != 150 || y.Currency != "EUR" || y.Program != "Example YWH" || y.Severity != "medium" ||
		y.Reporter != "mia" || y.Me != "hunter-me" || !slices.Equal(y.People, []string{"mia"}) {
		t.Errorf("ywh row = %+v", y)
	}
	if len(*changes) != 0 {
		t.Fatalf("first sync announced %d changes, want none", len(*changes))
	}

	// The report moves on HackerOne: one announced change; the YesWeHack
	// login is reused, not repeated.
	h1State = "informative"
	runSubmissionsSync()
	answered("informative", "rejected")
	if len(*changes) != 1 || (*changes)[0].From != "triaged" || (*changes)[0].Submission.State != "informative" {
		t.Fatalf("changes = %+v, want h1 triaged -> informative", *changes)
	}
	if ywhCalls != 4 {
		t.Errorf("ywh calls = %d, want whose account it is and one page per sync", ywhCalls)
	}
}

func TestSubmissionsListHidesBountyFromMembers(t *testing.T) {
	withSubmissionFakes(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) },
		func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) }, nil)
	if _, err := db.UpsertPlatformSubmissions([]db.PlatformSubmission{{Platform: "h1", ReportID: "1", Title: "t", State: "resolved", Bounty: 918273645, Currency: "USD", SubmittedAt: 5}}); err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	for _, role := range []string{"admin", "member"} {
		r := gin.New()
		r.Use(func(c *gin.Context) { c.Set("auth_role", role) })
		r.GET("/api/submissions", apiListSubmissions)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/submissions", nil))
		var out struct {
			Items      []db.PlatformSubmission `json:"items"`
			ShowBounty bool                    `json:"show_bounty"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Items) != 1 {
			t.Fatalf("%s: %s", role, w.Body.String())
		}
		admin := role == "admin"
		if out.ShowBounty != admin || (out.Items[0].Bounty == 918273645) != admin || strings.Contains(w.Body.String(), "918273645") != admin {
			t.Errorf("%s sees bounty=%v show=%v; members must not see amounts", role, out.Items[0].Bounty, out.ShowBounty)
		}
	}
	if memberAdminOnlyPath(http.MethodGet, "/api/submissions") || memberAdminOnlyPath(http.MethodPost, "/api/submissions/sync") {
		t.Error("members must be able to read and sync submissions")
	}
}

func TestSubmissionsBugcrowdWithoutAPITokenSaysSo(t *testing.T) {
	accts := map[string][]accounts.Account{"bc": {{Label: "old", Token: "session-cookie-value"}, {Label: "older", Email: "b@example.com", Password: "pw"}}}
	withSubmissionFakes(t, nil, nil, accts)
	submissionsBCList = func(string) ([]bugcrowd.Submission, error) { return []bugcrowd.Submission{{ID: "bc-1"}}, nil }
	submissionsBCEngs = func(string) ([]bugcrowd.Engagement, error) { return nil, nil }
	says := func(when string, read int, names string) {
		t.Helper()
		rows, n, err := fetchBCSubmissions()
		if len(rows) != read || n != read || err == nil || !strings.Contains(err.Error(), "no API token for "+names+", so") {
			t.Fatalf("%s: rows=%v n=%d err=%v; want %d read and a hint to add an API token for %s", when, rows, n, err, read, names)
		}
	}
	says("no account has one", 0, "old, older")
	accts["bc"][0].Token = "AbCdEfGhIj:" + strings.Repeat("x", 20)
	says("the other account has one", 1, "older")
	accts["bc"] = accts["bc"][:1]
	if rows, n, err := fetchBCSubmissions(); len(rows) != 1 || n != 1 || err != nil {
		t.Fatalf("every account has one: rows=%v n=%d err=%v", rows, n, err)
	}
}

func TestMapCantinaSubmissionState(t *testing.T) {
	cases := map[string]string{
		"new": "submitted", "in_review": "triaged", "disputed": "triaged",
		"confirmed": "resolved", "acknowledged": "resolved", "fixed": "resolved",
		"duplicate": "duplicate", "rejected": "na", "spam": "na", "withdrawn": "na",
		"weird": "", "": "",
	}
	for in, want := range cases {
		if got := mapCantinaSubmissionState(in); got != want {
			t.Errorf("mapCantinaSubmissionState(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestFetchCantinaSubmissions walks the repos → me → findings path and checks
// the reviewer filter (a repo where the account is only a client is skipped)
// and the author filter (another participant's finding is not imported).
func TestParseCantinaReward(t *testing.T) {
	cases := map[string]float64{
		"":          0,
		"1500":      1500,
		"1,500":     1500,
		"$2,000.50": 2000.50,
		"1.5 ETH":   1.5,
		"500 USDC":  500,
		"USDC 750":  750,
		"n/a":       0, // no number → 0, not a number
		"pending":   0,
	}
	for in, want := range cases {
		if got := parseCantinaReward(in); got != want {
			t.Errorf("parseCantinaReward(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestFetchCantinaSubmissions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ct-key" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/repositories" && r.URL.Query().Get("role") == "reviewer":
			_, _ = w.Write([]byte(`[{"id":"r1","name":"acme-audit","currencyCode":"usdc","company":{"name":"Acme"}},
				{"id":"r2","name":"other-contest","currencyCode":"usdc"}]`))
		case r.URL.Path == "/repositories/r1/me":
			_, _ = w.Write([]byte(`{"id":"u1","role":"reviewer"}`))
		case r.URL.Path == "/repositories/r2/me":
			_, _ = w.Write([]byte(`{"id":"u1","role":"client"}`)) // not a reviewer here → skipped
		case r.URL.Path == "/repositories/r1/findings":
			_, _ = w.Write([]byte(`{"findings":[
				{"id":"f1","number":1,"title":"Reentrancy in withdraw()","status":"confirmed","severity":"high","reward":"1,500 USDC","createdAt":"2026-11-01T10:00:00Z","createdBy":{"id":"u1"}},
				{"id":"f2","number":2,"title":"Another researcher's finding","status":"new","severity":"low","reward":"","createdAt":"2026-11-02T10:00:00Z","createdBy":{"id":"u2"}}
			],"nextValue":""}`))
		default:
			http.Error(w, "unexpected "+r.URL.Path, http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	oldBase, oldAcc := submissionsCantinaBase, submissionsAccounts
	submissionsCantinaBase = srv.URL
	submissionsAccounts = func(p string) []accounts.Account {
		if p == "cantina" {
			return []accounts.Account{{Label: "ct", Token: "ct-key"}}
		}
		return nil
	}
	t.Cleanup(func() { submissionsCantinaBase, submissionsAccounts = oldBase, oldAcc })

	rows, n, err := fetchCantinaSubmissions()
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v; want 1 account, no error", n, err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%+v; want only the account's own finding f1 (not f2, not the client repo r2)", rows)
	}
	s := rows[0]
	if s.Platform != "cantina" || s.ReportID != "f1" || s.Title != "Reentrancy in withdraw()" ||
		s.State != "confirmed" || s.Status != "resolved" || s.Severity != "high" ||
		s.Bounty != 1500 || s.Currency != "USDC" || s.Program != "Acme — acme-audit" ||
		s.ProgramHandle != "acme-audit" || s.SubmittedAt == 0 {
		t.Errorf("row = %+v", s)
	}
}
