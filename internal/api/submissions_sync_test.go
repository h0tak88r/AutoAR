package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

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
	ywhJWTMu.Lock()
	ywhJWTCache = map[string]ywhJWT{}
	ywhJWTMu.Unlock()
	t.Cleanup(func() {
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
		_, _ = w.Write([]byte(`{"items":[{"id":555,"title":"SSRF","status":{"workflow_state":"accepted"},"reward":15000,"currency":"eur",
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
	answered("triaged", "accepted")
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
	if y := by["ywh"]; y.State != "accepted" || y.Status != "triaged" || y.Bounty != 150 || y.Currency != "EUR" || y.Program != "Example YWH" || y.Severity != "medium" {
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
	if ywhCalls != 2 {
		t.Errorf("ywh calls = %d, want one page per sync", ywhCalls)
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
	withSubmissionFakes(t, nil, nil, map[string][]accounts.Account{"bc": {{Label: "old", Token: "session-cookie-value"}}})
	rows, n, err := fetchBCSubmissions()
	if len(rows) != 0 || n != 0 || err == nil || !strings.Contains(err.Error(), "API token") {
		t.Fatalf("rows=%v n=%d err=%v; want a hint to add an API token", rows, n, err)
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
