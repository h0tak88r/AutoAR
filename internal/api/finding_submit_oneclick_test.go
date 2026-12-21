package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// fakeSubmitAPI stands in for a platform's researcher submission API. It records
// the Authorization header and request body of every POST and replies with a
// created report. It points submitAPIBases[platform] at itself for the test.
type fakeSubmitAPI struct {
	authSeen []string
	bodySeen []map[string]any
	pathSeen []string
}

func newFakeSubmitAPI(t *testing.T, platform string, status int, respBody string) *fakeSubmitAPI {
	t.Helper()
	f := &fakeSubmitAPI{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.authSeen = append(f.authSeen, r.Header.Get("Authorization"))
		f.pathSeen = append(f.pathSeen, r.URL.Path)
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		f.bodySeen = append(f.bodySeen, m)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, respBody)
	}))
	t.Cleanup(srv.Close)
	old := submitAPIBases[platform]
	submitAPIBases[platform] = srv.URL
	t.Cleanup(func() { submitAPIBases[platform] = old })
	return f
}

// oneClickRouter is findingsRouter plus the one-click submit route.
func oneClickRouter() *gin.Engine {
	r := findingsRouter()
	r.POST("/api/findings/:id/submit-api", apiFindingSubmitAPI)
	return r
}

func newSubmittableFinding(t *testing.T, platform, program string) *db.Finding {
	t.Helper()
	f := &db.Finding{Title: "IDOR in /api/v2/invoices", Host: "app.example.com", Platform: platform,
		Program: program, Severity: "high", Status: "drafted", FKey: "fk-" + platform + "-" + program}
	if err := db.CreateFinding(f); err != nil {
		t.Fatalf("create finding: %v", err)
	}
	if err := db.UpdateFindingReport(f.ID, "## Steps\n1. curl https://app.example.com/api/v2/invoices/42"); err != nil {
		t.Fatalf("report: %v", err)
	}
	return f
}

// A confirmed submit files the report, records it in platform_submissions and
// marks the finding submitted — and the resolved token never lands in the
// stored record, the finding, or the audit log.
func TestOneClickSubmitRecordsAndHidesToken(t *testing.T) {
	withTestSQLite(t)
	const secret = "ywh_live_SHOULD_NEVER_BE_STORED_7bd21"
	t.Setenv("YWH_SUBMIT_TOK_TEST", secret)
	// The Settings value is a placeholder, resolved to the real token only at
	// submit time (never stored raw).
	if err := db.SetSetting("YWH_SUBMIT_API_TOKEN", "{env:YWH_SUBMIT_TOK_TEST}"); err != nil {
		t.Fatal(err)
	}
	api := newFakeSubmitAPI(t, "ywh", 201, `{"id":"R-77421","url":"https://yeswehack.com/user/reports/R-77421"}`)

	f := newSubmittableFinding(t, "ywh", "acme")
	r := oneClickRouter()

	w, out := doJSON(r, http.MethodPost, "/api/findings/"+idStr(f.ID)+"/submit-api", `{"confirm":true}`)
	if w.Code != http.StatusOK || out["submitted"] != true {
		t.Fatalf("submit: %d %v", w.Code, out)
	}
	if out["url"] != "https://yeswehack.com/user/reports/R-77421" || out["report_id"] != "R-77421" || out["status"] != "submitted" {
		t.Fatalf("submit result: %v", out)
	}

	// Exactly one API call, carrying the RESOLVED token (not the placeholder)
	// and the report body.
	if len(api.authSeen) != 1 {
		t.Fatalf("want one API call, got %d", len(api.authSeen))
	}
	if api.authSeen[0] != "Bearer "+secret {
		t.Fatalf("auth header = %q, want the resolved token", api.authSeen[0])
	}
	if api.pathSeen[0] != "/programs/acme/reports" {
		t.Fatalf("path = %q", api.pathSeen[0])
	}
	if !strings.Contains(api.bodySeen[0]["description"].(string), "curl") || api.bodySeen[0]["title"] != "IDOR in /api/v2/invoices" {
		t.Fatalf("body: %v", api.bodySeen[0])
	}

	// Recorded in platform_submissions, mapped to the "submitted" status.
	subs, err := db.ListPlatformSubmissions()
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 1 {
		t.Fatalf("want one submission row, got %d", len(subs))
	}
	rec := subs[0]
	if rec.Platform != "ywh" || rec.ReportID != "R-77421" || rec.Program != "acme" || rec.Status != "submitted" {
		t.Fatalf("recorded: %+v", rec)
	}
	recJSON, _ := json.Marshal(rec)
	if strings.Contains(string(recJSON), secret) {
		t.Fatalf("the raw token leaked into the stored submission: %s", recJSON)
	}

	// The finding is submitted and points at the report; no token in it.
	g, _ := db.GetFinding(f.ID)
	if g.Status != "submitted" || g.ReportRef != "https://yeswehack.com/user/reports/R-77421" {
		t.Fatalf("finding after submit: status=%q ref=%q", g.Status, g.ReportRef)
	}

	// Nor in the audit log.
	events, _ := db.ListAuditEvents(50, "", "")
	for _, e := range events {
		if strings.Contains(e.Action+e.Target+e.Detail, secret) {
			t.Fatalf("the raw token leaked into an audit event: %+v", e)
		}
	}
}

// Without confirm the call files nothing: no API request, no record, and the
// finding stays un-submitted. The error says confirm is required.
func TestOneClickSubmitRequiresConfirm(t *testing.T) {
	withTestSQLite(t)
	t.Setenv("YWH_SUBMIT_TOK_TEST", "tok")
	_ = db.SetSetting("YWH_SUBMIT_API_TOKEN", "{env:YWH_SUBMIT_TOK_TEST}")
	api := newFakeSubmitAPI(t, "ywh", 201, `{"id":"X"}`)

	f := newSubmittableFinding(t, "ywh", "acme")
	r := oneClickRouter()

	// Omitting confirm, and confirm:false, are both refused with 428.
	for _, body := range []string{`{}`, `{"confirm":false}`} {
		w, out := doJSON(r, http.MethodPost, "/api/findings/"+idStr(f.ID)+"/submit-api", body)
		if w.Code != http.StatusPreconditionRequired || out["confirm_required"] != true {
			t.Fatalf("missing-confirm (%s): %d %v", body, w.Code, out)
		}
		if !strings.Contains(out["error"].(string), "confirm=true") {
			t.Fatalf("error should ask for confirm=true: %v", out["error"])
		}
	}
	if len(api.authSeen) != 0 {
		t.Fatalf("no API call must happen without confirm, got %d", len(api.authSeen))
	}
	if subs, _ := db.ListPlatformSubmissions(); len(subs) != 0 {
		t.Fatalf("no submission must be recorded without confirm, got %d", len(subs))
	}
	if g, _ := db.GetFinding(f.ID); g.Status != "drafted" {
		t.Fatalf("finding must stay drafted, got %q", g.Status)
	}
}

// With no submission token configured the call is refused with a clear error
// and no API request.
func TestOneClickSubmitTokenMissing(t *testing.T) {
	withTestSQLite(t)
	api := newFakeSubmitAPI(t, "ywh", 201, `{"id":"X"}`)
	f := newSubmittableFinding(t, "ywh", "acme")
	r := oneClickRouter()

	w, out := doJSON(r, http.MethodPost, "/api/findings/"+idStr(f.ID)+"/submit-api", `{"confirm":true}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing-token submit must 400, got %d %v", w.Code, out)
	}
	if !strings.Contains(out["error"].(string), "YWH_SUBMIT_API_TOKEN") {
		t.Fatalf("error should name the Settings key: %v", out["error"])
	}
	if len(api.authSeen) != 0 {
		t.Fatalf("no API call must happen with no token, got %d", len(api.authSeen))
	}
}

// The dashboard REST route is open to members like its HackerOne sibling
// /submit (members file their own reports); the admin-only gate lives on the
// MCP surface. This pins that classification so the route is never accidentally
// re-hidden from members or placed behind requireAdmin().
func TestOneClickSubmitRESTIsMemberOpen(t *testing.T) {
	if memberAdminOnlyPath(http.MethodPost, "/api/findings/:id/submit-api") {
		t.Fatalf("POST /api/findings/:id/submit-api must stay open to members, like /submit")
	}
	if memberAdminOnlyPath(http.MethodPost, "/api/findings/:id/submit") {
		t.Fatalf("sibling /submit unexpectedly admin-only — classification drifted")
	}
}

// submit_finding over MCP: advertised to admin only, refused for members, gated
// on confirm, and it never returns the resolved token.
func TestMCPSubmitFindingGatedAndAdminOnly(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	const secret = "it_live_SECRET_DO_NOT_LEAK_c0ffee"
	t.Setenv("IT_SUBMIT_TOK_TEST", secret)
	if err := db.SetSetting("INTIGRITI_SUBMIT_API_TOKEN", "{env:IT_SUBMIT_TOK_TEST}"); err != nil {
		t.Fatal(err)
	}
	api := newFakeSubmitAPI(t, "it", 200, `{"id":"INTI-9001","url":"https://app.intigriti.com/researcher/submissions/INTI-9001"}`)

	f := newSubmittableFinding(t, "it", "acme")

	// Advertised to admin, hidden from members.
	_, out := mcpCall(t, r, adminTok, "tools/list", map[string]any{}, 1)
	adminListed := map[string]bool{}
	for _, tl := range out["result"].(map[string]any)["tools"].([]any) {
		adminListed[tl.(map[string]any)["name"].(string)] = true
	}
	if !adminListed["submit_finding"] {
		t.Fatalf("admin tools/list must advertise submit_finding")
	}

	_, memberTok := mcpMemberIssue(t, "teammate agent")
	_, out = mcpCall(t, r, memberTok, "tools/list", map[string]any{}, 2)
	for _, tl := range out["result"].(map[string]any)["tools"].([]any) {
		if tl.(map[string]any)["name"] == "submit_finding" {
			t.Fatalf("member tools/list must NOT advertise submit_finding")
		}
	}
	// A member call is refused before any dispatch.
	_, out = mcpCall(t, r, memberTok, "tools/call",
		map[string]any{"name": "submit_finding", "arguments": map[string]any{"id": float64(f.ID), "confirm": true}}, 3)
	b, _ := json.Marshal(out)
	if !strings.Contains(string(b), "not available to this MCP token") {
		t.Fatalf("member submit_finding must be refused: %s", b)
	}
	if strings.Contains(string(b), secret) {
		t.Fatalf("member refusal leaked the token: %s", b)
	}
	if len(api.authSeen) != 0 {
		t.Fatalf("member call must not reach the platform API")
	}

	// Admin without confirm: refused, nothing filed.
	_, out = mcpCall(t, r, adminTok, "tools/call",
		map[string]any{"name": "submit_finding", "arguments": map[string]any{"id": float64(f.ID)}}, 4)
	res := out["result"].(map[string]any)
	if res["isError"] != true {
		t.Fatalf("admin submit_finding without confirm must be an error: %v", res)
	}
	if len(api.authSeen) != 0 {
		t.Fatalf("no confirm must not reach the platform API")
	}

	// Admin with confirm: files the report, records it, returns no token.
	_, out = mcpCall(t, r, adminTok, "tools/call",
		map[string]any{"name": "submit_finding", "arguments": map[string]any{"id": float64(f.ID), "confirm": true}}, 5)
	res = out["result"].(map[string]any)
	if res["isError"] == true {
		t.Fatalf("admin confirmed submit failed: %v", res)
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "INTI-9001") || !strings.Contains(text, `"status": "submitted"`) {
		t.Fatalf("submit result text: %s", text)
	}
	if strings.Contains(text, secret) {
		t.Fatalf("submit result leaked the token: %s", text)
	}
	if len(api.authSeen) != 1 || api.authSeen[0] != "Bearer "+secret {
		t.Fatalf("platform API must get exactly one call with the resolved token, got %v", api.authSeen)
	}
	if subs, _ := db.ListPlatformSubmissions(); len(subs) != 1 || subs[0].Platform != "it" || subs[0].ReportID != "INTI-9001" {
		t.Fatalf("submission not recorded: %v", subs)
	}
}
