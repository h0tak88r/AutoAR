package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

func writeScanFile(t *testing.T, scanID, name, body string) string {
	t.Helper()
	dir := filepath.Join(utils.GetResultsDir(), scanID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIngestScanFindingsAcrossModules(t *testing.T) {
	withTestDB(t)
	const scanID = "scan-ing-1"
	now := time.Now()
	if err := db.CreateScan(&db.ScanRecord{ScanID: scanID, ScanType: "domain_run", Target: "acme.com",
		Status: "completed", StartedAt: now, LastUpdate: now}); err != nil {
		t.Fatal(err)
	}
	nuclei := writeScanFile(t, scanID, "nuclei-results.jsonl", strings.Join([]string{
		`{"template-id":"exposed-env","info":{"name":"Exposed .env","severity":"high"},"type":"http","host":"https://app.acme.com","matched-at":"https://app.acme.com/.env"}`,
		`{"template-id":"tech-detect","info":{"name":"nginx","severity":"info"},"type":"http","host":"https://app.acme.com","matched-at":"https://app.acme.com/"}`,
	}, "\n"))
	if err := db.AppendScanArtifact(&db.ScanArtifact{ScanID: scanID, FileName: "nuclei-results.jsonl", LocalPath: nuclei, Module: "nuclei"}); err != nil {
		t.Fatal(err)
	}
	writeScanFile(t, scanID, "zerodays-results.json", `[{"template-id":"mongobleed","matched-at":"db.acme.com:27017","severity":"high","module":"zerodays","finding":"MongoDB memory leak (CVE-2025-14847) — leaked 512 bytes","cve":"CVE-2025-14847","request":"OP_MSG probe","response":"leaked bytes..."}]`)
	// Candidate lists are not findings.
	writeScanFile(t, scanID, "gf-xss.txt", "https://app.acme.com/search?q=FUZZ\nhttps://app.acme.com/p?id=1\n")

	if hits, created := ingestScanFindings(scanID, false); created != 2 || hits != 2 {
		t.Fatalf("created=%d hits=%d (want nuclei high + zerodays; info and GF skipped)", created, hits)
	}
	rows, total, err := db.ListFindings(db.FindingFilter{ScanID: scanID})
	if err != nil || total != 2 {
		t.Fatalf("list: total=%d err=%v", total, err)
	}
	mods := map[string]*db.Finding{}
	for _, r := range rows {
		mods[r.Module] = r
	}
	if n := mods["nuclei"]; n == nil || n.Host != "app.acme.com" || n.Severity != "high" || n.Status != "discovered" || n.FKey == "" {
		t.Fatalf("nuclei finding: %+v", n)
	}
	if z := mods["zerodays"]; z == nil || z.CVE != "CVE-2025-14847" || z.Host != "db.acme.com" || z.Severity != "high" {
		t.Fatalf("zerodays finding: %+v", z)
	}

	// Re-ingesting the same scan adds nothing; the operator's status survives.
	if err := db.UpdateFindingStatus(mods["nuclei"].ID, "validated", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, created := ingestScanFindings(scanID, false); created != 0 {
		t.Fatalf("re-ingest created %d", created)
	}
	if f, _ := db.GetFinding(mods["nuclei"].ID); f.Status != "validated" {
		t.Fatalf("re-scan must not reset status: %s", f.Status)
	}
	// Explicit import with info pulls the detection in too.
	if _, created := ingestScanFindings(scanID, true); created != 1 {
		t.Fatalf("include_info created %d, want 1", created)
	}
}

func findingsRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", "admin"); c.Set("auth_sub", "owner"); c.Next() })
	g := r.Group("/api")
	g.GET("/findings", apiListFindings)
	g.GET("/findings/:id", apiGetFinding)
	g.POST("/findings/bulk-delete", apiFindingsBulkDelete)
	return r
}

func doJSON(r *gin.Engine, method, path, body string) (*httptest.ResponseRecorder, map[string]any) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

// What an AI review stored before still sorts and filters the findings, and so
// does a person's judgement.
func TestFindingFiltersAndDelete(t *testing.T) {
	withTestDB(t)
	reviewed := &db.Finding{Title: "Verbose error page", Host: "app.acme.com", Severity: "info", Source: "manual", Status: "discovered", FKey: "fk-reviewed"}
	if err := db.CreateFinding(reviewed); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertTriage(&db.TriageRecord{ID: reviewed.FKey, Title: "Verbose error", Verdict: "true_positive", Confidence: 90,
		AISeverity: "low", Reason: "Stack trace shown.", Status: "done", Provider: "deepseek"}); err != nil {
		t.Fatal(err)
	}
	scanHit := &db.Finding{Title: "Open redirect", Host: "acme.com", Severity: "medium", Source: "scan:s1", Status: "discovered",
		FKey: "fk-scan-1", ScanID: "s1", Module: "nuclei", TemplateID: "open-redirect", MatchedAt: "https://acme.com/r?u=x"}
	if err := db.CreateFinding(scanHit); err != nil {
		t.Fatal(err)
	}
	r := findingsRouter()

	_, out := doJSON(r, http.MethodGet, "/api/findings?stage=reportable", "")
	if out["total"].(float64) != 1 || out["findings"].([]any)[0].(map[string]any)["ai"].(map[string]any)["severity"] != "low" {
		t.Fatalf("a finding the AI judged before must keep its label: %+v", out)
	}

	// A judgement on a never-reviewed finding creates the row that holds it.
	if err := db.SetFindingVerdict(scanHit, "false_positive"); err != nil {
		t.Fatal(err)
	}

	// Filters and facets.
	_, out = doJSON(r, http.MethodGet, "/api/findings?ai=false_positive&facets=1", "")
	if out["total"].(float64) != 1 {
		t.Fatalf("ai=false_positive: %+v", out)
	}
	stages := out["facets"].(map[string]any)["stages"].(map[string]any)
	if stages["not_reportable"].(float64) != 1 || stages["reportable"].(float64) != 1 || stages["not_reviewed"].(float64) != 0 {
		t.Fatalf("facets: %+v", stages)
	}
	if _, out = doJSON(r, http.MethodGet, "/api/findings?q=redirect", ""); out["total"].(float64) != 1 {
		t.Fatalf("q=redirect: %+v", out)
	}
	if w, _ := doJSON(r, http.MethodGet, "/api/findings?ai=nonsense", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown ai filter should be 400, got %d", w.Code)
	}

	w, out := doJSON(r, http.MethodPost, "/api/findings/bulk-delete", `{"ids":[`+idStr(reviewed.ID)+`,`+idStr(scanHit.ID)+`,999999]}`)
	if w.Code != http.StatusOK || out["deleted"].(float64) != 2 {
		t.Fatalf("bulk delete: %d %s", w.Code, w.Body.String())
	}
}

func idStr(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// The dashboard PATCH edits any field; the old {status, report_ref, notes}
// form keeps its "empty = keep" meaning.
func TestPatchFindingFields(t *testing.T) {
	withTestDB(t)
	f := &db.Finding{Title: "XSS", Host: "a.acme.com", Status: "discovered", Notes: "keep me", ReportRef: "H1#1",
		Evidence: `{"request":"GET /x HTTP/1.1","response":"HTTP/1.1 200 OK"}`}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	r := findingsRouter()
	r.PATCH("/api/findings/:id", apiUpdateFinding)
	if w, _ := doJSON(r, http.MethodPatch, "/api/findings/"+idStr(f.ID), `{"status":"validated","report_ref":"","notes":""}`); w.Code != http.StatusOK {
		t.Fatalf("legacy status form: %d %s", w.Code, w.Body.String())
	}
	got, _ := db.GetFinding(f.ID)
	if got.Status != "validated" || got.Notes != "keep me" || got.ReportRef != "H1#1" {
		t.Fatalf("legacy form must keep notes/report_ref: %+v", got)
	}
	if w, _ := doJSON(r, http.MethodPatch, "/api/findings/"+idStr(f.ID), `{"title":"Stored XSS","severity":"high","cvss":7.4,"host":"b.acme.com"}`); w.Code != http.StatusOK {
		t.Fatalf("field edit: %d %s", w.Code, w.Body.String())
	}
	got, _ = db.GetFinding(f.ID)
	if got.Title != "Stored XSS" || got.Severity != "high" || got.CVSS != 7.4 || got.Host != "b.acme.com" || got.Status != "validated" {
		t.Fatalf("edited: %+v", got)
	}
	if w, _ := doJSON(r, http.MethodPatch, "/api/findings/"+idStr(f.ID), `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty patch should be 400, got %d", w.Code)
	}
	if w, _ := doJSON(r, http.MethodPatch, "/api/findings/"+idStr(f.ID), `{"severity":"purple"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("an unknown severity should be 400, got %d", w.Code)
	}
	if w, _ := doJSON(r, http.MethodPatch, "/api/findings/999999", `{"title":"x"}`); w.Code != http.StatusNotFound {
		t.Fatalf("unknown id should be 404, got %d", w.Code)
	}
}

// The report link can be added, edited and removed on its own, and only an
// http(s) URL or a platform id is accepted (the dashboard renders it as a
// link).
func TestPatchFindingReportLink(t *testing.T) {
	withTestDB(t)
	f := &db.Finding{Title: "XSS", Host: "a.acme.com", Status: "submitted"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	r := findingsRouter()
	r.PATCH("/api/findings/:id", apiUpdateFinding)
	r.GET("/api/findings-list", apiListFindings)
	path := "/api/findings/" + idStr(f.ID)
	if w, _ := doJSON(r, http.MethodPatch, path, `{"report_ref":"https://hackerone.com/reports/2401337"}`); w.Code != http.StatusOK {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	if got, _ := db.GetFinding(f.ID); got.ReportRef != "https://hackerone.com/reports/2401337" || got.Status != "submitted" {
		t.Fatalf("added: %+v", got)
	}
	// The link of a report the sync knows: the answer to the page has the platform's word already.
	if _, err := db.UpsertPlatformSubmissions([]db.PlatformSubmission{{Platform: "h1", ReportID: "2401338", State: "duplicate"}}); err != nil {
		t.Fatal(err)
	}
	if _, out := doJSON(r, http.MethodPatch, path, `{"report_ref":"https://hackerone.com/reports/2401338"}`); out["finding"].(map[string]any)["report_state"] != "duplicate" {
		t.Fatalf("answer to the page: %v", out["finding"])
	}
	if w, _ := doJSON(r, http.MethodPatch, path, `{"report_ref":"javascript:alert(document.cookie)"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("javascript: link accepted: %d", w.Code)
	}
	if w, _ := doJSON(r, http.MethodPatch, path, `{"status":"submitted","report_ref":"data:text/html,x"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("data: link accepted via status form: %d", w.Code)
	}
	if w, _ := doJSON(r, http.MethodPatch, path, `{"report_ref":""}`); w.Code != http.StatusOK {
		t.Fatalf("remove: %d", w.Code)
	}
	if got, _ := db.GetFinding(f.ID); got.ReportRef != "" {
		t.Fatalf("not removed: %+v", got)
	}
	if err := db.UpdateFindingStatus(f.ID, "submitted", "vbscript:x", ""); err == nil {
		t.Fatal("status path accepted a vbscript: link")
	}
	_, out := doJSON(r, http.MethodGet, "/api/findings-list?program=__none__&report=0&facets=1", "")
	if out["total"].(float64) != 1 || out["facets"].(map[string]any)["no_program"].(float64) != 1 {
		t.Fatalf("list filters: %v", out)
	}
}

// closed=0 leaves rejected / dup / wontfix out of the list and the counts; the
// API without it returns everything.
func TestListFindingsHidesClosed(t *testing.T) {
	withTestDB(t)
	for i, st := range []string{"discovered", "rejected", "rejected", "dup", "validated"} {
		if err := db.CreateFinding(&db.Finding{Title: "f", Status: st, FKey: "lc" + idStr(int64(i))}); err != nil {
			t.Fatal(err)
		}
	}
	r := findingsRouter()
	_, out := doJSON(r, http.MethodGet, "/api/findings?closed=0&facets=1", "")
	fc := out["facets"].(map[string]any)
	if out["total"].(float64) != 2 || fc["total"].(float64) != 2 {
		t.Fatalf("closed=0: total %v facets %v", out["total"], fc)
	}
	if _, out := doJSON(r, http.MethodGet, "/api/findings?closed=0&status=rejected", ""); out["total"].(float64) != 2 {
		t.Fatalf("status=rejected must still list them: %v", out["total"])
	}
	if _, out := doJSON(r, http.MethodGet, "/api/findings", ""); out["total"].(float64) != 5 {
		t.Fatalf("API default keeps everything: %v", out["total"])
	}
}
