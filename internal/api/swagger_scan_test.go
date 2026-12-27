package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/apidocs"
	"github.com/h0tak88r/AutoAR/internal/triage"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const practiceSpec = `{"openapi":"3.0.0","info":{"title":"Practice","version":"1"},
"components":{"securitySchemes":{"key":{"type":"http","scheme":"bearer"}}},
"paths":{
 "/customers/{id}":{"get":{"security":[{"key":[]}],"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]},
                    "delete":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]}},
 "/products":{"get":{}},
 "/orders":{"get":{"security":[{"key":[]}]}}}}`

// practiceAPI is an API on this machine; it tells what it was asked.
func practiceAPI(t *testing.T) (address string, asked func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Header.Get("Authorization") != "" {
			t.Errorf("%s was sent with a login", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/swagger.json"):
			_, _ = io.WriteString(w, practiceSpec)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNotFound)
		case strings.HasPrefix(r.URL.Path, "/customers/"):
			_, _ = io.WriteString(w, `{"id":1,"name":"Ada","email":"ada@example.com"}`)
		case r.URL.Path == "/products":
			_, _ = io.WriteString(w, `[{"id":1,"name":"Lamp"}]`)
		case r.URL.Path == "/orders":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	was := swaggerAudit
	t.Cleanup(func() { swaggerAudit = was })
	swaggerAudit = func(ctx context.Context, o apidocs.Options) ([]apidocs.Document, error) {
		return apidocs.AuditWith(ctx, srv.Client(), o)
	}
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

func swaggerRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/scan/:name", func(c *gin.Context) {
		raw, _ := io.ReadAll(c.Request.Body)
		c.Request.Body = io.NopCloser(strings.NewReader(string(raw)))
		c.Set(scanLaunchCtxKey, pendingLaunch{kind: scanLaunchKindRoute, name: c.Param("name"), body: string(raw)})
		scanRouteHandlers[c.Param("name")](c)
	})
	r.POST("/scans/:id/rescan", apiRescan)
	return r
}

func startsScan(t *testing.T, r *gin.Engine, path string, body map[string]any, key string) string {
	t.Helper()
	w := req(t, r, http.MethodPost, path, "", body)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	id, _ := out[key].(string)
	if w.Code != http.StatusOK || id == "" {
		t.Fatalf("%s: %d %s", path, w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "8.8.8.8") {
		t.Errorf("%s shows the webhook: %s", path, w.Body)
	}
	waitFor(t, "the scan to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
	return id
}

func TestSwaggerScanFromStartToFindings(t *testing.T) {
	withTestDB(t)
	quietScanWebhooks(t)
	at, asked := practiceAPI(t)
	r := swaggerRouter()

	id := startsScan(t, r, "/scan/swagger", map[string]any{"urls": []string{at + "/docs/swagger.json"}, "webhook": testScanWebhook}, "scan_id")
	if slices.ContainsFunc(asked(), func(s string) bool { return strings.HasPrefix(s, "DELETE") }) {
		t.Fatalf("a request that changes something was sent: %v", asked())
	}
	if got := webhookOf(t, id); got != testScanWebhook {
		t.Fatalf("webhook %q", got)
	}
	spec, err := db.GetScanLaunchSpec(id)
	if err != nil || spec == nil || strings.Contains(spec.Body, "8.8.8.8") || !strings.Contains(spec.Body, "swagger.json") {
		t.Fatalf("launch settings: %+v %v", spec, err)
	}
	rec, _ := db.GetScan(id)
	if rec.ScanType != swaggerScan || rec.Target != at+"/docs/swagger.json" || rec.FilesUploaded != 2 {
		t.Fatalf("scan: %s %s, %d findings", rec.ScanType, rec.Target, rec.FilesUploaded)
	}

	rows, err := collectParsedRows(id, "all", 100)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, row := range rows {
		kinds[row.Kind]++
		if row.Module != swaggerScan || row.Raw["method"] != "GET" {
			t.Errorf("row %+v", row)
		}
	}
	if kinds[swaggerScan] != 2 || kinds[swaggerEndpointsKind] != 3 {
		t.Fatalf("kinds: %v", kinds)
	}

	// What needs a login by its own document is a finding; an open list of products is not.
	if hits, created := ingestScanFindings(id, false); hits != 1 || created != 1 {
		t.Fatalf("%d hits, %d findings", hits, created)
	}
	list, _, _, err := db.NewScanFindings(id, 0, 5)
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	f, err := db.GetFinding(list[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	var ev triage.Finding
	_ = json.Unmarshal([]byte(f.Evidence), &ev)
	if f.Severity != "medium" || f.Module != swaggerScan || !strings.HasPrefix(f.MatchedAt, at+"/customers/") || f.Title != "GET /customers/{id}: Documented as needing a login, answers without one" ||
		!strings.Contains(ev.Curl, f.MatchedAt) || !strings.HasPrefix(ev.Response, "HTTP 200, application/json, ") || !strings.Contains(ev.Response, "ada@example.com") {
		t.Fatalf("finding %+v", f)
	}

	text := mcpCallTool("scan_results", map[string]any{"scan_id": id})["content"].([]map[string]any)[0]["text"].(string)
	if !strings.Contains(text, `"total_hits": 2`) && !strings.Contains(text, `"total_hits":2`) || !strings.Contains(text, "curl -sk") {
		t.Errorf("scan_results: %s", text)
	}

	again := startsScan(t, r, "/scans/"+id+"/rescan", nil, "new_scan_id")
	if got := webhookOf(t, again); got != testScanWebhook {
		t.Errorf("a rescan keeps the webhook, got %q", got)
	}
	if got, _ := collectParsedRows(again, "all", 100); len(got) != len(rows) {
		t.Errorf("the rescan has %d results, the scan had %d", len(got), len(rows))
	}
}

func TestSwaggerScanOfSeveralDocumentsWithChanges(t *testing.T) {
	withTestDB(t)
	quietScanWebhooks(t)
	at, asked := practiceAPI(t)
	one, two := at+"/a/swagger.json", at+"/b/swagger.json"
	id := startsScan(t, swaggerRouter(), "/scan/swagger", map[string]any{"url": one, "urls": []string{one, two}, "changes": true}, "scan_id")
	if !slices.Contains(asked(), "DELETE /customers/999999999") {
		t.Errorf("DELETE was not sent, or for a customer who may exist: %v", asked())
	}
	rec, _ := db.GetScan(id)
	urls, changes := swaggerCommand(rec.Target, rec.Command)
	if !slices.Equal(urls, []string{one, two}) || !changes || rec.Name != "Swagger: 2 addresses" {
		t.Fatalf("%q does not say all: %v %v, title %q", rec.Command, urls, changes, rec.Name)
	}
	// A restart of a rescan has no launch settings, only the command.
	typ, args, ok := legacyReplay(rec)
	if !ok {
		t.Fatal("cannot start again")
	}
	body, err := mcpScanBody(mcpScanTypes[typ], rec.Target, args)
	if err != nil || !slices.Equal(body["urls"].([]string), []string{one, two}) || body["changes"] != true {
		t.Fatalf("%v %v", body, err)
	}
}

func TestSwaggerScanRestartKeepsItsWebhook(t *testing.T) {
	withTestDB(t)
	quietScanWebhooks(t)
	at, _ := practiceAPI(t)
	rec := &db.ScanRecord{ScanID: "scan-cut", ScanType: swaggerScan, Target: at + "/swagger.json", Status: "running",
		Command: inprocessCommand(swaggerScan, at+"/swagger.json"), CreatedBy: "alice"}
	if err := db.CreateScan(rec); err != nil {
		t.Fatal(err)
	}
	if err := setScanWebhook(rec.ScanID, testScanWebhook); err != nil {
		t.Fatal(err)
	}
	if err := restartInterruptedScan(rec); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the scan to end", func() bool { return scanStatus(rec.ScanID) == "completed" && !scanWorkerTracked(rec.ScanID) })
	if got := webhookOf(t, rec.ScanID); got != testScanWebhook {
		t.Fatalf("webhook %q", got)
	}
}

func TestSwaggerAddresses(t *testing.T) {
	got, err := swaggerURLs([]string{" https:///example.com/path/swagger.json, \n\nhttp://example.com/docs/#/users", "api.example.com/openapi.yaml", "https://example.com/path/swagger.json"})
	want := []string{"https://example.com/path/swagger.json", "http://example.com/docs/#/users", "https://api.example.com/openapi.yaml"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v %v", got, err)
	}
	many := make([]string, swaggerMaxURLs+1)
	for i := range many {
		many[i] = fmt.Sprintf("https://example.com/%d/swagger.json", i)
	}
	for _, bad := range [][]string{nil, {" "}, {"ftp://example.com/x"}, {"file:///etc/passwd"}, {"https://example.com/../x"}, {"https://"}, many} {
		if got, err := swaggerURLs(bad); err == nil {
			t.Errorf("%.80v was accepted: %.80v", bad, got)
		}
	}
	r := swaggerRouter()
	for _, body := range []map[string]any{{}, {"url": "ftp://example.com/x"}, {"url": "https://example.com/swagger.json", "webhook": "http://8.8.8.8/hook"}} {
		if w := req(t, r, http.MethodPost, "/scan/swagger", "", body); w.Code != http.StatusBadRequest {
			t.Errorf("%v: %d %s", body, w.Code, w.Body)
		}
	}
}

func TestAgentsStartASwaggerScan(t *testing.T) {
	withTestDB(t)
	quietScanWebhooks(t)
	at, _ := practiceAPI(t)
	say := func(tool string, args map[string]any) (string, bool) {
		res := mcpCallTool(tool, args)
		return res["content"].([]map[string]any)[0]["text"].(string), res["isError"] == true
	}
	if text, bad := say("run_scan", map[string]any{"type": "swagger"}); !bad || !strings.Contains(text, "needs a target") {
		t.Errorf("no address: %s", text)
	}
	if text, bad := say("run_scan", map[string]any{"type": "swagger", "urls": []any{1.0}}); !bad {
		t.Errorf("a number as address: %s", text)
	}
	text, bad := say("run_scan", map[string]any{"type": "swagger", "urls": []any{at + "/swagger.json"}, "webhook": testScanWebhook})
	if bad || strings.Contains(text, "8.8.8.8") {
		t.Fatal(text)
	}
	id := ""
	waitFor(t, "the scan to start", func() bool { // it writes its row by itself
		if scans, _ := db.ListRecentScans(5); len(scans) == 1 {
			id = scans[0].ScanID
		}
		return id != ""
	})
	waitFor(t, "the scan to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
	if webhookOf(t, id) != testScanWebhook {
		t.Error("the webhook is not kept")
	}
	if spec, _ := db.GetScanLaunchSpec(id); spec == nil || strings.Contains(spec.Body, "8.8.8.8") {
		t.Errorf("launch settings %+v", spec)
	}

	text, bad = say("schedules", map[string]any{"action": "add", "type": "swagger", "urls": []any{"https://example.com/a.json", "https://example.com/b.json"},
		"webhook": testScanWebhook, "at": "03:00", "repeat": "weekly"})
	if bad || !strings.Contains(text, "https://example.com/a.json and 1 more") || strings.Contains(text, "8.8.8.8") {
		t.Fatal(text)
	}
	list, err := visibleSchedules(true)
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	if text, bad = say("schedules", map[string]any{"action": "update", "id": float64(list[0].ID), "type": "swagger", "target": "https://example.com/c.yaml", "changes": true}); bad {
		t.Fatal(text)
	}
	s, err := visibleSchedule(list[0].ID, true)
	if err != nil || scheduleWebhook(s.Body) != testScanWebhook || !strings.Contains(string(s.Body), `c.yaml`) {
		t.Fatalf("%s %v", s.Body, err)
	}
}

func TestScheduleOfASwaggerScanFromTheWindow(t *testing.T) {
	for body, want := range map[string]string{
		`{"urls":["https://example.com/swagger.json"],"changes":true}`:         "",
		`{"urls":["https://example.com/swagger.json"],"webhook":"http://x/y"}`: "webhook",
		`{"urls":["ftp://example.com/swagger.json"]}`:                          "not a web address",
		`{"urls":[]}`: "needs a target",
	} {
		err := checkScheduleScan(&db.ScanSchedule{Kind: scheduleKindRoute, Scan: "/scan/swagger", Body: json.RawMessage(body)})
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v", body, err)
		}
	}
}

func TestSwaggerCard(t *testing.T) {
	withTestDB(t)
	open := make([]apidocs.Endpoint, 14)
	for i := range open {
		open[i] = apidocs.Endpoint{Method: "GET", Path: "/v1/items", URL: fmt.Sprintf("https://api.example.com/v1/items/%d", i), Status: 200, Len: 40, Open: true,
			Login: i == 0, Sample: `{"token":"` + strings.Repeat("ab12", 6) + `","name":"@everyone` + "`" + `"}`}
	}
	d := apidocs.Document{Spec: "https://api.example.com/swagger.json", Base: "https://api.example.com/v1", Listed: 20, Rows: open}
	card := swaggerCard("scan-1", d, d.Open())
	if card.Title != "Swagger: 14 endpoints open without a login" || card.Level != "medium" || card.URL != "/scans/scan-1" || card.Fields[0].Value != "14 of 20" {
		t.Errorf("%+v", card)
	}
	if !strings.Contains(card.Text, "and 4 more") || strings.Contains(card.Text, "ab12ab12") || !strings.Contains(card.Text, "NO PROGRAM MATCH") {
		t.Errorf("text: %s", card.Text)
	}
	if len(card.Text) > 3500 {
		t.Errorf("%d bytes: it takes more than one message", len(card.Text))
	}
}

// The address is a private one, so the sender refuses it and says so.
func TestSwaggerHitsGoToTheWebhookOfTheScan(t *testing.T) {
	withTestDB(t)
	for _, k := range utils.DiscordEnvKeys() {
		t.Setenv(k, "")
	}
	was, wasFailed := utils.ScanWebhook, utils.ScanWebhookFailed
	t.Cleanup(func() { utils.ScanWebhook, utils.ScanWebhookFailed = was, wasFailed })
	refused := make(chan string, 1)
	utils.ScanWebhook = func(string) string { return "https://127.0.0.1:1/hook" }
	utils.ScanWebhookFailed = func(id string, err error, _ bool) { refused <- fmt.Sprintf("%s %v", id, err) }

	d := apidocs.Document{Spec: "https://api.example.com/swagger.json", Base: "https://api.example.com", Listed: 1}
	tellSwaggerHits("scan-quiet", d)
	d.Rows = []apidocs.Endpoint{{Method: "GET", Path: "/users", URL: "https://api.example.com/users", Status: 200, Len: 9, Open: true}}
	tellSwaggerHits("scan-own", d)
	select {
	case got := <-refused:
		if !strings.HasPrefix(got, "scan-own ") || !strings.Contains(got, "non-public") {
			t.Fatal(got)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("nothing was sent to the webhook of the scan")
	}
}

func TestSwaggerResultFiles(t *testing.T) {
	if !ingestableVulnFile(swaggerHitsFile) || ingestableVulnFile(swaggerEndpointsFile) {
		t.Error("only the hits can become findings")
	}
	if inferReconKind(swaggerHitsFile) != swaggerScan || inferReconKind(swaggerEndpointsFile) != swaggerEndpointsKind {
		t.Error("kinds")
	}
	if inferModuleFromFileName(swaggerHitsFile) != swaggerScan || inferModuleFromFileName(swaggerEndpointsFile) != swaggerScan {
		t.Error("module")
	}
	withTestDB(t)
	if err := db.CreateScan(&db.ScanRecord{ScanID: "scan-none", ScanType: swaggerScan, Target: "https://example.com/swagger.json", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	if err := utils.WriteJSONToScanDir("scan-none", swaggerEndpointsFile, []swaggerRow{{Module: swaggerScan, Finding: "GET /x: HTTP 401"}}); err != nil {
		t.Fatal(err)
	}
	if rec, _ := db.GetScan("scan-none"); rec.FilesUploaded != 0 {
		t.Errorf("what was tested counts as %d findings", rec.FilesUploaded)
	}
	if _, err := os.Stat(filepath.Join(getScanResultsDir("scan-none"), swaggerEndpointsFile)); err != nil {
		t.Error(err)
	}
}
