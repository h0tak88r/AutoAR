package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func coverageRouter() *gin.Engine {
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_sub", "alice"); c.Next() })
	r.GET("/api/coverage/map", apiCoverageMap)
	r.GET("/api/coverage/programs", apiCoveragePrograms)
	r.POST("/api/coverage/cells", apiCoverageRecord)
	r.POST("/api/coverage/cells/:id/resolve", apiCoverageResolve)
	r.POST("/api/coverage/todo", apiCoverageTodo)
	return r
}

func coverageDo(t *testing.T, r *gin.Engine, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func seedCoverage(t *testing.T) (blockedID int64) {
	t.Helper()
	for _, h := range []string{"api.acme-corp.com", "app.acme-corp.com", "shop.acme-corp.com", "pay.acme-corp.com"} {
		if err := db.InsertSubdomain("acme-corp.com", h, true, "", "https://"+h, 0, 200); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.InsertSubdomain("acme-corp.com", "old.acme-corp.com", false, "", "", 0, 0); err != nil {
		t.Fatal(err)
	}
	cells := []db.HuntCoverage{
		{Host: "api.acme-corp.com", Area: "/v2/invoices/{id}", Class: "idor", Result: db.CoverageFinding},
		{Host: "pay.acme-corp.com", Class: "idor", Result: db.CoverageBlocked, Reason: "second-account", Detail: "needs a second account"},
		{Host: "app.acme-corp.com", Class: "xss", Result: db.CoveragePartial},
	}
	for _, c := range cells {
		c.Program, c.Platform, c.Source = "acme", "h1", "mcp"
		row, _, err := db.RecordHuntCoverage(c)
		if err != nil {
			t.Fatal(err)
		}
		if c.Result == db.CoverageBlocked {
			blockedID = row.ID
		}
	}
	return blockedID
}

// The map lists every live in-scope host, tested or not, with its cells.
func TestCoverageMapForATarget(t *testing.T) {
	withTestSQLite(t)
	seedCoverage(t)
	view, err := buildCoverageMap("", "", "acme-corp.com", false)
	if err != nil {
		t.Fatal(err)
	}
	s := view.Summary
	if s["hosts"] != 4 || s["tested_hosts"] != 3 || s["untested_hosts"] != 1 || s["blocked"] != 1 || s["partial"] != 1 || s["finding"] != 1 {
		t.Fatalf("summary %v", s)
	}
	byHost := map[string]coverageMapHost{}
	for _, h := range view.Hosts {
		byHost[h.Host] = h
	}
	if h := byHost["shop.acme-corp.com"]; !h.Live || len(h.Cells) != 0 {
		t.Fatalf("untested live host: %+v", h)
	}
	if _, ok := byHost["old.acme-corp.com"]; ok {
		t.Fatal("a dead host is listed")
	}
	if strings.Join(view.Classes, ",") != "idor,xss" {
		t.Fatalf("classes %v", view.Classes)
	}
	// Tested hosts come first.
	if len(view.Hosts[0].Cells) == 0 || len(view.Hosts[len(view.Hosts)-1].Cells) != 0 {
		t.Fatalf("order: %+v", view.Hosts)
	}
	if _, err := buildCoverageMap("", "", "", false); err == nil {
		t.Fatal("no program and no target accepted")
	}
}

// A program with no synced scope still shows the hosts its cells name.
func TestCoverageMapForAProgram(t *testing.T) {
	withTestSQLite(t)
	seedCoverage(t)
	view, err := buildCoverageMap("hackerone", "acme", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if view.Program == nil || view.Program.Platform != "h1" || view.Summary["tested_hosts"] != 3 || view.Summary["cells"] != 3 {
		t.Fatalf("program view: %+v %v", view.Program, view.Summary)
	}
	code, out := coverageDo(t, coverageRouter(), http.MethodGet, "/api/coverage/programs", nil)
	progs, _ := out["programs"].([]any)
	if code != http.StatusOK || len(progs) != 1 || progs[0].(map[string]any)["program"] != "acme" {
		t.Fatalf("programs: %d %v", code, out)
	}
}

// Clearing a blocker turns it into retry, keeps why it was blocked, and the
// MCP todo list hands it to agents first.
func TestCoverageResolveBlockerForRetry(t *testing.T) {
	withTestSQLite(t)
	blocked := seedCoverage(t)
	r := coverageRouter()
	code, out := coverageDo(t, r, http.MethodPost, "/api/coverage/cells/"+itoa64(blocked)+"/resolve", map[string]any{"note": "second account added"})
	if code != http.StatusOK {
		t.Fatalf("resolve: %d %v", code, out)
	}
	cell, _ := db.GetHuntCoverage(blocked)
	if cell.Result != db.CoverageRetry || !strings.Contains(cell.Detail, "Unblocked by alice: second account added") || !strings.Contains(cell.Detail, "needs a second account") {
		t.Fatalf("cell after resolve: %+v", cell)
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/coverage/cells/"+itoa64(blocked)+"/resolve", nil); code != http.StatusBadRequest {
		t.Fatalf("resolving a retry cell again: %d", code)
	}
	// An agent that hits the block again puts it back.
	if row, _, _ := db.RecordHuntCoverage(db.HuntCoverage{Host: cell.Host, Class: cell.Class, Result: db.CoverageBlocked, Reason: "waf", Detail: "still 403"}); row.Result != db.CoverageBlocked {
		t.Fatalf("a new block did not replace retry: %s", row.Result)
	}
	if _, _, err := db.RecordHuntCoverage(db.HuntCoverage{Host: cell.Host, Class: cell.Class, Result: db.CoverageRetry}); err != nil {
		t.Fatal(err)
	}
	text := resText(mcpCoverageTodo(map[string]any{"target": "acme-corp.com"}))
	if !strings.Contains(text, "2 cell(s) need work") || strings.Index(text, `"retry"`) < 0 {
		t.Fatalf("todo: %s", text)
	}
	if !strings.Contains(resText(mcpCoverageTodo(map[string]any{})), "required") {
		t.Fatal("todo with no scope accepted")
	}
}

func TestCoverageManualRecord(t *testing.T) {
	withTestSQLite(t)
	seedCoverage(t)
	r := coverageRouter()
	code, out := coverageDo(t, r, http.MethodPost, "/api/coverage/cells", map[string]any{
		"host": "https://shop.acme-corp.com/cart", "class": "Business Logic", "result": "clean", "detail": "coupon reuse refused", "platform": "h1", "program": "acme",
	})
	if code != http.StatusOK {
		t.Fatalf("record: %d %v", code, out)
	}
	rows, _, _ := db.ListHuntCoverage(db.HuntCoverageFilter{Host: "shop.acme-corp.com"})
	if len(rows) != 1 || rows[0].Class != "business-logic" || rows[0].Source != "manual" || rows[0].Agent != "alice" {
		t.Fatalf("manual cell: %+v", rows)
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/coverage/cells", map[string]any{"host": "shop.acme-corp.com", "class": "idor", "result": "retry"}); code != http.StatusBadRequest {
		t.Fatalf("retry recorded by hand: %d", code)
	}
}

// Add to my task puts a manual test on the program's card, making one (tied
// to the program) the first time, and never adds the same step twice.
func TestCoverageTodoGoesOnTheProgramCard(t *testing.T) {
	withTestSQLite(t)
	seedCoverage(t)
	r := coverageRouter()
	body := map[string]any{"platform": "h1", "program": "acme", "host": "pay.acme-corp.com", "class": "idor", "note": "use the second account"}
	for i := 0; i < 2; i++ {
		if code, out := coverageDo(t, r, http.MethodPost, "/api/coverage/todo", body); code != http.StatusOK {
			t.Fatalf("todo %d: %d %v", i, code, out)
		}
	}
	list, _ := loadTasks()
	if len(list) != 1 {
		t.Fatalf("%d cards, want 1", len(list))
	}
	e := list[0]
	if e.Source != "program:h1|acme" || e.Name != "acme (H1)" {
		t.Fatalf("card: %q %q", e.Name, e.Source)
	}
	n := 0
	for _, it := range e.Checklist {
		if it.Text == "Test idor on pay.acme-corp.com by hand — use the second account" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("step added %d times: %+v", n, e.Checklist)
	}
	view, _ := buildCoverageMap("h1", "acme", "", false)
	if view.Task == nil || view.Task.ID != e.ID {
		t.Fatalf("map does not link the card: %+v", view.Task)
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/coverage/todo", map[string]any{"host": "x.acme-corp.com"}); code != http.StatusBadRequest {
		t.Fatalf("todo without a program: %d", code)
	}
}

func TestCoverageScopePatterns(t *testing.T) {
	ps := coverageScopePatterns([]string{"*.acme-corp.com", "https://app.other-corp.com/login", "api.acme-corp.com", "*.acme-corp.com", "not a host"})
	if len(ps) != 3 {
		t.Fatalf("patterns %+v", ps)
	}
	if !ps[0].matches("x.y.acme-corp.com") || !ps[0].matches("acme-corp.com") || ps[0].matches("acme-corp.com.evil.io") {
		t.Fatal("wildcard match")
	}
	if !ps[1].matches("app.other-corp.com") || ps[1].matches("x.app.other-corp.com") {
		t.Fatal("exact host match")
	}
}

func itoa64(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
