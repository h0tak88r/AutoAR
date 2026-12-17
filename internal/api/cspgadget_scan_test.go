package api

import (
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
	"github.com/h0tak88r/AutoAR/internal/scanner/cspgadget"
)

func TestMCPCSPGadgetScanType(t *testing.T) {
	st, ok := mcpScanTypes["csp_gadget"]
	if !ok || st.field != "domain" || !strings.Contains(st.help, "scan_results") || !strings.Contains(st.help, "not findings") {
		t.Fatalf("csp_gadget run_scan type: %+v", st)
	}
	if normalizeMCPScanType("csp-gadget") != "csp_gadget" {
		t.Fatal("the dashboard route spelling must resolve")
	}
	if _, ok := scanRouteHandlers["csp-gadget"]; !ok {
		t.Fatal("POST /scan/csp-gadget is not registered (and so not replayed after a restart)")
	}
	b, err := mcpScanBody(st, "", map[string]any{"corpus": true})
	if err != nil || b["all"] != true {
		t.Fatalf("corpus=true must send all=true: %v %v", b, err)
	}
	if _, err := mcpScanBody(st, "example.com", map[string]any{"corpus": true}); err == nil {
		t.Fatal("a target and corpus=true together must be refused")
	}
	if _, err := mcpScanBody(st, "", map[string]any{"corpus": "yes"}); err == nil {
		t.Fatal("corpus must be a boolean")
	}
	if b, _ := mcpScanBody(st, "example.com", map[string]any{"corpus": false}); b["all"] != nil || b["domain"] != "example.com" {
		t.Fatalf("plain target: %v", b)
	}
}

func TestMCPRunCSPGadgetNeedsTargetOrCorpus(t *testing.T) {
	withTestSQLite(t)
	res := mcpCallTool("run_scan", map[string]any{"type": "csp_gadget"})
	text := res["content"].([]map[string]any)[0]["text"].(string)
	if res["isError"] != true || !strings.Contains(text, "needs a target") {
		t.Fatalf("blank target without corpus=true: %v %q", res["isError"], text)
	}
}

func TestScanCSPGadgetHandlerValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct{ body, want string }{
		{`{}`, "domain is required"},
		{`{"domain":"example.com","all":true}`, "not both"},
		{`{"domain":"../../app"}`, "invalid target"},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/scan/csp-gadget", strings.NewReader(tc.body))
		c.Request.Header.Set("Content-Type", "application/json")
		scanCSPGadget(c)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s: got %d %s, want 400 with %q", tc.body, w.Code, w.Body.String(), tc.want)
		}
	}
}

func writeCSPGadgetScan(t *testing.T, scanID string) {
	t.Helper()
	dir := getScanResultsDir(scanID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rows := []cspgadget.HostResult{
		{Module: cspgadget.ModuleName, Host: "app.example.com", MatchedAt: "https://app.example.com/", Severity: "info",
			Tier: cspgadget.TierTop, Score: 95, Signals: []string{"mermaid", "jquery-ujs", "jsonp-verified:marketo-getknownlead@info.example.com"},
			CSPLine: "script-src 'self' https://*.example.com", ScriptPath: "verified JSONP https://info.example.com/index.php/form/getKnownLead?callback=autoarProbe123",
			Gadgets: []cspgadget.GadgetMatch{{Label: "marketo-getknownlead@info.example.com", AllowedBy: "https://*.example.com",
				Check: cspgadget.GadgetCheck{URL: "https://info.example.com/index.php/form/getKnownLead?callback=autoarProbe123", Status: 200,
					ContentType: "application/javascript", Reflected: true, Verified: true, Snippet: "autoarProbe123({})"}}},
			HuntHint: "Candidate only", GadgetList: cspgadget.GadgetListVersion},
		{Module: cspgadget.ModuleName, Host: "www.example.com", MatchedAt: "https://www.example.com/", Severity: "info",
			Tier: cspgadget.TierLow, Score: 6, Signals: []string{"csp:wildcard-third-party:https://*.example.net"}, GadgetList: cspgadget.GadgetListVersion},
	}
	raw, _ := json.Marshal(rows)
	if err := os.WriteFile(filepath.Join(dir, cspgadget.ResultsFile), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateScan(&db.ScanRecord{ScanID: scanID, ScanType: cspgadget.ModuleName, Target: "example.com", Status: "completed", StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

func TestMCPScanResultsReadsCSPGadgetCandidates(t *testing.T) {
	withTestSQLite(t)
	writeCSPGadgetScan(t, "csp-1")

	res := mcpCallTool("scan_results", map[string]any{"scan_id": "csp-1"})
	text := res["content"].([]map[string]any)[0]["text"].(string)
	if res["isError"] == true {
		t.Fatalf("scan_results: %s", text)
	}
	var out struct {
		Note     string                 `json:"note"`
		Total    int                    `json:"total_hosts"`
		Tiers    map[string]int         `json:"tiers"`
		Matched  int                    `json:"matched"`
		Returned []cspgadget.HostResult `json:"returned"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	if out.Total != 2 || out.Tiers["top"] != 1 || out.Tiers["low"] != 1 || len(out.Returned) != 2 {
		t.Fatalf("counts: %+v", out)
	}
	top := out.Returned[0]
	if top.Host != "app.example.com" || !top.Gadgets[0].Check.Verified || top.Gadgets[0].Check.Snippet == "" || top.CSPLine == "" {
		t.Fatalf("evidence lost: %+v", top)
	}
	if !strings.Contains(out.Note, "not findings") {
		t.Fatalf("note: %q", out.Note)
	}

	res = mcpCallTool("scan_results", map[string]any{"scan_id": "csp-1", "template": "wildcard"})
	text = res["content"].([]map[string]any)[0]["text"].(string)
	if err := json.Unmarshal([]byte(text), &out); err != nil || out.Matched != 1 || out.Returned[0].Host != "www.example.com" {
		t.Fatalf("filter on a signal: %s", text)
	}
}

func TestCSPGadgetRowsStayCandidates(t *testing.T) {
	if ingestableVulnFile(cspgadget.ResultsFile) {
		t.Fatal("csp-gadget candidates must never be ingested as findings")
	}
	if k := inferReconKind(cspgadget.ResultsFile); k != "csp-gadget" {
		t.Fatalf("kind = %q", k)
	}
	if m := inferModuleFromFileName(cspgadget.ResultsFile); m != "csp-gadget" {
		t.Fatalf("module = %q", m)
	}
	row := map[string]interface{}{
		"module": "csp-gadget", "host": "app.example.com", "matched-at": "https://app.example.com/",
		"tier": "top", "score": 95.0, "severity": "info", "signals": []interface{}{"mermaid", "jquery-ujs"},
	}
	pf := parseFindingFromObject(row, "")
	if pf.Kind != "csp-gadget" || pf.Severity != "info" || pf.Target != "https://app.example.com/" ||
		!strings.Contains(pf.Finding, "(top): mermaid, jquery-ujs") || pf.Raw["matched_at"] != "https://app.example.com/" {
		t.Fatalf("parsed row: %+v", pf)
	}
}
