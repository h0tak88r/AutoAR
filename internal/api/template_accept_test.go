package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
)

// A template that nuclei cannot load is refused where it is given, with nuclei's
// reason, and nothing of the scan is kept. A sweep with one used to fail when its
// turn came, hours later.
func TestTemplateThatDoesNotLoadIsRefused(t *testing.T) {
	env := newMemberPagesEnv(t)
	t.Setenv("HOME", t.TempDir())
	scheduleClockAt(t, "2026-12-25T00:00:00Z")
	hosts, batch, pass := listLiveHostsAfter, runSweepBatch, runTargetedPassFn
	t.Cleanup(func() { listLiveHostsAfter, runSweepBatch, runTargetedPassFn = hosts, batch, pass })
	listLiveHostsAfter = func(int64, int) ([]db.GlobalSubdomain, int64, error) { return nil, 0, nil }
	runSweepBatch = func(context.Context, string, string, string, int, func(*output.ResultEvent)) error { return nil }
	runTargetedPassFn = func(targetedPassSpec) targetedPassResult { return targetedPassResult{} }
	if err := db.InsertSubdomain("example.com", "portal.example.com", true, "", "https://portal.example.com", 0, 200); err != nil {
		t.Fatal(err)
	}
	backlog, _ := db.FingerprintBacklog(5)
	if err := db.SaveFingerprints([]db.FingerprintResult{{ID: backlog[0].ID, Title: "Acme portal"}}); err != nil {
		t.Fatal(err)
	}

	broken := strings.Replace(goodAITemplate, "  - method: GET\n", "  - method: GET\n    max-request: 1\n", 1)
	const reason = "field max-request not found in type http.Request"
	writeTestFile(t, "nuclei-templates/http/broken.yaml", broken)
	writeTestFile(t, "nuclei-templates/http/good.yaml", goodAITemplate)
	writeTestFile(t, "new-results/global-subdomains/templates/scan-old.yaml", broken)
	saved, err := realPath("new-results/global-subdomains/templates/scan-old.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateScan(&db.ScanRecord{ScanID: "scan-old", ScanType: "nuclei", Target: "global-subdomains", Status: "failed",
		Command: "inprocess:nuclei target=global-subdomains template=" + saved, StartedAt: time.Now(), LastUpdate: time.Now()}); err != nil {
		t.Fatal(err)
	}

	r := SetupAPI()
	post := func(path string, body map[string]any) string {
		w := req(t, r, http.MethodPost, path, env.admin, body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s answered %d", path, w.Code)
		}
		return w.Body.String()
	}
	runScan := func(args map[string]any) string {
		args["type"] = "nuclei"
		res := mcpCallTool("run_scan", args)
		return res["content"].([]map[string]any)[0]["text"].(string)
	}
	schedule := func(endpoint, template string) string {
		at, body := "03:00", mcpJSON(map[string]any{"template": template})
		if err := saveSchedule(&db.ScanSchedule{}, scheduleEdit{Endpoint: endpoint, Payload: json.RawMessage(body), At: &at}, "alice", false); err != nil {
			return err.Error()
		}
		return "accepted"
	}
	for where, got := range map[string]string{
		"page, pasted":       post("/api/subdomains/nuclei/run", map[string]any{"template": broken}),
		"page, a file":       post("/api/subdomains/nuclei/run", map[string]any{"template": "http/broken.yaml"}),
		"page, targeted":     post("/api/subdomains/nuclei/run", map[string]any{"template": broken, "targeted": true}),
		"root pipeline":      post("/api/pipeline/root-scan", map[string]any{"template": broken}),
		"run again":          post("/api/scans/scan-old/rescan", nil),
		"MCP, all hosts":     runScan(map[string]any{"template": broken}),
		"MCP, named hosts":   runScan(map[string]any{"template": broken, "hosts": "acme"}),
		"MCP, a file":        runScan(map[string]any{"template": "http/broken.yaml", "hosts": "acme"}),
		"schedule, pasted":   schedule(routeTemplate, broken),
		"schedule, a file":   schedule(routeTemplate, "http/broken.yaml"),
		"scheduled pipeline": schedule(routePipeline, broken),
	} {
		if !strings.Contains(got, "nuclei does not accept this template") || !strings.Contains(got, reason) {
			t.Errorf("%s: %s", where, got)
		}
	}
	if files, _ := os.ReadDir(filepath.Dir(saved)); len(files) != 1 {
		t.Errorf("%d templates kept for scans that never started", len(files)-1)
	}
	if scans, _ := db.ListRecentScans(10); len(scans) != 1 {
		t.Errorf("%d scans were recorded for refused templates", len(scans)-1)
	}

	// What loads is taken as before, a folder without a look at each file.
	calls := 0
	pocdayCompileCheck = func(ctx context.Context, path string) error { calls++; return nuclei.ValidateTemplateFile(ctx, path) }
	t.Cleanup(func() { pocdayCompileCheck = nuclei.ValidateTemplateFile })
	for _, template := range []string{goodAITemplate, "http/good.yaml", "http"} {
		id, _, err := launchGlobalNuclei(template, "", "alice", false, "")
		if err != nil {
			t.Fatalf("%.20q: %v", template, err)
		}
		waitFor(t, "the sweep to end", func() bool { return !scanWorkerTracked(id) && scanStatus(id) != "" })
	}
	if calls != 2 {
		t.Errorf("%d compiles for a pasted template, a file and a folder", calls)
	}
}
