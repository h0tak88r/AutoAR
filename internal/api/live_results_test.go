package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

func liveResultsTestSetup(t *testing.T, scanID, status string) string {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("AUTOAR_RESULTS_DIR", "res")
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "live.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	db.SetDB(nil)
	t.Cleanup(func() {
		db.Close()
		db.SetDB(nil)
	})
	if err := db.Init(); err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateScan(&db.ScanRecord{ScanID: scanID, ScanType: "nuclei-full", Target: "example.com", Status: status, StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	dir := utils.GetScanResultsDir(scanID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func nucleiLine(t *testing.T, host, tpl, sev string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"template-id": tpl,
		"host":        host,
		"matched-at":  "https://" + host + "/login",
		"type":        "http",
		"timestamp":   "2026-12-18T09:00:00Z",
		"info":        map[string]any{"name": tpl + " check", "severity": sev},
	})
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// A finding stored while nuclei runs, and the same line read from the result
// file when it lands at the end, are one row; the scan shows it before the
// file exists.
func TestLiveRowsThenFileAreOneRow(t *testing.T) {
	scanID := "scan-live-1"
	dir := liveResultsTestSetup(t, scanID, "running")
	a := nucleiLine(t, "a.example.com", "exposed-login", "medium")
	b := nucleiLine(t, "b.example.com", "debug-page", "high")

	storeLiveLines([]liveLine{
		{scanID: scanID, source: "nuclei-public-http.json", line: a},
		{scanID: scanID, source: "nuclei-public-http.json", line: b},
		{scanID: scanID, source: "nuclei-public-http.json", line: []byte("not json\n")},
	})

	rows, err := collectParsedRows(scanID, "all", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("running scan, no files yet: want 2 live rows, got %d: %+v", len(rows), rows)
	}
	for _, r := range rows {
		if r.File != "nuclei-public-http.json" || r.Category != "vulnerability" || r.Raw["template_id"] == nil {
			t.Fatalf("live row lacks the file columns the scan page uses: %+v", r)
		}
	}
	if rows, _ := collectParsedRows(scanID, "recon", 100); len(rows) != 0 {
		t.Fatalf("recon section must not show vulnerability rows, got %d", len(rows))
	}

	// The scan ends: nuclei's file lands in the scan folder with one more line.
	c := nucleiLine(t, "c.example.com", "open-redirect", "low")
	path := filepath.Join(dir, "nuclei-public-http.json")
	if err := os.WriteFile(path, append(append(append([]byte{}, a...), b...), c...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syncScanResults(scanID); err != nil {
		t.Fatal(err)
	}
	n, last, err := db.ScanResultsStats(scanID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 || last == 0 {
		t.Fatalf("after the file landed: want 3 stored rows (2 live + 1 new), got %d", n)
	}
	rows, _ = collectParsedRows(scanID, "vulnerability", 100)
	if len(rows) != 3 {
		t.Fatalf("want 3 rows, got %d", len(rows))
	}

	// Reading again changes nothing (the file is stored and unchanged).
	if err := syncScanResults(scanID); err != nil {
		t.Fatal(err)
	}
	if n2, last2, _ := db.ScanResultsStats(scanID); n2 != 3 || last2 != last {
		t.Fatalf("a second read re-stored the file: count %d last id %d -> %d", n2, last, last2)
	}
}

// Files follow the scan page's rules: a raw file is dropped once its JSON
// replacement lands, tool inputs are never rows, and a changed file replaces
// its rows.
func TestSyncFollowsSupersededFiles(t *testing.T) {
	scanID := "scan-live-2"
	dir := liveResultsTestSetup(t, scanID, "running")
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("live-hosts.txt", "a.example.com\nb.example.com\n")
	write("dangling-ip.txt", "a.example.com -> 203.0.113.7 dangling\n")
	if err := syncScanResults(scanID); err != nil {
		t.Fatal(err)
	}
	sources, _ := db.ListScanResultSources(scanID)
	if s, ok := sources["live-hosts.txt"]; ok && (!s.Skipped || s.Rows != 0) {
		t.Fatalf("a tool input must never be rows, got %+v", s)
	}
	if s := sources["dangling-ip.txt"]; s.Skipped || s.Rows == 0 {
		t.Fatalf("the raw file is the only DNS result so far: %+v", s)
	}

	write("dns-takeover-vulnerabilities.json", `{"findings":[{"target":"a.example.com","finding":"dangling A record","severity":"high"}]}`)
	if err := syncScanResults(scanID); err != nil {
		t.Fatal(err)
	}
	sources, _ = db.ListScanResultSources(scanID)
	if s := sources["dangling-ip.txt"]; !s.Skipped {
		t.Fatalf("raw file must be dropped once its JSON landed: %+v", s)
	}
	rows, _ := collectParsedRows(scanID, "all", 100)
	if len(rows) != 1 || rows[0].File != "dns-takeover-vulnerabilities.json" {
		t.Fatalf("want only the JSON row, got %+v", rows)
	}

	// The JSON is rewritten with two findings: its rows are replaced.
	time.Sleep(10 * time.Millisecond) // a distinct mtime
	write("dns-takeover-vulnerabilities.json", `{"findings":[{"target":"a.example.com","finding":"dangling A record","severity":"high"},{"target":"b.example.com","finding":"dangling CNAME","severity":"medium"}]}`)
	if err := syncScanResults(scanID); err != nil {
		t.Fatal(err)
	}
	if rows, _ := collectParsedRows(scanID, "all", 100); len(rows) != 2 {
		t.Fatalf("rewritten file: want 2 rows, got %d", len(rows))
	}

	// The scan is deleted: its rows go with it.
	if err := db.DeleteScan(scanID); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := db.ScanResultsStats(scanID); n != 0 {
		t.Fatalf("deleted scan kept %d rows", n)
	}
}

// One live source stores at most liveSourceRowCap rows; the rest stays in
// its file.
func TestLiveSourceRowCap(t *testing.T) {
	scanID := "scan-live-3"
	liveResultsTestSetup(t, scanID, "running")
	var lines []liveLine
	for i := 0; i < liveSourceRowCap+25; i++ {
		host := "h" + strconv.Itoa(i) + ".example.com"
		lines = append(lines, liveLine{scanID: scanID, source: "nuclei-public-http.json", line: nucleiLine(t, host, "tech-detect", "info")})
	}
	for start := 0; start < len(lines); start += liveFlushRows {
		storeLiveLines(lines[start:min(start+liveFlushRows, len(lines))])
	}
	if n, _, _ := db.ScanResultsStats(scanID); n != liveSourceRowCap {
		t.Fatalf("want %d rows, got %d", liveSourceRowCap, n)
	}
}

// MCP scan_results returns a running scan's stored rows when the scan has
// no JSONL files on disk (it used to answer "no result files").
func TestMCPScanResultsReadsStoredRows(t *testing.T) {
	scanID := "scan-live-4"
	liveResultsTestSetup(t, scanID, "running")
	storeLiveLines([]liveLine{
		{scanID: scanID, source: "nuclei-public-http.json", line: nucleiLine(t, "a.example.com", "exposed-login", "medium")},
		{scanID: scanID, source: "nuclei-public-http.json", line: nucleiLine(t, "b.example.com", "debug-page", "high")},
	})
	out := mcpScanResults(map[string]any{"scan_id": scanID, "template": "debug"})
	if out["isError"] == true {
		t.Fatalf("MCP error: %v", out)
	}
	content, _ := out["content"].([]map[string]any)
	if len(content) == 0 {
		raw, _ := json.Marshal(out)
		var env struct {
			Content []struct{ Text string } `json:"content"`
		}
		_ = json.Unmarshal(raw, &env)
		if len(env.Content) == 0 {
			t.Fatalf("no content: %s", raw)
		}
		content = []map[string]any{{"text": env.Content[0].Text}}
	}
	text, _ := content[0]["text"].(string)
	var got struct {
		Status    string `json:"status"`
		TotalHits int    `json:"total_hits"`
		Returned  []struct {
			Host      string `json:"host"`
			MatchedAt string `json:"matched_at"`
			Template  string `json:"template"`
			Severity  string `json:"severity"`
		} `json:"returned"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("MCP text is not JSON: %v: %s", err, text)
	}
	if got.Status != "running" || got.TotalHits != 1 || len(got.Returned) != 1 {
		t.Fatalf("want 1 hit of a running scan, got %s", text)
	}
	if h := got.Returned[0]; h.Host != "b.example.com" || h.Template != "debug-page" || h.Severity != "high" || !strings.Contains(h.MatchedAt, "/login") {
		t.Fatalf("hit lacks host, template, severity or matched-at: %s", text)
	}
	for _, want := range []string{`debug-page`, `b.example.com`} {
		if !strings.Contains(text, want) {
			t.Fatalf("MCP answer lacks %q: %s", want, text)
		}
	}
	if strings.Contains(text, "exposed-login") {
		t.Fatalf("template filter let another template through: %s", text)
	}
}
