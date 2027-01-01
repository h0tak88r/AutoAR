package api

import (
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/tidwall/gjson"
)

func TestFinishedScansAreQueuedOnce(t *testing.T) {
	setupUsersTestDB(t)
	shared := scanImports
	scanImports = &scanImportQueue{wake: make(chan struct{}, 1)}
	t.Cleanup(func() { scanImports = shared })

	// The first look only arms the watermark: old scans are not imported.
	queueFinishedScans()
	if db.GetSettingInt(scanImportWatermarkKey, 0) == 0 {
		t.Fatal("watermark not armed")
	}
	_ = db.SetSetting(scanImportWatermarkKey, "1000")
	done := time.Unix(2000, 0)
	for _, s := range []*db.ScanRecord{
		{ScanID: "old", ScanType: "nuclei", Target: "a.com", Status: "completed"},
		{ScanID: "rp", ScanType: "nuclei", Target: "race-pass", Status: "completed"},
		{ScanID: "running", ScanType: "nuclei", Target: "b.com", Status: "running"},
	} {
		s.StartedAt, s.LastUpdate = done, done
		if err := db.CreateScan(s); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.UpdateScanStatus("old", "timed_out")
	_ = db.UpdateScanStatus("rp", "completed")
	queueFinishedScans()
	if p := scanImports.pending; len(p) != 2 || p[0].ScanID != "rp" || !p[0].Finished || !p[1].Finished {
		t.Fatalf("pending %+v (the race pass first, the running scan not at all)", p)
	}

	// Import scan on one that waits already changes that entry.
	queueScanImport(scanImport{ScanID: "old", IncludeInfo: true}, true)
	if p := scanImports.pending; len(p) != 2 || p[0].IncludeInfo || !p[1].IncludeInfo || !p[1].Finished {
		t.Fatalf("pending %+v", p)
	}
	for _, want := range []string{"rp", "old"} {
		if j, ok := scanImports.next(); !ok || j.ScanID != want {
			t.Fatalf("next = %+v, %v, want %s", j, ok, want)
		}
	}
	if queueFinishedScans(); len(scanImports.pending) != 0 {
		t.Fatalf("the next look queues them again: %+v", scanImports.pending)
	}
}

// A finished scan is one message with all its new findings of medium severity
// and up. Imports while it runs, a scan without news and an empty webhook are none.
func TestFinishedScanIsOneDiscordMessage(t *testing.T) {
	withTestDB(t)
	t.Setenv("AUTOAR_PUBLIC_URL", "https://autoar.example.com")
	t.Setenv("MONITOR_WEBHOOK_URL", "")
	var posts []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		card := gjson.GetBytes(raw, "embeds.0")
		posts = append(posts, card.Get("title").Str+"\n"+card.Get("description").Str+"\n"+card.Get("url").Str)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()
	t.Setenv("WEBHOOK_FINDINGS", hook.URL)

	hit := func(name, severity, host string) string {
		return `{"template-id":"` + severity + `-t","info":{"name":"` + name + `","severity":"` + severity + `"},"type":"http","host":"https://` + host + `","matched-at":"https://` + host + `/x"}` + "\n"
	}
	env, redirect, banner := hit("Exposed .env", "high", "app.acme.com"), hit("Open redirect", "medium", "www.acme.com"), hit("Verbose banner", "low", "acme.com")
	scan := func(id, results string) {
		t.Helper()
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "nuclei", Target: "acme.com", Status: "running", StartedAt: time.Now(), LastUpdate: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := db.AppendScanArtifact(&db.ScanArtifact{ScanID: id, FileName: "nuclei-results.jsonl", LocalPath: writeScanFile(t, id, "nuclei-results.jsonl", results), Module: "nuclei"}); err != nil {
			t.Fatal(err)
		}
	}

	failWriteupAI(t, "no AI is set up")
	scan("scan-msg-1", redirect)
	runScanImport(scanImport{ScanID: "scan-msg-1"})
	if len(posts) != 0 {
		t.Fatalf("a scan that still runs: %q", posts)
	}
	writeScanFile(t, "scan-msg-1", "nuclei-results.jsonl", redirect+banner+env)
	runScanImport(scanImport{ScanID: "scan-msg-1", Finished: true})
	want := "2 new findings, medium and up\n" +
		"**high** [Exposed .env](https://autoar.example.com/findings?id=3) · app.acme.com · Ai-Review: Not-Sure\n" +
		"**medium** [Open redirect](https://autoar.example.com/findings?id=1) · www.acme.com · Ai-Review: Not-Sure\n" +
		"https://autoar.example.com/scans/scan-msg-1"
	if len(posts) != 1 || posts[0] != want {
		t.Fatalf("got %q\nwant %q", posts, want)
	}

	// One that ran out of time, was resumed and finishes again has a message with the rest.
	sqli, panel := hit("SQL injection", "critical", "db.acme.com"), hit("Open panel", "medium", "admin.acme.com")
	scan("scan-msg-4", sqli)
	for _, run := range []struct{ results, status string }{{sqli, "timed_out"}, {sqli + panel, "timed_out"}, {sqli + panel, "completed"}} {
		writeScanFile(t, "scan-msg-4", "nuclei-results.jsonl", run.results)
		if err := db.UpdateScanStatus("scan-msg-4", run.status); err != nil {
			t.Fatal(err)
		}
		runScanImport(scanImport{ScanID: "scan-msg-4", Finished: true})
	}
	if len(posts) != 3 || !strings.HasPrefix(posts[1], "1 new finding,") || !strings.Contains(posts[1], "SQL injection") ||
		!strings.HasPrefix(posts[2], "1 new finding,") || !strings.Contains(posts[2], "Open panel") {
		t.Fatalf("a resumed scan: %q", posts[1:])
	}

	scan("scan-msg-2", redirect+banner+env)
	runScanImport(scanImport{ScanID: "scan-msg-2", Finished: true})
	t.Setenv("WEBHOOK_FINDINGS", "")
	scan("scan-msg-3", hit("SQL injection", "critical", "shop.acme.com"))
	runScanImport(scanImport{ScanID: "scan-msg-3", Finished: true})
	if len(posts) != 3 {
		t.Fatalf("nothing new, or no webhook: %q", posts[3:])
	}
}

// Send to Discord posts the finding with its report as a file; a finding without
// a report goes without one.
func TestSendFindingToDiscord(t *testing.T) {
	setupUsersTestDB(t)
	t.Setenv("AUTOAR_PUBLIC_URL", "https://autoar.example.com/")
	var content, file string
	var mentions any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content, file, mentions = "", "", nil
		read := func(b []byte) {
			var pj map[string]any
			_ = json.Unmarshal(b, &pj)
			content = gjson.GetBytes(b, "embeds.0.title").Str + " " + gjson.GetBytes(b, "embeds.0.url").Str
			mentions = pj["allowed_mentions"]
		}
		kind, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if kind == "application/json" {
			b, _ := io.ReadAll(r.Body)
			read(b)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		mr := multipart.NewReader(r.Body, params["boundary"])
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			b, _ := io.ReadAll(p)
			switch p.FormName() {
			case "payload_json":
				read(b)
			case "files[0]":
				file = string(b)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()
	t.Setenv("WEBHOOK_FINDINGS", hook.URL)

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/findings/:id/notify", apiFindingNotify)
	send := func(id int64) {
		t.Helper()
		if w, _ := doJSON(r, http.MethodPost, "/api/findings/"+idStr(id)+"/notify", `{}`); w.Code != http.StatusOK {
			t.Fatalf("notify: %d %s", w.Code, w.Body.String())
		}
	}

	bare := &db.Finding{Title: "Exposed .env", Host: "app.acme.com", Severity: "high"}
	if err := db.CreateFinding(bare); err != nil {
		t.Fatal(err)
	}
	send(bare.ID)
	if !strings.Contains(content, "Exposed .env") || !strings.Contains(content, "https://autoar.example.com/findings?id="+idStr(bare.ID)) || file != "" {
		t.Fatalf("content=%q file=%q", content, file)
	}
	if m, ok := mentions.(map[string]any); !ok || m["parse"] == nil {
		t.Fatalf("allowed_mentions not sent: %#v", mentions)
	}

	// The draft of an old AI review is the report until somebody writes one.
	drafted := &db.Finding{Title: "Open redirect", Host: "acme.com", Severity: "medium", FKey: "fk-drafted"}
	if err := db.CreateFinding(drafted); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertTriage(&db.TriageRecord{ID: drafted.FKey, Title: "Open redirect", Verdict: "true_positive", Status: "done",
		ReportMD: "## Title\nOpen redirect"}); err != nil {
		t.Fatal(err)
	}
	send(drafted.ID)
	if file != "## Title\nOpen redirect" || !strings.HasPrefix(content, "Open redirect ") {
		t.Fatalf("content=%q file=%q", content, file)
	}
	if f, _ := db.GetFinding(drafted.ID); f.AI == nil || f.AI.NotifiedAt == 0 {
		t.Fatalf("the time it was sent is not stored: %+v", f.AI)
	}
	if err := db.UpdateFindingReport(drafted.ID, "# Mine"); err != nil {
		t.Fatal(err)
	}
	if send(drafted.ID); file != "# Mine" {
		t.Fatalf("file=%q", file)
	}

	// No webhook: an error a person can read.
	t.Setenv("WEBHOOK_FINDINGS", "")
	t.Setenv("MONITOR_WEBHOOK_URL", "")
	if w, _ := doJSON(r, http.MethodPost, "/api/findings/"+idStr(bare.ID)+"/notify", `{}`); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "no Discord channel or webhook") {
		t.Fatalf("without a webhook: %d %s", w.Code, w.Body.String())
	}
}
