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
	_ = db.UpdateScanStatus("old", "completed")
	_ = db.UpdateScanStatus("rp", "completed")
	queueFinishedScans()
	queueFinishedScans()
	if p := scanImports.pending; len(p) != 2 || p[0].ScanID != "rp" {
		t.Fatalf("pending %+v (each once, the race pass first, the running scan not at all)", p)
	}

	// Import scan on one that waits already changes that entry.
	queueScanImport(scanImport{ScanID: "old", IncludeInfo: true}, true)
	if p := scanImports.pending; len(p) != 2 || p[0].IncludeInfo || !p[1].IncludeInfo {
		t.Fatalf("pending %+v", p)
	}
	if j, ok := scanImports.next(); !ok || j.ScanID != "rp" || len(scanImports.pending) != 1 {
		t.Fatalf("next = %+v, %v", j, ok)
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
		_, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		mr := multipart.NewReader(r.Body, params["boundary"])
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			b, _ := io.ReadAll(p)
			switch p.FormName() {
			case "payload_json":
				var pj map[string]any
				_ = json.Unmarshal(b, &pj)
				content, _ = pj["content"].(string)
				mentions = pj["allowed_mentions"]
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
	if !strings.Contains(content, "Exposed .env") || !strings.Contains(content, "<https://autoar.example.com/findings?id="+idStr(bare.ID)+">") || file != "" {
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
	if file != "## Title\nOpen redirect" || !strings.HasSuffix(content, "Report attached.") {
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
	if w, _ := doJSON(r, http.MethodPost, "/api/findings/"+idStr(bare.ID)+"/notify", `{}`); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "no findings webhook") {
		t.Fatalf("without a webhook: %d %s", w.Code, w.Body.String())
	}
}
