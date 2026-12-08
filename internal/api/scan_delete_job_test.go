package api

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func withFakeScanDelete(t *testing.T, del func(string) (int, error), active func(string) bool) {
	t.Helper()
	oDel, oActive := scanDeleteFn, scanDeleteActive
	scanDeleteFn, scanDeleteActive = del, active
	t.Cleanup(func() {
		waitScanDeleteIdle(t)
		scanDeleteFn, scanDeleteActive = oDel, oActive
		scanDeleteMu.Lock()
		scanDeleteCur = nil
		scanDeleteMu.Unlock()
	})
}

func waitScanDeleteIdle(t *testing.T) *scanDeleteJob {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		j := scanDeleteSnapshot()
		if j == nil || !j.Running {
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan delete job still running: %+v", j)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The bulk delete answers at once and works in the background, so a long
// "Clear all" can no longer die behind the proxy's 504 halfway through.
func TestScanDeleteJobRunsInBackground(t *testing.T) {
	withTestSQLite(t)
	release := make(chan struct{})
	var seen []string
	withFakeScanDelete(t, func(id string) (int, error) {
		if id == "scan-a" {
			<-release // the first delete is slow
		}
		seen = append(seen, id)
		if id == "scan-bad" {
			return 0, errors.New("r2 unavailable")
		}
		return 1, nil
	}, func(id string) bool { return id == "scan-live" })

	r := findingsRouter()
	r.POST("/api/scans/bulk-delete", apiBulkDeleteScans)
	r.POST("/api/scans/clear-all", apiClearAllScans)
	r.GET("/api/scans/delete-job", apiScanDeleteJob)

	if w, out := doJSON(r, http.MethodGet, "/api/scans/delete-job", ""); w.Code != http.StatusOK || out["job"] != nil {
		t.Fatalf("no job yet: %d %v", w.Code, out)
	}
	w, out := doJSON(r, http.MethodPost, "/api/scans/bulk-delete", `{"scan_ids":["scan-a","scan-live","scan-a","scan-b","scan-bad"]}`)
	if w.Code != http.StatusAccepted || out["started"] != true {
		t.Fatalf("bulk delete must answer 202 at once: %d %v", w.Code, out)
	}
	if job := out["job"].(map[string]any); job["total"] != float64(4) || job["running"] != true || job["kind"] != "bulk_delete" {
		t.Fatalf("job: %v", job)
	}
	// While it runs, a second bulk delete is refused with the running job.
	if w, out := doJSON(r, http.MethodPost, "/api/scans/clear-all", `{}`); w.Code != http.StatusConflict || out["job"] == nil {
		t.Fatalf("concurrent clear-all: %d %v", w.Code, out)
	}
	if _, out := doJSON(r, http.MethodGet, "/api/scans/delete-job", ""); out["job"].(map[string]any)["running"] != true {
		t.Fatalf("progress while running: %v", out)
	}
	close(release)
	job := waitScanDeleteIdle(t)
	if job.Done != 4 || job.Deleted != 2 || job.SkippedActive != 1 || job.Failed != 1 || !strings.Contains(job.Error, "r2 unavailable") || job.FinishedAt == 0 {
		t.Fatalf("final job: %+v", job)
	}
	if strings.Join(seen, ",") != "scan-a,scan-b,scan-bad" {
		t.Fatalf("an active scan must never be deleted: %v", seen)
	}
	events, _ := db.ListAuditEvents(10, "", "scan.bulk_delete")
	if len(events) != 1 || events[0].Detail != "2 deleted, 1 skipped-active, 1 failed" {
		t.Fatalf("audit: %+v", events)
	}
	// Finished: a new job may start.
	if w, _ := doJSON(r, http.MethodPost, "/api/scans/clear-all", `{}`); w.Code != http.StatusAccepted {
		t.Fatalf("clear-all after the job finished = %d", w.Code)
	}
	if w, _ := doJSON(r, http.MethodPost, "/api/scans/bulk-delete", `{"scan_ids":[" "]}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty ids = %d", w.Code)
	}
}
