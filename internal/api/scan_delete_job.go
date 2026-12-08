package api

// Bulk scan deletes run as a background job. Deleting one scan lists and
// removes its R2 objects, its row and its local folder; 800 of them take ~10
// minutes, far past the reverse proxy's 60s timeout — the request used to
// die with a 504 while the server kept deleting, so "Clear all" looked broken
// and then finished silently. Now the POST returns at once with a job the UI
// polls (GET /api/scans/delete-job) for progress. One job at a time.

import (
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// scanDeleteJob is the progress of one bulk delete (JSON for the UI).
type scanDeleteJob struct {
	Kind          string `json:"kind"` // clear_all | bulk_delete
	Actor         string `json:"actor"`
	Total         int    `json:"total"`
	Done          int    `json:"done"`
	Deleted       int    `json:"deleted"`
	SkippedActive int    `json:"skipped_active"`
	Failed        int    `json:"failed"`
	Error         string `json:"error,omitempty"` // first failure
	Running       bool   `json:"running"`
	StartedAt     int64  `json:"started_at"`
	FinishedAt    int64  `json:"finished_at,omitempty"`
}

var (
	scanDeleteMu  sync.Mutex
	scanDeleteCur *scanDeleteJob
	// Seams for tests.
	scanDeleteFn     = performScanDelete
	scanDeleteActive = ScanIsActiveInMemory
)

// scanDeleteSnapshot copies the current (or last) job; nil when none ran.
func scanDeleteSnapshot() *scanDeleteJob {
	scanDeleteMu.Lock()
	defer scanDeleteMu.Unlock()
	if scanDeleteCur == nil {
		return nil
	}
	cp := *scanDeleteCur
	return &cp
}

// startScanDeleteJob starts deleting ids in the background. It returns the
// running job and false when another delete is still in progress.
func startScanDeleteJob(kind, actor, ip string, ids []string) (scanDeleteJob, bool) {
	scanDeleteMu.Lock()
	if scanDeleteCur != nil && scanDeleteCur.Running {
		cp := *scanDeleteCur
		scanDeleteMu.Unlock()
		return cp, false
	}
	job := &scanDeleteJob{Kind: kind, Actor: firstNonEmptyStr(actor, "system"), Total: len(ids), Running: true,
		StartedAt: time.Now().UTC().Unix()}
	scanDeleteCur = job
	cp := *job
	scanDeleteMu.Unlock()
	go runScanDeleteJob(job, ip, ids)
	return cp, true
}

func runScanDeleteJob(job *scanDeleteJob, ip string, ids []string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[scan-delete] job panicked: %v", r)
			scanDeleteMu.Lock()
			job.Running, job.FinishedAt = false, time.Now().UTC().Unix()
			if job.Error == "" {
				job.Error = fmt.Sprint("internal error: ", r)
			}
			scanDeleteMu.Unlock()
		}
	}()
	// Sequential on purpose: performScanDelete keeps R2 objects another scan
	// still indexes, and two concurrent deletes of scans sharing objects
	// would each see the other and leak them.
	for _, id := range ids {
		var err error
		active := scanDeleteActive(id)
		if !active {
			_, err = scanDeleteFn(id)
		}
		scanDeleteMu.Lock()
		job.Done++
		switch {
		case active:
			job.SkippedActive++
		case err != nil:
			job.Failed++
			if job.Error == "" {
				job.Error = err.Error()
			}
		default:
			job.Deleted++
		}
		scanDeleteMu.Unlock()
	}
	scanDeleteMu.Lock()
	detail := fmt.Sprintf("%d deleted, %d skipped-active, %d failed", job.Deleted, job.SkippedActive, job.Failed)
	actor, kind := job.Actor, job.Kind
	scanDeleteMu.Unlock()
	if err := db.InsertAuditEvent(db.AuditEvent{Actor: actor, Action: "scan." + kind, Detail: detail, IP: ip}); err != nil {
		log.Printf("[audit] insert failed (scan.%s): %v", kind, err)
	}
	log.Printf("[scan-delete] %s by %s finished: %s", kind, actor, detail)
	// Finished only once the audit row is written: the next job (and anyone
	// polling) sees a complete record.
	scanDeleteMu.Lock()
	job.Running, job.FinishedAt = false, time.Now().UTC().Unix()
	scanDeleteMu.Unlock()
}

// respondScanDeleteJob starts the job and answers 202, or 409 with the job
// that is already running.
func respondScanDeleteJob(c *gin.Context, kind string, ids []string) {
	job, started := startScanDeleteJob(kind, currentUsername(c), c.ClientIP(), ids)
	if !started {
		c.JSON(http.StatusConflict, gin.H{"error": "another scan delete is still running", "job": job})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"ok": true, "started": true, "job": job})
}

// GET /api/scans/delete-job — progress of the current or last bulk delete.
func apiScanDeleteJob(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"job": scanDeleteSnapshot()})
}
