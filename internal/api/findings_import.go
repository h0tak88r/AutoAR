package api

// When scans go into Findings: one worker takes them from a queue, fed by a
// poller that sees every scan that finishes (race passes first), by a sweep that
// is still running, and by Import scan on the Findings page and over MCP.

import (
	"context"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/triage"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	// scanImportWatermarkKey is the unix time of the newest finished scan already
	// queued. Its name is from the AI review that came with the import before.
	scanImportWatermarkKey = "ai_triage_scan_watermark"
	scanImportPollInterval = time.Minute
)

type scanImport struct {
	ScanID      string
	Reason      string // for the log
	IncludeInfo bool   // also info-level nuclei detections
	Finished    bool   // the scan is over: tell Discord what it found
}

type scanImportQueue struct {
	mu      sync.Mutex
	pending []scanImport
	wake    chan struct{}
}

var scanImports = &scanImportQueue{wake: make(chan struct{}, 1)}

// queueScanImport adds a scan to the queue, once. front puts it ahead of
// everything waiting: for race passes, where minutes matter, and for a person
// who waits.
func queueScanImport(job scanImport, front bool) {
	q := scanImports
	q.mu.Lock()
	for i := range q.pending {
		if q.pending[i].ScanID == job.ScanID {
			q.pending[i].IncludeInfo = q.pending[i].IncludeInfo || job.IncludeInfo
			q.pending[i].Finished = q.pending[i].Finished || job.Finished
			q.mu.Unlock()
			return
		}
	}
	if front {
		q.pending = append([]scanImport{job}, q.pending...)
	} else {
		q.pending = append(q.pending, job)
	}
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *scanImportQueue) next() (scanImport, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.pending) == 0 {
		return scanImport{}, false
	}
	j := q.pending[0]
	q.pending = q.pending[1:]
	return j, true
}

// runScanImport imports one scan and tells Discord when it is over.
func runScanImport(j scanImport) {
	hits, created := ingestScanFindings(j.ScanID, j.IncludeInfo)
	log.Printf("[findings] %s (%s): hits=%d new=%d", j.ScanID, j.Reason, hits, created)
	if j.Finished {
		sendNewFindings(j.ScanID)
	}
}

// newFindingsMu keeps a scan that finishes twice from telling the same findings twice.
var newFindingsMu sync.Mutex

// sendNewFindings posts one message to the channel for new findings with what a finished
// scan was the first to find. A scan that ran out of time can be resumed and then
// finishes again: that message has only what came after the first one. A scan with
// a webhook of its own tells that one. The AI reviews the hits in the message
// before it goes out, so every line carries its Ai-Review value.
func sendNewFindings(scanID string) {
	own := utils.ScanWebhook(scanID) != ""
	if !own && !utils.DiscordConfigured("findings_new") {
		return
	}
	toldKey := "findings_told_" + scanID
	worst, total, last, err := db.NewScanFindings(scanID, int64(db.GetSettingInt(toldKey, 0)), 25)
	if err == nil && total > 0 {
		var scan *db.ScanRecord
		if scan, err = db.GetScan(scanID); err == nil {
			reviews := aiReviewFindings(scanID, worst, total)
			card := triage.ScanCard(scan, total, worst, publicOrigin(), reviews)
			if own {
				utils.QueueScanDiscord(scanID, "findings_new", card)
			} else {
				err = utils.SendDiscord(context.Background(), "findings_new", card)
			}
		}
		if err == nil && scan.Status != "completed" {
			err = db.SetSetting(toldKey, strconv.FormatInt(last, 10))
		}
	}
	if err != nil {
		log.Printf("[findings] %s: telling Discord: %v", scanID, err)
	}
}

// queueFinishedScans queues the scans that finished since the watermark. The
// first run only sets it, so a new installation never imports old scans.
func queueFinishedScans() {
	wm := int64(db.GetSettingInt(scanImportWatermarkKey, 0))
	if wm == 0 {
		_ = db.SetSetting(scanImportWatermarkKey, strconv.FormatInt(time.Now().Unix(), 10))
		return
	}
	scans, err := db.ListRecentScans(200)
	if err != nil {
		return
	}
	var done []*db.ScanRecord
	for _, s := range scans {
		if s == nil || s.CompletedAt == nil || s.CompletedAt.Unix() <= wm {
			continue
		}
		switch strings.ToLower(s.Status) {
		case "completed", "done", "timed_out":
			done = append(done, s)
		}
	}
	sort.Slice(done, func(i, j int) bool { return done[i].CompletedAt.Before(*done[j].CompletedAt) })
	for _, s := range done {
		queueScanImport(scanImport{ScanID: s.ScanID, Reason: "finished: " + s.ScanType + " " + s.Target, Finished: true}, s.Target == "race-pass")
		if t := s.CompletedAt.Unix(); t > wm {
			wm = t
		}
	}
	if len(done) > 0 {
		_ = db.SetSetting(scanImportWatermarkKey, strconv.FormatInt(wm, 10))
	}
}

// StartFindingsImport starts the worker and the poller.
func StartFindingsImport() {
	// Once per database: the AI reviews from before Findings had them became findings.
	utils.SafeGo("findings:merge", func() {
		created, linked, err := db.MergeTriageIntoFindings()
		if err != nil {
			log.Printf("[findings] merging old AI reviews into findings: %v", err)
		} else if created+linked > 0 {
			log.Printf("[findings] merged old AI reviews into findings: %d created, %d linked", created, linked)
		}
	})
	go func() {
		for {
			if j, ok := scanImports.next(); ok {
				tell := j.Finished
				j.Finished = false
				utils.GuardedRun("findings:import", func() { runScanImport(j) })
				if tell { // its message waits for the AI, the next import does not
					utils.SafeGo("findings:tell", func() {
						newFindingsMu.Lock()
						defer newFindingsMu.Unlock()
						sendNewFindings(j.ScanID)
					})
				}
			} else {
				<-scanImports.wake
			}
		}
	}()
	go func() {
		for range time.Tick(scanImportPollInterval) {
			utils.GuardedRun("findings:poll", queueFinishedScans)
		}
	}()
}
