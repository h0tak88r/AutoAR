package api

// list_scans and the queue view. A launched scan gets its row at once: status
// "queued" while every scan slot is busy, "running" once it has one. list_scans
// shows those active rows first, then finished ones.

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const (
	mcpListScansDefault = 20
	mcpListScansMax     = 200
)

// mcpActiveScanStatuses are the statuses of a scan that has not finished.
var mcpActiveScanStatuses = map[string]bool{
	db.ScanStatusQueued: true, "running": true, "starting": true, "paused": true, "cancelling": true,
}

// mcpFinishedScanStatuses are the statuses db.ListRecentScans returns.
var mcpFinishedScanStatuses = map[string]bool{
	"completed": true, "failed": true, "cancelled": true, "timed_out": true,
}

// mcpListScans answers list_scans: active scans (queued, running, paused)
// first, then finished ones, newest first in each group. status filters by
// "active", "finished" or one exact status.
func mcpListScans(role string, args map[string]any) map[string]any {
	limit := mcpListScansDefault
	if f, ok := args["limit"].(float64); ok && f >= 1 {
		limit = int(f)
	}
	if limit > mcpListScansMax {
		limit = mcpListScansMax
	}
	status, _ := args["status"].(string)
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "" && status != "active" && status != "finished" &&
		!mcpActiveScanStatuses[status] && !mcpFinishedScanStatuses[status] {
		return mcpErr(fmt.Errorf("status must be active, finished, queued, running, paused, cancelling, completed, failed, cancelled or timed_out"))
	}

	var rows []*db.ScanRecord
	if status == "" || status == "active" || mcpActiveScanStatuses[status] {
		active, err := db.ListActiveScans()
		if err != nil {
			return mcpErr(err)
		}
		rows = append(rows, mergeActiveScansFromMemory(active)...)
	}
	if status == "" || status == "finished" || mcpFinishedScanStatuses[status] {
		// An exact status is filtered below, so read enough rows to fill the page.
		n := limit
		if mcpFinishedScanStatuses[status] {
			n = mcpListScansMax * 5
		}
		done, err := db.ListRecentScans(n)
		if err != nil {
			return mcpErr(err)
		}
		rows = append(rows, done...)
	}
	if status != "" && status != "active" && status != "finished" {
		kept := rows[:0]
		for _, r := range rows {
			if r != nil && strings.EqualFold(r.Status, status) {
				kept = append(kept, r)
			}
		}
		rows = kept
	}
	rows = withPauseState(mcpScanRows(role, rows))

	running, queued, paused := 0, 0, 0
	for _, r := range rows {
		switch strings.ToLower(r.Status) {
		case db.ScanStatusQueued:
			queued++
		case "running", "starting":
			running++
		case scanStatusPaused:
			paused++
		}
	}
	total := len(rows)
	if len(rows) > limit {
		rows = rows[:limit]
	}
	waiting := ""
	if paused > 0 {
		waiting = fmt.Sprintf(", %d paused (scan_control resume goes on)", paused)
	}
	head := fmt.Sprintf("%d scan(s) shown of %d — %d running, %d queued%s (%d scan slots; a queued scan starts on its own when a slot frees):",
		len(rows), total, running, queued, waiting, scanSlots.Limit())
	return mcpText(head + "\n" + mcpJSON(rows))
}

// scanQueueInfo is where a queued scan stands.
type scanQueueInfo struct {
	Position int    `json:"position"` // 1 = next to start
	Queued   int    `json:"queued"`   // scans waiting, this one included
	Slots    int    `json:"slots"`    // scans that run at the same time
	Note     string `json:"note"`
}

// scanQueueState returns rec's place in the queue, or nil when it is not queued.
func scanQueueState(rec *db.ScanRecord) *scanQueueInfo {
	if rec == nil || !strings.EqualFold(rec.Status, db.ScanStatusQueued) {
		return nil
	}
	active, err := db.ListActiveScans()
	if err != nil {
		return nil
	}
	var waiting []*db.ScanRecord
	for _, r := range active {
		if r != nil && strings.EqualFold(r.Status, db.ScanStatusQueued) {
			waiting = append(waiting, r)
		}
	}
	first := map[string]bool{}
	for _, r := range waiting {
		first[r.ScanID] = scanRunsFirst(r.ScanID)
	}
	// last_update is when it joined the queue; a scan that goes on started long before.
	sort.SliceStable(waiting, func(i, j int) bool {
		if a, b := first[waiting[i].ScanID], first[waiting[j].ScanID]; a != b {
			return a
		}
		return waiting[i].LastUpdate.Before(waiting[j].LastUpdate)
	})
	pos := 0
	for i, r := range waiting {
		if r.ScanID == rec.ScanID {
			pos = i + 1
			break
		}
	}
	return &scanQueueInfo{
		Position: pos,
		Queued:   len(waiting),
		Slots:    scanSlots.Limit(),
		Note:     "all scan slots are busy; this scan starts on its own when one frees (started_at is reset then). scan_control run_first puts it before all others, cancel removes it from the queue.",
	}
}

// mcpLaunchWait is how long run_scan waits for a new scan's row.
var mcpLaunchWait = 2 * time.Second

// mcpLaunchState tells run_scan's caller whether the new scan started or is
// queued. The row is written by the launch's own goroutine, so it may take a
// moment to appear.
func mcpLaunchState(scanID string) string {
	deadline := time.Now().Add(mcpLaunchWait)
	for {
		rec, err := db.GetScan(scanID)
		if err == nil && rec != nil {
			if q := scanQueueState(rec); q != nil {
				return fmt.Sprintf(" — QUEUED: all %d scan slots are busy, %d scan(s) waiting (this one is #%d); it starts on its own when a slot frees. scan_detail and list_scans show it now",
					q.Slots, q.Queued, q.Position)
			}
			return ""
		}
		if time.Now().After(deadline) {
			return ""
		}
		time.Sleep(50 * time.Millisecond)
	}
}
