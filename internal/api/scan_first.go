package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// "Run first": a person puts a scan before all others that wait. It does not wait for
// a scan slot (runFirstExtra), and a full scan gets the place of a running one as soon
// as that one's batch is done (yieldGlobalSweep).

// runFirstExtra is how many scans that go first run on top of the Parallel scans setting.
const runFirstExtra = 2

// scanRunsFirst reports whether someone put a scan first.
func scanRunsFirst(scanID string) bool {
	first, err := db.ScanRunsFirst(scanID)
	if err != nil {
		log.Printf("[runner] scan %s: not known whether it goes first: %v", scanID, err)
	}
	return first
}

// acquireScanSlot waits for a scan slot in line. false: ctx ended first.
func acquireScanSlot(ctx context.Context, scanID string) bool {
	turn := scanSlots.Join(scanID)
	if scanRunsFirst(scanID) { // asked after it joined: see runScanFirst
		scanSlots.MoveFirst(scanID)
	}
	return scanSlots.Wait(ctx, turn)
}

// runScanFirst puts a scan before all others that wait and returns what happens now.
// The mark is stored before the lines are looked through, and a scan looks for its mark
// after it joined a line, so none is missed in between.
func runScanFirst(id string) (string, error) {
	id = strings.TrimSpace(id)
	status, err := statusOfNewScan(id)
	if err != nil {
		return "", err
	}
	switch status {
	case db.ScanStatusQueued, "running", "starting", scanStatusPaused:
	default:
		return "", fmt.Errorf("this scan does not wait any more: it is %s", strings.ReplaceAll(status, "_", " "))
	}
	if err := db.SetScanRunFirst(id); err != nil {
		return "", err
	}
	inLine, forPlace := scanSlots.MoveFirst(id), sweepSlots.MoveFirst(id)
	log.Printf("[runner] scan %s was put first", id)
	switch {
	case forPlace:
		return "It runs next: a running full scan gives it its place as soon as its current batch is done", nil
	case inLine || status == db.ScanStatusQueued:
		return "It goes before every other scan that waits", nil
	case status == scanStatusPaused:
		return "It goes before every other scan once it is resumed", nil
	}
	return "It goes first: it gives its place to no other scan", nil
}

// statusOfNewScan is a scan's status. Right after the launch its row may not be there
// yet: then it counts as queued.
func statusOfNewScan(id string) (string, error) {
	if id == "" {
		return "", errors.New("scan id required")
	}
	for until := time.Now().Add(mcpLaunchWait); ; time.Sleep(50 * time.Millisecond) {
		rec, err := db.GetScan(id)
		if err == nil && rec != nil {
			return strings.ToLower(rec.Status), nil
		}
		if _, launched := peekScanInitiator(id); launched {
			return db.ScanStatusQueued, nil
		}
		if time.Now().After(until) {
			return "", errors.New("scan not found")
		}
	}
}

// POST /api/scans/:id/run-first puts a scan before all others that wait.
func apiRunScanFirst(c *gin.Context) {
	msg, err := runScanFirst(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "message": msg})
}
