package api

// Pause and Resume of a running scan.
//
// A nuclei sweep over every live host can pause: it works in batches and keeps
// a checkpoint (sweepCheckpoint). So can a docker scan of every program, between
// two domains. Pause lets the batch that is running finish.
// Then the worker ends and the row stays "paused": it holds no slot, and it is
// still there after a restart. Resume starts a new worker, which goes on from
// the checkpoint; until it has a slot the row is queued, like that of any scan
// that waits. A sweep that still waits for its turn pauses at once. When
// AutoAR restarts before the batch is done, the sweep is paused then.
//
// Scans that run as a child process (old rows started again) are stopped and
// continued with signals. Every other scan has no point to go on from and can
// only be stopped.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const scanStatusPaused = "paused"

// ErrScanPaused is what a sweep returns when it stopped for a pause.
var ErrScanPaused = errors.New("scan paused by user")

// pausePoll is how often a sweep that waits for its turn looks for a pause (a
// var so tests can shorten it).
var pausePoll = 500 * time.Millisecond

// sweepCanPause: the scan is a nuclei sweep over every live host, or a docker scan of
// every program.
func sweepCanPause(scanType, target, command string) bool {
	return isDockerSweep(scanType, command) || strings.EqualFold(scanType, "nuclei") && !isRacePassTarget(target) &&
		strings.Contains(command, "target=global-subdomains template=") && !strings.Contains(command, "targeted=true")
}

// takeScanPause tells a sweep whether to stop here for a pause. After a yes the
// pause cannot be taken back.
func takeScanPause(scanID string) bool {
	ScansMutex.Lock()
	defer ScansMutex.Unlock()
	si := ActiveScans[scanID]
	if si == nil || !si.PauseRequested || si.CancelRequested {
		return false
	}
	si.Status = scanStatusPaused
	return true
}

// pauseWishPath is a file that exists from Pause until the sweep has paused, so
// that a restart in between doesn't forget it. (Not in the checkpoint: a sweep
// has none before its first batch, and rewrites it on its own.)
func pauseWishPath(scanID string) string {
	return sweepStateFile(scanID, ".pause-requested")
}

func savePauseWish(scanID string) {
	p := pauseWishPath(scanID)
	err := os.MkdirAll(filepath.Dir(p), 0o755)
	if err == nil {
		err = os.WriteFile(p, nil, 0o644)
	}
	if err != nil {
		log.Printf("[runner] scan %s: a restart before its batch is done would forget the pause: %v", scanID, err)
	}
}

func pauseWished(scanID string) bool {
	_, err := os.Stat(pauseWishPath(scanID))
	return err == nil
}

func clearPauseWish(scanID string) { _ = os.Remove(pauseWishPath(scanID)) }

// signalScanProcess sends sig to a child process and all its sub-tools.
func signalScanProcess(cmd *exec.Cmd, sig syscall.Signal) error {
	if pgid, err := syscall.Getpgid(cmd.Process.Pid); err == nil {
		return syscall.Kill(-pgid, sig)
	}
	return cmd.Process.Signal(sig)
}

// PauseScanByID pauses a running scan. It returns what happens now.
func PauseScanByID(id string) (string, error) {
	ScansMutex.Lock()
	defer ScansMutex.Unlock()
	scan := ActiveScans[id]
	switch {
	case scan == nil && scanQueued(id):
		return "", fmt.Errorf("scan %s waits for a free scan slot and does not run yet; it can only be stopped", id)
	case scan == nil:
		return "", fmt.Errorf("scan %s is not running", id)
	case scan.CancelRequested:
		return "", fmt.Errorf("scan %s is being stopped", id)
	case scan.Status == scanStatusPaused:
		return "", fmt.Errorf("scan %s is paused already", id)
	case scan.ExecCmd != nil && scan.ExecCmd.Process != nil:
		if err := signalScanProcess(scan.ExecCmd, syscall.SIGSTOP); err != nil {
			return "", err
		}
		scan.Status = scanStatusPaused
		return "paused", nil
	case scan.Status != "running" || !sweepCanPause(scan.ScanType, scan.Target, scan.Command):
		return "", errors.New("this scan has no point to go on from, so it can only be stopped; Pause works for nuclei sweeps over all hosts and docker scans of every program")
	}
	scan.PauseRequested = true
	savePauseWish(id)
	return "pausing: it stops when the batch it is running now is done, and resume goes on from there", nil
}

// resumePausedFor finds how a paused scan goes on (a seam for tests).
var resumePausedFor = checkpointedScanResume

// ResumeScanByID lets a paused scan go on, or takes back a pause that has not
// begun yet. actor is the user who asked. It returns what happens now.
func ResumeScanByID(id, actor string) (string, error) {
	ScansMutex.Lock()
	if scan := ActiveScans[id]; scan != nil {
		defer ScansMutex.Unlock()
		paused := scan.Status == scanStatusPaused
		switch {
		case scan.CancelRequested:
			return "", fmt.Errorf("scan %s is being stopped", id)
		case paused && scan.ExecCmd != nil && scan.ExecCmd.Process != nil:
			if err := signalScanProcess(scan.ExecCmd, syscall.SIGCONT); err != nil {
				return "", err
			}
			scan.Status = "running"
			return "resumed", nil
		case paused:
			return "", fmt.Errorf("scan %s is just pausing; try again in a few seconds", id)
		case scan.PauseRequested:
			scan.PauseRequested = false
			clearPauseWish(id)
			return "the scan goes on without a pause", nil
		}
		return "", fmt.Errorf("scan %s is not paused", id)
	}
	ScansMutex.Unlock()

	rec, err := db.GetScan(id)
	if err != nil || rec == nil || !strings.EqualFold(rec.Status, scanStatusPaused) {
		return "", fmt.Errorf("scan %s is not paused", id)
	}
	fn, why := resumePausedFor(rec)
	if fn == nil {
		return "", fmt.Errorf("scan %s can't go on: %s", id, why)
	}
	if err := startResumeScan(id, rec.ScanType, rec.Target, rec.Command, actor, fn); err != nil {
		return "", fmt.Errorf("scan %s is being resumed already", id)
	}
	return "resumed", nil
}

// waitToResume waits for a scan slot for a scan that goes on. Until then its
// row says queued, also when it was paused: a restart meanwhile puts it back in
// the queue. false: it was stopped while it waited, and no slot is held.
func waitToResume(ctx context.Context, scanID string) bool {
	if rec, err := db.GetScan(scanID); err == nil && rec != nil {
		if err := db.QueueScanResume(scanID); err != nil {
			log.Printf("[runner] scan %s waits to go on, but its row still says %s: %v", scanID, rec.Status, err)
		}
		if spec, err := db.GetScanLaunchSpec(scanID); err == nil && spec == nil {
			saveScanLaunch(rec) // deploy.sh only accepts a queued scan that can start again
		}
		log.Printf("[runner] scan %s (%s) goes on when one of the %d scan slots is free", scanID, rec.ScanType, scanSlots.Limit())
	}
	got := acquireScanSlot(ctx, scanID)
	if got && ctx.Err() != nil {
		scanSlots.Release() // stopped as the slot freed: give it back
		got = false
	}
	if !got {
		if rec, err := db.GetScan(scanID); err == nil && rec != nil {
			endPausedScan(rec)
		}
	}
	return got
}

// cancelPausedScan stops a scan that is paused and has no worker. found is
// false when id is no such scan.
func cancelPausedScan(id string) (found bool, err error) {
	rec, err := db.GetScan(id)
	if err != nil || rec == nil || !strings.EqualFold(rec.Status, scanStatusPaused) {
		return false, nil
	}
	if !claimScanRun(id) {
		return true, fmt.Errorf("scan %s is changing its state; try again in a few seconds", id)
	}
	defer releaseScanRun(id)
	return true, endPausedScan(rec)
}

// endPausedScan closes a paused scan as cancelled. The caller holds its run
// claim, so nobody can resume it meanwhile.
func endPausedScan(rec *db.ScanRecord) error {
	if err := updateScanResultWithRetry(rec.ScanID, "cancelled"); err != nil {
		log.Printf("[runner] paused scan %s was stopped but the status write failed: %v", rec.ScanID, err)
		return err
	}
	ck, _ := loadSweepCheckpoint(rec.ScanID)
	clearSweepCheckpoint(rec.ScanID)
	storeScanEndResult(rec.ScanID, rec.ScanType, rec.StartedAt, "cancelled", "stopped while it was paused")
	utils.AppendScanLog(rec.ScanID, "warning", "[%s] scan stopped while it was paused", rec.ScanType)
	utils.ReleaseScanLog(rec.ScanID)
	log.Printf("[runner] scan %s (%s) stopped while it was paused", rec.ScanID, rec.ScanType)
	// Like a sweep that is cancelled while it runs: count its hits per template.
	dir := commandTemplate(rec.Command)
	if st, err := os.Stat(dir); err == nil && st.IsDir() && ck.Total > 0 {
		scanID, total := rec.ScanID, ck.Total
		utils.SafeGo("scan-pause:quantify", func() { suspectFPQuantify(scanID, total, stagedTemplateRevs(dir)) })
	}
	return nil
}

// scanNotOver: the scan has a worker, waits for one, or is paused. Deletes
// refuse it until someone stops it.
func scanNotOver(id string) bool {
	if ScanIsActiveInMemory(id) {
		return true
	}
	rec, err := db.GetScan(id)
	return err == nil && rec != nil && strings.EqualFold(rec.Status, scanStatusPaused)
}

// markScanPaused writes the paused status, with a few tries: it is what keeps
// the scan from being closed as one without a worker. Once it is resumed, the
// sweep has all its tries again (sweepMaxTries).
func markScanPaused(scanID string) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if err = db.UpdateScanStatus(scanID, scanStatusPaused); err == nil {
			clearPauseWish(scanID)
			if ck := readSweepCheckpoint(scanID); ck.Tries > 0 {
				ck.Tries = 0
				saveSweepCheckpoint(scanID, ck)
			}
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * time.Second)
	}
	return err
}

// withPauseState returns copies of rows with what this process knows about
// pausing them, and how far a sweep over all hosts is (its checkpoint). A paused scan that was resumed and waits for a slot is shown
// as queued, also before its row says so.
func withPauseState(rows []*db.ScanRecord) []*db.ScanRecord {
	out := make([]*db.ScanRecord, 0, len(rows))
	for _, r := range rows {
		if r == nil {
			continue
		}
		c := *r
		ScansMutex.RLock()
		if si := ActiveScans[c.ScanID]; si != nil && !si.CancelRequested {
			if si.Status == scanStatusPaused {
				c.Status = scanStatusPaused
			}
			if running := si.Status == "running"; running {
				c.PauseRequested = si.PauseRequested
				c.WaitsForTurn = si.WaitsForTurn
				c.CanPause = !si.PauseRequested && (si.ExecCmd != nil || sweepCanPause(si.ScanType, si.Target, si.Command))
			}
		}
		ScansMutex.RUnlock()
		if strings.EqualFold(c.Status, scanStatusPaused) && scanQueued(c.ScanID) {
			c.Status = db.ScanStatusQueued
		}
		if c.CompletedAt == nil && sweepCanPause(c.ScanType, c.Target, c.Command) {
			ck := readSweepCheckpoint(c.ScanID)
			c.HostsDone, c.HostsTotal = ck.Scanned, ck.Total
		}
		if c.WaitsForTurn || strings.EqualFold(c.Status, db.ScanStatusQueued) {
			c.RunFirst = scanRunsFirst(c.ScanID)
		}
		out = append(out, &c)
	}
	return out
}
