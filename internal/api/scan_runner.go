package api

// scan_runner.go — generic in-process scan runner.
//
// runScanInProcess runs an arbitrary scan function directly in this process
// (no child "autoar ..." subprocess). It manages the full scan lifecycle:
// DB record, ActiveScans map, semaphore, notifications, artifact indexing.
//
// This avoids the double-memory fork that caused Docker OOM restarts when
// every scan called executeScan → exec.Command("autoar", ...).

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// ErrScanCancelled is returned by RunScanInProcess when the user requested a stop.
var ErrScanCancelled = errors.New("scan cancelled by user")

// ErrScanTimedOut marks a scan the runner killed at its own deadline. Kept
// distinct from ErrScanCancelled so the dashboard can tell "the operator
// stopped this" apart from "this outgrew its budget" — they need opposite fixes.
var ErrScanTimedOut = errors.New("scan exceeded its time budget")

// stdLog re-emits to both the global logger and the scan's own log. On one of
// the scan's goroutines the std-log capture already files the line there.
func stdLog(scanID, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	log.Print(msg)
	if utils.CurrentLogScanID() != scanID {
		utils.AppendScanLog(scanID, "info", "%s", msg)
	}
}

// scanTimeoutFor returns the wall-clock budget for a scan type.
//
// The 24h default matches the "whole working day" ceiling the operator asked
// for: a fleet-wide global nuclei run over every live host legitimately needs
// far more than the old 6h single-domain budget (a 432k-target watcher run
// was killed at exactly 6h with 13 hits already captured). Pipeline/collect
// jobs share the same ceiling via `long`.
//
// AUTOAR_SCAN_TIMEOUT overrides the default; AUTOAR_PIPELINE_TIMEOUT overrides
// the long-job budget.
func scanTimeoutFor(scanType string) time.Duration {
	def, long := 24*time.Hour, 24*time.Hour
	if d := os.Getenv("AUTOAR_SCAN_TIMEOUT"); d != "" {
		if p, err := time.ParseDuration(d); err == nil && p > 0 {
			def = p
		}
	}
	if d := os.Getenv("AUTOAR_PIPELINE_TIMEOUT"); d != "" {
		if p, err := time.ParseDuration(d); err == nil && p > 0 {
			long = p
		}
	}
	switch scanType {
	case "pipeline", "collect":
		return long
	default:
		return def
	}
}

// updateScanResultWithRetry writes a scan's terminal status, retrying a few
// times so a transient DB blip doesn't strand the row as permanently active.
func updateScanResultWithRetry(scanID, status string) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if err = db.UpdateScanResult(scanID, status, ""); err == nil {
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * time.Second)
	}
	return err
}

// orphanGracePeriod is how long a DB row may claim to be active with no live
// worker before the reaper closes it. It must exceed the window between
// db.CreateScan and the ActiveScans registration in RunScanInProcess, or the
// reaper would kill scans a few milliseconds into their own startup.
const orphanGracePeriod = 15 * time.Minute

// scanStopAckWait is how long the runner waits for fn to return after a cancel
// or timeout before recording the terminal status and leaving fn to wind down
// (a var so tests can shorten it).
var scanStopAckWait = 5 * time.Second

// StartOrphanedScanReaper closes scan rows whose worker no longer exists.
//
// Until now the only cleanup ran at startup, so a row that lost its worker
// mid-flight stayed "running" until the next restart — which is how 14 scans sat
// active for hours with no process behind them, making "wait for all scans" and
// the dashboard's active count both wrong. ActiveScans is the ground truth: this
// process knows every scan it is running, so an active row absent from that map
// (and past the grace period) has no worker and never will.
func StartOrphanedScanReaper() {
	go func() {
		defer utils.RecoverPanic("scan-reaper")
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			// Per-tick barrier: a panic in one reap sweep must not kill the reaper
			// for the life of the process, or orphaned scans would pile up silently.
			func() {
				defer utils.RecoverPanic("scan-reaper:tick")
				reapOrphanedScans()
			}()
		}
	}()
}

func reapOrphanedScans() {
	rows, err := db.ListActiveScans()
	if err != nil {
		return
	}
	closeOrphanedScanRows(rows)
}

// scanRowLastActivity is the newest timestamp proving an active scan row was
// alive. Rows written with zero started_at/last_update (CLI-created scans before
// CreateScan defaulted them) are backfilled from created_at by ListActiveScans.
func scanRowLastActivity(r *db.ScanRecord) time.Time {
	last := r.LastUpdate
	if r.StartedAt.After(last) {
		last = r.StartedAt
	}
	if r.PhaseStartTime != nil && r.PhaseStartTime.After(last) {
		last = *r.PhaseStartTime
	}
	return last
}

// scanRowOrphaned reports whether an active DB row has no worker in this process
// and has been idle past the grace period. The scans list and the periodic
// reaper both use it, so there is one grace window (a 2-minute variant in the
// list endpoint used to make the reaper's 15 minutes moot).
func scanRowOrphaned(r *db.ScanRecord, now time.Time) bool {
	if r == nil || scanWorkerTracked(r.ScanID) {
		return false // a worker is genuinely running (or queued for) it
	}
	if strings.EqualFold(r.Status, scanStatusPaused) {
		return false // it has no worker on purpose and waits for Resume
	}
	last := scanRowLastActivity(r)
	if last.IsZero() {
		return false // undatable row — never close it blind
	}
	grace := orphanGracePeriod
	if strings.TrimSpace(r.Command) == "" {
		// Rows without a stored command come from the CLI (setupCurrentScanManaged),
		// whose worker lives in ANOTHER process, so ActiveScans can't vouch for it.
		// Only close one once it has outlived any scan budget.
		grace += scanTimeoutFor(r.ScanType)
	}
	return now.Sub(last) >= grace
}

// closeOrphanedScanRows marks every orphaned row in rows failed and returns how
// many it closed.
func closeOrphanedScanRows(rows []*db.ScanRecord) int {
	now := time.Now()
	closed := 0
	for _, r := range rows {
		if !scanRowOrphaned(r, now) {
			continue
		}
		if dbErr := updateScanResultWithRetry(r.ScanID, "failed"); dbErr != nil {
			log.Printf("[reaper] could not close orphaned scan %s: %v", r.ScanID, dbErr)
			continue
		}
		closed++
		log.Printf("[reaper] closed orphaned scan %s (%s): status %q with no running worker, idle %s",
			r.ScanID, r.ScanType, r.Status, now.Sub(scanRowLastActivity(r)).Round(time.Minute))
	}
	return closed
}

// runScanInProcess is the generic in-process scan runner. fn should call the
// module's Go API directly. target is used for display and notifications.
func RunScanInProcess(scanID, scanType, target string, fn func() error) {
	RunScanInProcessWithCommand(scanID, scanType, target,
		fmt.Sprintf("inprocess:%s target=%s", scanType, target), fn)
}

// RunScanInProcessWithCommand is RunScanInProcess with an explicit stored
// command string. Use it when rescan needs more than scanType+target to replay
// the scan (e.g. nuclei scans also need the template).
func RunScanInProcessWithCommand(scanID, scanType, target, command string, fn func() error) {
	runScanInProcessImpl(scanID, scanType, target, command, false, false, fn)
}

// errScanRunInFlight is returned by startResumeScan when the scan ID already has
// a run queued, running, or still winding down after a timeout/cancel.
var errScanRunInFlight = errors.New("scan already has a run in progress")

// startResumeScan claims scanID synchronously (in the request goroutine) and only
// then launches the resumed run, so a double-clicked Resume — or a Resume issued
// while the previous run's worker is still stopping — is refused instead of
// starting a second workflow on the same scan ID. command is shown while running;
// initiator is the dashboard user, recorded only once the claim is held (a
// refused click must not overwrite or consume the queued run's initiator).
func startResumeScan(scanID, scanType, target, command, initiator string, fn func() error) error {
	if !claimScanRun(scanID) {
		return errScanRunInFlight
	}
	// A lingering entry (even with a terminal status) means a worker of this scan
	// is still alive in this process; never run a second one alongside it.
	ScansMutex.RLock()
	_, lingering := ActiveScans[scanID]
	ScansMutex.RUnlock()
	if lingering {
		releaseScanRun(scanID)
		return errScanRunInFlight
	}
	recordScanInitiator(scanID, initiator)
	go runScanInProcessImpl(scanID, scanType, target, command, true, true, fn)
	return nil
}

// createScanRow writes a new scan's DB row (status running, or queued while
// it waits for a slot). false: the row could not be written and the scan must
// not run — an unrecorded scan's results could never be found.
func createScanRow(scanID, scanType, target, command, status string, launchedAt time.Time) bool {
	meta := takeScanMeta(scanID)
	dbRecord := &db.ScanRecord{
		ScanID:     scanID,
		ScanType:   scanType,
		Target:     target,
		Status:     status,
		StartedAt:  launchedAt,
		LastUpdate: launchedAt,
		Command:    command,
		CreatedBy:  takeScanInitiator(scanID), // dashboard user that launched it ("" = system)
		Name:       meta.name,                 // operator display name ("" = none)
	}
	if err := db.CreateScan(dbRecord); err != nil {
		log.Printf("[runner] ABORT: failed to create DB record for %s (%s): %v", scanID, scanType, err)
		// The client was already told "started" — leave a failed result behind
		// so polling /scan/:id/status reports why instead of a bare 404.
		storeScanEndResult(scanID, scanType, launchedAt, "failed", "could not record the scan: "+err.Error())
		return false
	}
	auditActor(dbRecord.CreatedBy, "scan.launch", target, scanType+" ("+scanID+")")
	saveScanLaunch(dbRecord) // how it was launched, so a restart can start it again
	// CreateScan carries the name; a description (sent with the launch or
	// by an early edit) is applied once the row exists.
	if meta.hasDesc && meta.desc != "" {
		if _, err := db.UpdateScanMeta(scanID, nil, &meta.desc); err != nil {
			log.Printf("[runner] scan %s: description not saved: %v", scanID, err)
		}
	}
	return true
}

// storeScanEndResult records a terminal in-memory result for /scan/:id/status.
func storeScanEndResult(scanID, scanType string, startedAt time.Time, status, errMsg string) {
	endedAt := time.Now()
	apiScansMutex.Lock()
	storeScanResultLocked(scanID, &ScanResult{
		ScanID:      scanID,
		Status:      status,
		ScanType:    scanType,
		StartedAt:   startedAt,
		CompletedAt: &endedAt,
		Error:       errMsg,
	})
	apiScansMutex.Unlock()
}

// queuedScans holds the cancel func of every scan waiting for a slot.
var (
	queuedScansMu sync.Mutex
	queuedScans   = map[string]context.CancelFunc{}
)

// scanQueued reports whether scanID is waiting for a scan slot in this process.
func scanQueued(scanID string) bool {
	queuedScansMu.Lock()
	defer queuedScansMu.Unlock()
	_, ok := queuedScans[scanID]
	return ok
}

// cancelQueuedScan stops a scan that is still waiting for a slot; false when
// scanID is not queued here.
func cancelQueuedScan(scanID string) bool {
	queuedScansMu.Lock()
	cancel, ok := queuedScans[scanID]
	queuedScansMu.Unlock()
	if ok {
		cancel()
	}
	return ok
}

// joinScanQueue makes a scan that has no slot known as queued until leave is called;
// ctx ends when the scan is cancelled while it waits.
func joinScanQueue(scanID string) (ctx context.Context, leave func()) {
	ctx, cancel := context.WithCancel(context.Background())
	queuedScansMu.Lock()
	queuedScans[scanID] = cancel
	queuedScansMu.Unlock()
	return ctx, func() {
		queuedScansMu.Lock()
		delete(queuedScans, scanID)
		queuedScansMu.Unlock()
		cancel()
	}
}

// waitForScanSlot blocks a queued scan until it gets a scan slot (true; the
// row is then running and the caller holds the slot) or is cancelled or
// deleted while it waits (false; nothing holds a slot).
func waitForScanSlot(ctx context.Context, scanID, scanType string) bool {
	log.Printf("[runner] scan %s (%s) queued: all %d scan slots are busy", scanID, scanType, scanSlots.Limit())

	got := acquireScanSlot(ctx, scanID)
	if got && ctx.Err() != nil {
		scanSlots.Release() // cancelled as the slot freed: give it back
		got = false
	}
	if !got {
		if err := updateScanResultWithRetry(scanID, "cancelled"); err != nil {
			log.Printf("[runner] queued scan %s cancelled but the status write failed: %v", scanID, err)
		}
		storeScanEndResult(scanID, scanType, time.Now(), "cancelled", "cancelled before it started")
		log.Printf("[runner] queued scan %s (%s) cancelled before it started", scanID, scanType)
		return false
	}
	started, err := db.StartQueuedScan(scanID)
	if err != nil || !started {
		scanSlots.Release()
		log.Printf("[runner] queued scan %s (%s) not started: row no longer queued (err=%v)", scanID, scanType, err)
		return false
	}
	return true
}

// runScanInProcessImpl runs one scan. claimed reports whether the caller already
// holds the scan's run claim (startResumeScan); otherwise it is taken here. The
// claim is held until fn has truly exited, so no second run of the same scan ID
// can start while this worker is alive.
func runScanInProcessImpl(scanID, scanType, target, command string, resume, claimed bool, fn func() error) {
	if w := workingForNode.Load(); w != nil { // the scan is this whole process
		w.take(scanID, fn)
		return
	}
	startedAt := time.Now()

	if !claimed && !claimScanRun(scanID) {
		log.Printf("[runner] ABORT: scan %s (%s) already has a run in progress", scanID, scanType)
		return
	}
	defer releaseScanRun(scanID)

	// holding: this run owns a scan slot; the deferred release frees it once.
	holding := false
	defer func() {
		if holding {
			scanSlots.Release()
		}
	}()

	if resume {
		if holding = scanSlots.TryAcquire(); !holding {
			queue, leave := joinScanQueue(scanID) // so it can be stopped while it waits
			holding = waitToResume(queue, scanID)
			leave()
			if !holding {
				return
			}
		}
		startedAt = time.Now()
	} else {
		// A new scan's row is written BEFORE it waits for a slot. It used to be
		// written only after: with every slot busy (three long scans), launches
		// were held in memory with no row — scan_detail said "not found", the
		// lists and the deploy check could not see them, and a restart lost them.
		holding = scanSlots.TryAcquire()
		queue, leave := context.Background(), func() {}
		if !holding {
			// Before its row exists: who sees a queued scan can cancel it.
			queue, leave = joinScanQueue(scanID)
			defer leave()
		}
		if takeScanReplay(scanID) {
			// A restart starts this scan again: reuse its row (scan_replay.go).
			if !requeueReplayedScan(scanID, scanType, holding) {
				return
			}
		} else {
			status := "running"
			if !holding {
				status = db.ScanStatusQueued
			}
			if !createScanRow(scanID, scanType, target, command, status, startedAt) {
				return
			}
		}
		if !holding {
			holding = waitForScanSlot(queue, scanID, scanType)
			leave()
			if !holding {
				return
			}
			startedAt = time.Now()
		}
	}

	if resume {
		// Reuse the existing row so completed_phases survives (finished phases skip);
		// clear failed_phases and mark it running again. ReactivateScan only flips a
		// row still in a resumable state, so a stale request can't revive a scan
		// that was resumed or deleted in the meantime.
		if err := db.ReactivateScan(scanID); err != nil {
			log.Printf("[runner] ABORT resume: reactivate %s (%s) failed: %v", scanID, scanType, err)
			return
		}
		auditActor(takeScanInitiator(scanID), "scan.resume", target, scanType+" ("+scanID+")")
	}

	// Create a cancel context with a configurable maximum duration so that a
	// hung scanner (e.g. waiting on an unreachable host) doesn't hold a
	// semaphore slot forever. Default: 6 hours. Override: AUTOAR_SCAN_TIMEOUT.
	maxDur := scanTimeoutFor(scanType)
	if isDockerSweep(scanType, command) {
		maxDur = max(maxDur, dockerSweepBudget)
	}
	ctx, cancelCtx := context.WithTimeout(context.Background(), maxDur)
	defer cancelCtx() // always release resources

	// Open this run on the log bus before it becomes visible in ActiveScans, so an
	// SSE client that sees the scan as active subscribes to a live run.
	logGen := globalLogBus.Open(scanID)

	// info is THIS run's entry. Every later touch goes through this pointer (never
	// a fresh ActiveScans[scanID] lookup), and the entry is deleted only while the
	// map still holds this pointer — a run must never flip or drop another run's
	// entry for the same scan ID.
	info := &ScanInfo{
		ScanID:     scanID,
		Status:     "running",
		ScanType:   scanType,
		Target:     target,
		StartedAt:  startedAt,
		Command:    command,
		Ctx:        ctx,       // exposed so in-process modules can wire cancellation into their engines
		CancelFunc: cancelCtx, // wired so CancelScanByID() can call it
	}
	ScansMutex.Lock()
	ActiveScans[scanID] = info
	ScansMutex.Unlock()
	dropEntry := func() {
		ScansMutex.Lock()
		if ActiveScans[scanID] == info {
			delete(ActiveScans, scanID)
		}
		ScansMutex.Unlock()
	}

	utils.SendScanNotification("start", scanID, target, scanType, "running", 0)
	utils.InstallScanLogCapture() // re-hooks a logger that InitLogger replaced
	utils.AppendScanLog(scanID, "info", "[%s] scan started for %s", scanType, target)
	// Save whatever the scan's log still holds once this run is over (fn has
	// returned, or the runner gave up on it).
	defer utils.ReleaseScanLog(scanID)

	// Run fn in a separate goroutine so we can watch the cancel context.
	// IMPORTANT: SetGoroutineScanID must be called inside this goroutine
	// because goroutine IDs are goroutine-local — the registry key is the
	// calling goroutine's ID. If we called it from the parent, fn() would
	// run with a different goroutine ID and GetCurrentScanID() would return "".
	fn = onScanNode(info, resume, fn)
	done := make(chan error, 1)
	go func() {
		utils.SetGoroutineScanID(scanID)
		defer utils.ClearGoroutineScanID()
		// Recover from any panic inside a scanner module so a nil-pointer or
		// assertion failure doesn't crash the whole server process.
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[runner] PANIC in scan %s (%s): %v", scanID, scanType, r)
				done <- fmt.Errorf("internal panic: %v", r)
			}
		}()
		done <- fn()
	}()

	var err error
	// fnDone tracks whether the work goroutine actually returned. On a deadline or
	// cancel it may still be running (a one-shot library call that ignores the
	// context); the concurrency slot must NOT be freed until it truly exits, or a
	// runaway keeps consuming CPU/memory while a new scan starts on top of it —
	// enough of those and live goroutines exceed the cap and OOM the container.
	fnDone := true
	timedOut := false
	select {
	case err = <-done:
		// fn finished normally (or with an error)
	case <-ctx.Done():
		// Either CancelScanByID was called or the budget expired.
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			timedOut = true
			// Fire the cooperative-cancel signal so modules that poll
			// utils.IsScanCancelled (multi-phase scans, between phases) stop at the
			// deadline instead of running the full remaining workflow. The scan is
			// kept in ActiveScans until fn exits (below) so this signal stays live.
			ScansMutex.Lock()
			info.CancelRequested = true
			ScansMutex.Unlock()
		}
		// Wait briefly for fn to acknowledge.
		select {
		case err = <-done:
		case <-time.After(scanStopAckWait):
			fnDone = false // still running; the slot is held until it exits (end of func)
		}
		if timedOut {
			err = fmt.Errorf("%w after %s", ErrScanTimedOut, maxDur)
		} else {
			err = ErrScanCancelled
		}
	}

	// Honour an explicit user cancel (CancelScanByID). Skip when WE timed out — the
	// CancelRequested flag the deadline path set for the cooperative stop must not
	// relabel a timeout as "cancelled by user".
	if !timedOut {
		ScansMutex.RLock()
		if info.CancelRequested {
			err = ErrScanCancelled
		}
		ScansMutex.RUnlock()
	}

	if errors.Is(err, ErrScanPaused) {
		endPausedRun(info, dropEntry, startedAt, logGen)
		return
	}

	completedAt := time.Now()
	status := "completed"
	errMsg := ""
	if errors.Is(err, ErrScanTimedOut) {
		status = "timed_out"
		errMsg = err.Error()
		utils.AppendScanLog(scanID, "error", "[%s] scan TIMED OUT: %v", scanType, err)
		log.Printf("[runner] scan %s (%s) timed out after %s", scanID, scanType, maxDur)
	} else if errors.Is(err, ErrScanCancelled) {
		status = "cancelled"
		errMsg = "cancelled by user"
		clearSweepCheckpoint(scanID) // a sweep stopped while it paused or waited still has one
		utils.AppendScanLog(scanID, "warning", "[%s] scan cancelled by user", scanType)
		log.Printf("[runner] scan %s (%s) cancelled", scanID, scanType)
	} else if err != nil {
		status = "failed"
		errMsg = err.Error()
		utils.AppendScanLog(scanID, "error", "[%s] scan FAILED: %v", scanType, err)
		log.Printf("[runner] scan %s (%s) failed: %v", scanID, scanType, err)
	}

	// Reconcile the in-memory entry's Status with the terminal outcome NOW. When fn
	// is still winding down (fnDone=false) the entry is intentionally kept below for
	// the cooperative-stop signal, but it must no longer look "running" — otherwise
	// ScanIsActiveInMemory reports a timed_out/cancelled/failed scan as active and
	// every delete endpoint refuses it ("scan is still active; stop it first") until
	// fn finally exits, up to another full budget (24h/72h). Leave CancelRequested
	// untouched: IsScanCancelled relies on it, not Status.
	ScansMutex.Lock()
	info.Status = status
	ScansMutex.Unlock()

	// Do NOT discard this error. It is the only write that moves a scan out of
	// "running", so a silent failure strands the row as permanently active — the
	// worker is gone but the dashboard still shows it running, and "wait for all
	// scans to finish" never returns. Retry briefly, then at least say so.
	if dbErr := updateScanResultWithRetry(scanID, status); dbErr != nil {
		log.Printf("[runner] CRITICAL: scan %s (%s) finished as %q but the status write failed: %v — row left active, the reaper will clear it",
			scanID, scanType, status, dbErr)
	}

	// Ensure every in-process scan shows progress in the dashboard.
	// Without this, one-shot scans like global nuclei / subdomain_run
	// appear with 0 phases and no progress bar.
	record, _ := db.GetScan(scanID)
	if record != nil && record.TotalPhases == 0 {
		scanLabel := scanType
		phaseFailed := status == "failed"
		_ = db.AppendScanPhase(scanID, scanLabel+" scan", phaseFailed)
		_ = db.UpdateScanProgress(scanID, &db.ScanProgress{
			CurrentPhase:    1,
			TotalPhases:     1,
			PhaseName:       scanLabel + " scan",
			CompletedPhases: []string{scanLabel + " scan"},
			// Carry the finding count and error count the module already wrote via
			// UpdateScanStats. UpdateScanProgress overwrites files_uploaded/error_count
			// unconditionally, so leaving these at their zero value silently reset a
			// nuclei/pipeline run's match count to 0 in the DB — the scans list then
			// showed "0 findings" while the results file (and the detail view) held
			// the real hits. This is exactly why a confirmed CVE-2025-62138 match
			// looked like 0 in the scan list.
			FilesUploaded: record.FilesUploaded,
			ErrorCount:    record.ErrorCount,
		})
	}

	// Drop the ActiveScans entry now only if fn actually returned. If it is still
	// running (timed out / cancelled but uninterruptible), KEEP the entry so
	// IsScanCancelled keeps signalling a stop, and retire it after fn exits (below).
	if fnDone {
		dropEntry()
	}

	apiScansMutex.Lock()
	sr := &ScanResult{
		ScanID:      scanID,
		Status:      status,
		ScanType:    scanType,
		StartedAt:   startedAt,
		CompletedAt: &completedAt,
		Error:       errMsg,
	}
	storeScanResultLocked(scanID, sr)
	apiScansMutex.Unlock()

	// Index artifacts written by the module.
	indexScanArtifacts(scanID, scanType, target, startedAt)

	// findingsCount comes from the DB row's files_uploaded (set by the module via
	// db.UpdateScanStats, e.g. pipeline/global-nuclei match counts) -- NOT a
	// percent-complete flag. A prior version passed a 0/100 "progress" value here,
	// so every completed scan reported "100 findings" regardless of real matches.
	findingsCount, warnings := 0, 0
	if final, _ := db.GetScan(scanID); final != nil {
		findingsCount, warnings = final.FilesUploaded, final.ErrorCount
	} else if record != nil {
		findingsCount, warnings = record.FilesUploaded, record.ErrorCount
	}
	endLevel := "info"
	if warnings > 0 || status != "completed" {
		endLevel = "warning"
	}
	utils.AppendScanLog(scanID, endLevel, "[%s] scan %s in %s · %d result(s) · %d warning(s)/error(s)",
		scanType, status, completedAt.Sub(startedAt).Round(time.Second), findingsCount, warnings)
	utils.SendScanNotification("complete", scanID, target, scanType, status, findingsCount)
	log.Printf("[runner] scan %s (%s/%s) %s in %s",
		scanID, scanType, target, status, completedAt.Sub(startedAt).Round(time.Second))

	closeScanLogRun(scanID, logGen)

	// If fn is still running (it ignored the deadline/cancel), keep holding the
	// concurrency slot — the deferred slot release fires only when this function
	// returns — until fn actually exits, so live goroutines never exceed the cap.
	// Bounded by a second budget: if it somehow never winds down (should not happen
	// once network calls all have timeouts), release the slot and log rather than
	// lose it permanently. Then retire the ActiveScans entry kept for the stop signal.
	if !fnDone {
		select {
		case <-done: // fn returned or panicked (done is buffered, one send guaranteed)
		case <-time.After(maxDur):
			log.Printf("[runner] CRITICAL: scan %s (%s) still running %s past its %s deadline — releasing the slot; goroutine leaked",
				scanID, scanType, maxDur, maxDur)
		}
		dropEntry()
	}
}

// closeScanLogRun gives SSE clients a moment to drain, then closes the log bus
// for this run (a no-op if a resumed run of the same scan has opened since).
func closeScanLogRun(scanID string, logGen uint64) {
	go func() {
		defer utils.RecoverPanic("scan-logbus-close")
		<-time.After(5 * time.Second)
		globalLogBus.CloseRun(scanID, logGen)
	}()
}

// endPausedRun ends the worker of a scan that paused. The scan is not over: its
// row stays paused, without a slot, until someone resumes or stops it.
func endPausedRun(info *ScanInfo, dropEntry func(), startedAt time.Time, logGen uint64) {
	scanID, scanType := info.ScanID, info.ScanType
	if err := markScanPaused(scanID); err != nil {
		log.Printf("[runner] CRITICAL: scan %s (%s) paused but the status write failed: %v", scanID, scanType, err)
	}
	indexScanArtifacts(scanID, scanType, info.Target, startedAt)
	utils.AppendScanLog(scanID, "info", "[%s] scan paused after %s", scanType, time.Since(startedAt).Round(time.Second))
	log.Printf("[runner] scan %s (%s) paused after %s", scanID, scanType, time.Since(startedAt).Round(time.Second))
	dropEntry()
	closeScanLogRun(scanID, logGen)
	// Stopped while it was pausing: nobody else looks at that wish any more.
	ScansMutex.RLock()
	stopped := info.CancelRequested
	ScansMutex.RUnlock()
	if stopped {
		if rec, err := db.GetScan(scanID); err == nil && rec != nil {
			_ = endPausedScan(rec)
		}
	}
}
