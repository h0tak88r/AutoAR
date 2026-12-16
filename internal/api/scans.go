package api

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

var (
	ActiveScans = make(map[string]*ScanInfo)
	ScansMutex  sync.RWMutex
)

// scanRunClaims marks scan IDs that have a run in flight: claimed synchronously
// by whoever starts the run (the resume handler, or the runner for a fresh scan)
// and released only once the worker goroutine has really exited. ActiveScans
// alone can't guard a resume: nothing is registered there until a semaphore slot
// frees up (so a double-clicked Resume launched two runs), and a wedged worker's
// entry is flipped to a terminal status (so ScanIsActiveInMemory says "not
// active" while the old goroutine is still running on the same scan ID).
var (
	scanRunClaimsMu sync.Mutex
	scanRunClaims   = map[string]struct{}{}
)

// claimScanRun reserves scanID for one run. It returns false when another run of
// the same scan ID is queued, running, or still winding down.
func claimScanRun(scanID string) bool {
	scanRunClaimsMu.Lock()
	defer scanRunClaimsMu.Unlock()
	if _, busy := scanRunClaims[scanID]; busy {
		return false
	}
	scanRunClaims[scanID] = struct{}{}
	return true
}

// releaseScanRun drops the claim taken by claimScanRun.
func releaseScanRun(scanID string) {
	scanRunClaimsMu.Lock()
	delete(scanRunClaims, scanID)
	scanRunClaimsMu.Unlock()
}

// scanRunInFlight reports whether a run of scanID is claimed (queued or running).
func scanRunInFlight(scanID string) bool {
	scanRunClaimsMu.Lock()
	defer scanRunClaimsMu.Unlock()
	_, busy := scanRunClaims[scanID]
	return busy
}

// scanWorkerTracked reports whether this process still has a worker for scanID:
// a claimed run (possibly still queued for a slot) or any ActiveScans entry,
// including one kept with a terminal status while its goroutine winds down.
func scanWorkerTracked(scanID string) bool {
	if scanRunInFlight(scanID) {
		return true
	}
	ScansMutex.RLock()
	_, ok := ActiveScans[scanID]
	ScansMutex.RUnlock()
	return ok
}

func init() {
	// Register the cancel-check hook so utils.IsScanCancelled (called from
	// RunWorkflowPhase) can inspect the api-layer CancelRequested flag without
	// creating a circular import (utils → api is not allowed).
	utils.RegisterCancelChecker(func(scanID string) bool {
		ScansMutex.RLock()
		defer ScansMutex.RUnlock()
		si, ok := ActiveScans[scanID]
		return ok && si != nil && si.CancelRequested
	})
	// Register the scan-context resolver so scanner modules (nuclei etc.) can
	// build their engines on the scan's lifetime context via
	// utils.CurrentScanContext() — cancel/timeout then genuinely stops them.
	utils.RegisterScanContextResolver(scanContext)
	// Every line a scan's code logs (logrus or std log, on the scan goroutine or
	// a worker it started) goes to that scan's saved log and its live stream.
	utils.RegisterScanLogSink(func(scanID, line string) { globalLogBus.Logf(scanID, "%s", line) })
	utils.InstallScanLogCapture()
}

type ScanInfo struct {
	ScanID          string
	Type            string
	ScanType        string // For API compatibility
	Target          string
	Status          string
	StartTime       time.Time
	StartedAt       time.Time // For API compatibility
	CompletedAt     *time.Time
	Command         string
	CancelFunc      context.CancelFunc // Function to cancel the scan
	Ctx             context.Context    `json:"-"` // scan lifetime context — in-process modules (nuclei) read it so cancel actually stops them
	ExecCmd         *exec.Cmd          `json:"-"` // API executeScan: child process (kill / pause via signals)
	CancelRequested bool               `json:"-"` // API: user requested stop; Wait() will mark cancelled

	// Progress tracking
	CurrentPhase    int       // Current phase number (1-based)
	TotalPhases     int       // Total number of phases
	PhaseName       string    // Name of current phase
	PhaseStartTime  time.Time // When current phase started
	CompletedPhases []string  // List of completed phase names
	FailedPhases    []string  // List of failed phase names

	// Statistics
	FilesUploaded int       // Number of files uploaded
	ErrorCount    int       // Number of errors encountered
	LastUpdate    time.Time // Last progress update time
}

// scanContext returns the live lifetime context of a running in-process scan,
// or context.Background() when the scan isn't tracked. In-process modules pass
// this into their engines so CancelScanByID/timeout genuinely stop the work
// (a nuclei engine built on context.Background() ignores UI cancels and keeps
// sweeping hosts + firing webhooks).
func scanContext(scanID string) context.Context {
	ScansMutex.RLock()
	defer ScansMutex.RUnlock()
	if si, ok := ActiveScans[scanID]; ok && si.Ctx != nil {
		return si.Ctx
	}
	return context.Background()
}

// CancelScanByID stops a running scan
func CancelScanByID(id string) error {
	ScansMutex.Lock()
	scan, ok := ActiveScans[id]
	if !ok {
		ScansMutex.Unlock()
		// Still waiting for a scan slot: it never started, so it just leaves
		// the queue (its row becomes cancelled).
		if cancelQueuedScan(id) {
			return nil
		}
		return fmt.Errorf("scan %s not found or not active", id)
	}
	scan.CancelRequested = true
	ScansMutex.Unlock()

	// If it's a child process, kill the entire process group so that
	// sub-tools (nuclei, subfinder, etc.) are also terminated.
	if scan.ExecCmd != nil && scan.ExecCmd.Process != nil {
		pid := scan.ExecCmd.Process.Pid
		log.Printf("[INFO] Killing child process group for scan %s (pid %d)", id, pid)
		// Since we set Setpgid=true, the child leads its own process group.
		// Send SIGTERM to the group (negative pgid = group kill).
		pgid, pgidErr := syscall.Getpgid(pid)
		if pgidErr == nil {
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
		} else {
			_ = scan.ExecCmd.Process.Signal(syscall.SIGTERM)
		}
		go func() {
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case <-timer.C:
				if pgidErr == nil {
					_ = syscall.Kill(-pgid, syscall.SIGKILL)
				} else {
					_ = scan.ExecCmd.Process.Kill()
				}
			}
		}()
	}

	// If it has a cancel function, call it
	if scan.CancelFunc != nil {
		scan.CancelFunc()
	}

	return nil
}

// PauseScanByID pauses a running scan child process and all its sub-tools
func PauseScanByID(id string) error {
	ScansMutex.RLock()
	scan, ok := ActiveScans[id]
	ScansMutex.RUnlock()
	if !ok {
		return fmt.Errorf("scan %s not found or not active", id)
	}
	if scan.ExecCmd == nil || scan.ExecCmd.Process == nil {
		return fmt.Errorf("scan %s has no active process to pause", id)
	}
	pid := scan.ExecCmd.Process.Pid
	log.Printf("[INFO] Pausing scan %s (pid %d) process group", id, pid)
	pgid, pgidErr := syscall.Getpgid(pid)
	if pgidErr == nil {
		return syscall.Kill(-pgid, syscall.SIGSTOP)
	}
	return scan.ExecCmd.Process.Signal(syscall.SIGSTOP)
}

// ResumeScanByID resumes a paused scan child process and all its sub-tools
func ResumeScanByID(id string) error {
	ScansMutex.RLock()
	scan, ok := ActiveScans[id]
	ScansMutex.RUnlock()
	if !ok {
		return fmt.Errorf("scan %s not found or not active", id)
	}
	if scan.ExecCmd == nil || scan.ExecCmd.Process == nil {
		return fmt.Errorf("scan %s has no active process to resume", id)
	}
	pid := scan.ExecCmd.Process.Pid
	log.Printf("[INFO] Resuming scan %s (pid %d) process group", id, pid)
	pgid, pgidErr := syscall.Getpgid(pid)
	if pgidErr == nil {
		return syscall.Kill(-pgid, syscall.SIGCONT)
	}
	return scan.ExecCmd.Process.Signal(syscall.SIGCONT)
}

// ScanIsActiveInMemory checks if a scan ID is currently tracked as running/paused,
// or queued for a scan slot (deletes refuse it until it is cancelled).
func ScanIsActiveInMemory(id string) bool {
	if scanQueued(id) {
		return true
	}
	ScansMutex.RLock()
	defer ScansMutex.RUnlock()
	scan, ok := ActiveScans[id]
	if !ok {
		return false
	}
	st := strings.ToLower(scan.Status)
	return st == "running" || st == "starting" || st == "paused" || st == "cancelling"
}
