package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

var ErrTimeout = fmt.Errorf("timeout")

// phaseGate limits how many workflow phases run at once across every scan. Its
// size follows the Parallel scans setting (SetPhaseConcurrency), so raising
// that setting is not silently capped here. A phase that has to wait says so in
// its scan's log.
type phaseGate struct {
	mu    sync.Mutex
	cond  *sync.Cond
	limit int
	used  int
}

var phaseSlots = newPhaseGate(4)

func newPhaseGate(limit int) *phaseGate {
	g := &phaseGate{limit: limit}
	g.cond = sync.NewCond(&g.mu)
	// Wake waiters now and then so a cancelled scan stops waiting.
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for range t.C {
			g.cond.Broadcast()
		}
	}()
	return g
}

// SetPhaseConcurrency sets how many workflow phases may run at once (min 1).
func SetPhaseConcurrency(n int) {
	if n < 1 {
		n = 1
	}
	phaseSlots.mu.Lock()
	phaseSlots.limit = n
	phaseSlots.mu.Unlock()
	phaseSlots.cond.Broadcast()
}

// PhaseConcurrency reports the phase limit and how many phases are running.
func PhaseConcurrency() (limit, used int) {
	phaseSlots.mu.Lock()
	defer phaseSlots.mu.Unlock()
	return phaseSlots.limit, phaseSlots.used
}

// acquire takes a phase slot. It returns how long it waited and false when
// the scan was cancelled while waiting (no slot is held then).
func (g *phaseGate) acquire(scanID, description string) (time.Duration, bool) {
	start := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	logged := false
	for g.used >= g.limit {
		if IsScanCancelled(scanID) {
			return time.Since(start), false
		}
		if !logged {
			GetLogger().Infof("[WAIT] %s is waiting for a free phase slot (%d/%d phases running across all scans)", description, g.used, g.limit)
			logged = true
		}
		g.cond.Wait()
	}
	g.used++
	return time.Since(start), true
}

func (g *phaseGate) release() {
	g.mu.Lock()
	if g.used > 0 {
		g.used--
	}
	g.mu.Unlock()
	g.cond.Signal()
}

// RunWorkflowPhase is a shared helper to run a single workflow step with reporting
func RunWorkflowPhase(phaseKey string, step, total int, description, target string, timeoutSeconds int, fn func() error) error {
	// GetCurrentScanID checks the goroutine-local registry first (in-process scans),
	// then falls back to AUTOAR_CURRENT_SCAN_ID env var (subprocess compat).
	scanID := GetCurrentScanID()

	// Register phase key and log capture immediately so EVERY log message emitted
	// by this phase (start, skip, cancel, complete, error, and anything logged by
	// the module function) lands in the per-phase log file.
	SetGoroutinePhaseKey(phaseKey)
	flushLogs := StartPhaseLogCapture(scanID, phaseKey)
	defer func() {
		ClearGoroutinePhaseKey()
		flushLogs()
	}()

	// Checkpoint: Skip if phase already completed successfully
	if scanID != "" && db.IsPhaseCompleted(scanID, description) {
		GetLogger().WithField("step", step).WithField("total", total).Infof("[SKIP] %s (already completed)", description)
		return nil
	}

	// Bail out early if the user cancelled this scan between phases.
	if IsScanCancelled(scanID) {
		GetLogger().Infof("[CANCEL] %s — scan %s was cancelled; skipping remaining phases", description, scanID)
		return fmt.Errorf("scan cancelled")
	}

	// Wait for a phase slot, then check for a cancel that came in meanwhile.
	waited, ok := phaseSlots.acquire(scanID, description)
	if !ok || IsScanCancelled(scanID) {
		if ok {
			phaseSlots.release()
		}
		GetLogger().Infof("[CANCEL] %s — scan %s was cancelled while waiting; skipping", description, scanID)
		return fmt.Errorf("scan cancelled")
	}
	if waited > time.Second {
		GetLogger().Infof("[INFO] %s got a phase slot after waiting %s", description, waited.Round(time.Second))
	}
	phaseStart := time.Now()

	GetLogger().WithField("step", step).WithField("total", total).Infof("[INFO] %s", description)
	if scanID != "" {
		progress := &db.ScanProgress{
			CurrentPhase:   step,
			TotalPhases:    total,
			PhaseName:      description,
			PhaseStartTime: time.Now(),
		}
		_ = db.UpdateScanProgress(scanID, progress)
	}

	var err error
	if timeoutSeconds > 0 {
		// The phase's own deadline: a child of the scan's context, handed to the
		// work through CurrentScanContext so engines built on it stop at the
		// timeout instead of running on after the phase was reported timed out.
		phaseCtx, cancelPhase := context.WithTimeout(CurrentScanContext(), time.Duration(timeoutSeconds)*time.Second)
		done := make(chan error, 1)
		go func() {
			SetGoroutinePhaseKey(phaseKey)
			SetGoroutineScanID(scanID)
			SetGoroutineScanContext(phaseCtx)
			defer ClearGoroutineScanContext()
			defer ClearGoroutineScanID()
			defer ClearGoroutinePhaseKey()
			done <- SafeCall(fn)
		}()
		select {
		case err = <-done:
			cancelPhase()
			phaseSlots.release()
		case <-phaseCtx.Done():
			err = ErrTimeout
			cancelPhase()
			// Keep the slot until the work really exits, so a timed-out phase
			// that ignores its context cannot add load on top of new phases, but
			// never hold it for more than 5 more minutes.
			go func() {
				select {
				case <-done:
				case <-time.After(5 * time.Minute):
					GetLogger().Warnf("[WARN] %s still running 5m after its timeout; releasing its phase slot", description)
				}
				phaseSlots.release()
			}()
		}
	} else {
		err = SafeCall(fn)
		phaseSlots.release()
	}
	took := time.Since(phaseStart).Round(time.Second)

	if err != nil {
		if scanID != "" {
			if cerr := db.IncrementScanErrorCount(scanID, 1); cerr != nil {
				GetLogger().Debugf("error_count update failed for %s: %v", scanID, cerr)
			}
		}
		if errors.Is(err, ErrTimeout) {
			GetLogger().Warnf("[WARN] %s timed out after %s", description, took)
		} else {
			// Use the error STRING as the field value — WithError(err) serializes a
			// plain error to "{}" under the JSON formatter, which is what produced
			// the useless {"error":{}} phase-failure logs.
			GetLogger().WithField("error", err.Error()).Errorf("[ERROR] %s failed", description)
		}

		if scanID != "" {
			_ = db.AppendScanPhase(scanID, description, true)
		}
		QueueDiscordText("scan_runs", fmt.Sprintf("[ERROR] %s failed: %v", description, err))
		return err
	}

	GetLogger().Infof("[OK] %s completed in %s", description, took)
	if scanID != "" {
		_ = db.AppendScanPhase(scanID, description, false)
	}

	// Log a per-phase summary with findings count for the log drawer.
	if phaseKey != "" {
		phaseFiles := GetPhaseFiles(phaseKey, target)
		var totalFindings int
		var foundFiles []string
		for _, f := range phaseFiles {
			if info, ferr := os.Stat(f); ferr == nil && info.Size() > 0 {
				count := countFindingsInFile(f)
				if count > 0 {
					totalFindings += count
					foundFiles = append(foundFiles, filepath.Base(f))
				}
			}
		}
		parts := []string{fmt.Sprintf("Phase: %s", description)}
		if totalFindings > 0 {
			parts = append(parts, fmt.Sprintf("Findings: %d across %d file(s)", totalFindings, len(foundFiles)))
			parts = append(parts, fmt.Sprintf("Files: %s", strings.Join(foundFiles, ", ")))
		} else {
			parts = append(parts, "Findings: 0 (no results)")
		}
		GetLogger().Infof("[SUMMARY] %s", strings.Join(parts, " | "))
	}

	// Real-time file reporting
	if phaseKey != "" {
		phaseFiles := GetPhaseFiles(phaseKey, target)
		if len(phaseFiles) > 0 {
			var existingFiles []string
			for _, f := range phaseFiles {
				if info, ferr := os.Stat(f); ferr == nil && info.Size() > 0 {
					existingFiles = append(existingFiles, f)
				}
			}
			if len(existingFiles) > 0 {
				_ = SendPhaseFiles(phaseKey, target, existingFiles)
			}
		}
	}

	return nil
}

// countFindingsInFile reads a result file and returns the number of findings it contains.
// For JSON arrays: counts array items.
// For structured JSON objects with known array keys (findings, results, etc.): counts those.
// For text files: counts non-empty, non-header lines.
func countFindingsInFile(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return 0
	}

	ext := strings.ToLower(filepath.Ext(path))

	// ── JSON files ──
	if ext == ".json" {
		var top any
		if json.Unmarshal(data, &top) != nil {
			return 0
		}
		switch v := top.(type) {
		case []any:
			return len(v)
		case map[string]any:
			// Look for known result-array keys.
			for _, key := range []string{"findings", "results", "matches", "issues", "vulnerabilities", "data", "items", "urls"} {
				if arr, ok := v[key].([]any); ok {
					return len(arr)
				}
			}
			// For objects with string-array maps (like apkx results.json).
			total := 0
			for _, val := range v {
				if arr, ok := val.([]any); ok {
					total += len(arr)
				}
			}
			return total
		}
		return 0
	}

	// ── Text / JSONL / mixed files ──
	// JSONL: count valid JSON objects per line.
	if ext == ".jsonl" || strings.HasPrefix(s, "{") {
		lines := strings.Split(s, "\n")
		count := 0
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "{") {
				var obj map[string]any
				if json.Unmarshal([]byte(line), &obj) == nil {
					count++
					continue
				}
			}
			// Non-JSON, non-empty content line.
			if !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "//") {
				count++
			}
		}
		return count
	}

	// ── Plain text ──
	lines := strings.Split(s, "\n")
	count := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		// Skip summary/header lines in nuclei, gf, etc.
		if strings.HasPrefix(line, "Nuclei Scan Summary") ||
			strings.HasPrefix(line, "Target:") ||
			strings.HasPrefix(line, "Mode:") ||
			strings.HasPrefix(line, "=== ") ||
			strings.HasPrefix(line, "Tools Used:") {
			continue
		}
		count++
	}
	return count
}
