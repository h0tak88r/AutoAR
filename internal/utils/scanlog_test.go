package utils

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A worker goroutine a scan starts logs into that scan without registering.
func TestScanLogInheritsFromParentGoroutine(t *testing.T) {
	got := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		SetGoroutineScanID("inherit-scan")
		SetGoroutinePhaseKey("phase-a")
		defer ClearGoroutineScanID()
		defer ClearGoroutinePhaseKey()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, key := currentLogContext()
			got <- id + "/" + key
		}()
		wg.Wait()
	}()
	<-done
	if v := <-got; v != "inherit-scan/phase-a" {
		t.Fatalf("worker context = %q, want inherit-scan/phase-a", v)
	}
	ReleaseScanLog("inherit-scan")
	inheritedByScanMu.Lock()
	n := len(inheritedByScan["inherit-scan"])
	inheritedByScanMu.Unlock()
	if n != 0 {
		t.Fatalf("release left %d inherited goroutines", n)
	}
}

// An unrelated goroutine is not attributed to any scan.
func TestScanLogNoScanOutsideScans(t *testing.T) {
	t.Setenv("AUTOAR_CURRENT_SCAN_ID", "")
	if id := CurrentLogScanID(); id != "" {
		t.Fatalf("CurrentLogScanID() = %q outside any scan", id)
	}
}

func TestScanLogCapAndSink(t *testing.T) {
	t.Setenv("AUTOAR_RESULTS_DIR", t.TempDir())
	var mu sync.Mutex
	var lines []string
	RegisterScanLogSink(func(scanID, line string) {
		if scanID == "cap-scan" {
			mu.Lock()
			lines = append(lines, line)
			mu.Unlock()
		}
	})
	defer RegisterScanLogSink(nil)

	for i := 0; i < maxPhaseLogEntries+3; i++ {
		AppendScanLog("cap-scan", "info", "line %d", i)
	}
	captureScanLogLine("cap-scan", "phase-b", "warning", "slow host", nil)

	if n := len(ReadPhaseLogBuffer("cap-scan", ScanLogKey)); n != maxPhaseLogEntries {
		t.Fatalf("buffer holds %d lines, want the %d cap", n, maxPhaseLogEntries)
	}
	mu.Lock()
	last := lines[len(lines)-1]
	mu.Unlock()
	if last != "[phase-b] WARN slow host" {
		t.Fatalf("sink line = %q", last)
	}

	ReleaseScanLog("cap-scan")
	entries, err := ReadPhaseLogFile("cap-scan", ScanLogKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(entries[len(entries)-1].Message, "3") {
		t.Fatalf("flush did not note the dropped lines: %q", entries[len(entries)-1].Message)
	}
}

func TestSafeCallTurnsPanicIntoError(t *testing.T) {
	err := SafeCall(func() error { panic("boom") })
	if err == nil || !strings.Contains(err.Error(), "internal panic: boom") {
		t.Fatalf("SafeCall error = %v", err)
	}
	if err := SafeCall(func() error { return nil }); err != nil {
		t.Fatalf("SafeCall(ok) = %v", err)
	}
}

func TestStdLogLineCapture(t *testing.T) {
	if got := stdLogPrefix.ReplaceAllString("2026/12/16 10:00:00 [runner] scan x done", ""); got != "[runner] scan x done" {
		t.Fatalf("prefix not stripped: %q", got)
	}
}

func TestPhaseGateWaitsAndResizes(t *testing.T) {
	g := newPhaseGate(1)
	if _, ok := g.acquire("gate-scan", "first"); !ok {
		t.Fatal("first acquire failed")
	}
	acquired := make(chan struct{})
	go func() {
		if _, ok := g.acquire("gate-scan", "second"); ok {
			close(acquired)
		}
	}()
	select {
	case <-acquired:
		t.Fatal("second phase ran past a full gate")
	case <-time.After(100 * time.Millisecond):
	}
	// Raising the limit (the Parallel scans setting) lets the waiter in.
	g.mu.Lock()
	g.limit = 2
	g.mu.Unlock()
	g.cond.Broadcast()
	select {
	case <-acquired:
	case <-time.After(2 * time.Second):
		t.Fatal("waiter not admitted after the limit was raised")
	}
	g.release()
	g.release()
	if g.used != 0 {
		t.Fatalf("used = %d after releases", g.used)
	}
}

func TestPhaseGateCancelStopsWaiting(t *testing.T) {
	prev := isCancelledFn
	isCancelledFn = func(id string) bool { return id == "cancelled-scan" }
	defer func() { isCancelledFn = prev }()
	g := newPhaseGate(1)
	g.acquire("other", "holder")
	start := time.Now()
	if _, ok := g.acquire("cancelled-scan", "waiter"); ok {
		t.Fatal("cancelled scan got a slot")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("cancel took too long to notice")
	}
}

// A line that a full disk or a crash cut off costs that line, not the log.
func TestReadPhaseLogFileSkipsBrokenLines(t *testing.T) {
	t.Setenv("AUTOAR_RESULTS_DIR", t.TempDir())
	dir := filepath.Join(GetScanResultsDir("cut-scan"), "phase-logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	text := `{"level":"info","message":"one"}` + "\n" + `{"level":"info","mess` + "\n" + `{"level":"info","message":"two"}` + "\n" + `{"level":"in`
	if err := os.WriteFile(filepath.Join(dir, "urls.jsonl"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err := ReadPhaseLogFile("cut-scan", "urls")
	if err != nil || len(entries) != 2 || entries[0].Message != "one" || entries[1].Message != "two" {
		t.Fatalf("entries = %+v, %v", entries, err)
	}
}

// An id that is a path is no scan: nothing outside the results is read.
func TestReadPhaseLogFileStaysInTheResults(t *testing.T) {
	root := t.TempDir()
	t.Setenv("AUTOAR_RESULTS_DIR", filepath.Join(root, "results"))
	dir := filepath.Join(root, "elsewhere", "phase-logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "urls.jsonl"), []byte(`{"level":"info","message":"one"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", ".", "..", "../elsewhere", "results/../../elsewhere", filepath.Join(root, "elsewhere")} {
		if entries, err := ReadPhaseLogFile(id, "urls"); err != nil || len(entries) != 0 {
			t.Errorf("%q: %+v, %v", id, entries, err)
		}
	}
}
