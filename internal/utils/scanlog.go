package utils

// scanlog.go — every line a scan prints, in that scan's own log.
//
// A scan's code runs on the goroutine the runner registered (SetGoroutineScanID)
// and on worker goroutines it starts itself. Only the first used to be tied to
// the scan, so a module's per-host and error lines went to the container log
// alone and the scan's log in the dashboard stayed empty. Here a worker that
// logs finds its parent goroutine ("created by … in goroutine N" in its own
// stack) and inherits the parent's scan and phase, so its lines land in the
// scan's log too. Lines logged on a scan goroutine outside any workflow phase
// go under ScanLogKey.
//
// This inheritance is for logging only: GetCurrentScanID keeps its exact
// semantics, so where results are written does not change.

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// ScanLogKey is the log key for lines a scan prints outside a workflow phase:
// the whole log of a one-module scan, and a workflow's own lines.
const ScanLogKey = "scan"

// activeScanGoroutines counts goroutines with a scan ID registered. When it is
// zero no scan is running, and a logging goroutine skips the parent lookup.
var activeScanGoroutines atomic.Int64

type logCtx struct{ scanID, phaseKey string }

var (
	// inheritedLogCtx maps a worker goroutine to the scan and phase it inherited.
	inheritedLogCtx sync.Map // goroutine id → logCtx
	// inheritedByScan lists the workers that inherited a scan, for cleanup.
	inheritedByScanMu sync.Mutex
	inheritedByScan   = map[string][]int64{}
)

var stackBufPool = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }}

// parentGoroutineID returns the ID of the goroutine that started the calling
// one, read from the "created by … in goroutine N" line of its own stack, or -1.
func parentGoroutineID() int64 {
	bp := stackBufPool.Get().(*[]byte)
	defer stackBufPool.Put(bp)
	n := runtime.Stack(*bp, false)
	s := (*bp)[:n]
	i := bytes.LastIndex(s, []byte("created by "))
	if i < 0 {
		return -1
	}
	rest := s[i:]
	const marker = " in goroutine "
	j := bytes.Index(rest, []byte(marker))
	if j < 0 {
		return -1
	}
	rest = rest[j+len(marker):]
	k := 0
	for k < len(rest) && rest[k] >= '0' && rest[k] <= '9' {
		k++
	}
	id, err := strconv.ParseInt(string(rest[:k]), 10, 64)
	if err != nil {
		return -1
	}
	return id
}

// directLogCtx returns the scan and phase registered on goroutine gid itself or
// inherited by it earlier.
func directLogCtx(gid int64) (logCtx, bool) {
	if v, ok := goroutineScanIDs.Load(gid); ok {
		if sid, _ := v.(string); sid != "" {
			c := logCtx{scanID: sid}
			if p, ok := goroutinePhaseKeys.Load(gid); ok {
				c.phaseKey, _ = p.(string)
			}
			return c, true
		}
	}
	if v, ok := inheritedLogCtx.Load(gid); ok {
		return v.(logCtx), true
	}
	return logCtx{}, false
}

// currentLogContext returns the scan and phase a line logged on the calling
// goroutine belongs to, inheriting them from the parent goroutine when the
// caller is a scan's worker. Empty scanID: not part of any scan.
func currentLogContext() (scanID, phaseKey string) {
	gid := goroutineID()
	if c, ok := directLogCtx(gid); ok {
		return c.scanID, c.phaseKey
	}
	if activeScanGoroutines.Load() > 0 {
		if parent := parentGoroutineID(); parent > 0 {
			if c, ok := directLogCtx(parent); ok {
				inheritedLogCtx.Store(gid, c)
				inheritedByScanMu.Lock()
				inheritedByScan[c.scanID] = append(inheritedByScan[c.scanID], gid)
				inheritedByScanMu.Unlock()
				return c.scanID, c.phaseKey
			}
		}
	}
	return os.Getenv("AUTOAR_CURRENT_SCAN_ID"), ""
}

// CurrentLogScanID returns the scan a line logged on the calling goroutine
// belongs to (see currentLogContext), or "".
func CurrentLogScanID() string {
	id, _ := currentLogContext()
	return id
}

// AppendScanLog adds one line to a scan's own log (the "scan" log the detail
// page shows) and to its live stream, from any goroutine.
func AppendScanLog(scanID, level, format string, args ...interface{}) {
	if scanID == "" {
		return
	}
	captureScanLogLine(scanID, ScanLogKey, level, fmt.Sprintf(format, args...), nil)
}

// ReleaseScanLog ends a scan's logging: it forgets the workers that inherited
// the scan and saves every log buffer the scan still holds. The runner calls it
// once the scan's work has returned.
func ReleaseScanLog(scanID string) {
	if scanID == "" {
		return
	}
	inheritedByScanMu.Lock()
	gids := inheritedByScan[scanID]
	delete(inheritedByScan, scanID)
	inheritedByScanMu.Unlock()
	for _, g := range gids {
		inheritedLogCtx.Delete(g)
	}
	prefix := scanID + ":"
	globalPhaseLogHook.mu.RLock()
	var keys []string
	for k := range globalPhaseLogHook.buffers {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, strings.TrimPrefix(k, prefix))
		}
	}
	globalPhaseLogHook.mu.RUnlock()
	for _, k := range keys {
		_ = FlushPhaseLogBuffer(scanID, k)
	}
}

// scanLogSink receives every captured line (the api package feeds the scan's
// live log stream with it).
var (
	scanLogSinkMu sync.RWMutex
	scanLogSink   func(scanID, line string)
)

// RegisterScanLogSink sets the function that receives each captured scan log
// line, already formatted for display.
func RegisterScanLogSink(fn func(scanID, line string)) {
	scanLogSinkMu.Lock()
	scanLogSink = fn
	scanLogSinkMu.Unlock()
}

func forwardScanLogLine(scanID, phaseKey, level, msg string) {
	scanLogSinkMu.RLock()
	sink := scanLogSink
	scanLogSinkMu.RUnlock()
	if sink == nil {
		return
	}
	line := msg
	switch level {
	case "warning", "warn":
		line = "WARN " + line
	case "error", "fatal", "panic":
		line = "ERROR " + line
	}
	if phaseKey != "" && phaseKey != ScanLogKey {
		line = "[" + phaseKey + "] " + line
	}
	sink(scanID, line)
}

// stdLogPrefix matches the date/time the std log package puts before a line.
var stdLogPrefix = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? `)

// scanStdLogWriter copies std-log lines written on a scan's goroutines into
// that scan's log, after passing them on unchanged.
type scanStdLogWriter struct{ w io.Writer }

func (s *scanStdLogWriter) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if scanID, phaseKey := currentLogContext(); scanID != "" {
		for _, raw := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
			msg := strings.TrimSpace(stdLogPrefix.ReplaceAllString(raw, ""))
			if msg == "" {
				continue
			}
			captureScanLogLine(scanID, phaseKey, stdLogLevel(msg), msg, nil)
		}
	}
	return n, err
}

func stdLogLevel(msg string) string {
	u := strings.ToUpper(msg)
	switch {
	case strings.Contains(u, "[ERROR]") || strings.Contains(u, "PANIC") || strings.Contains(u, " FAILED"):
		return "error"
	case strings.Contains(u, "[WARN"):
		return "warning"
	}
	return "info"
}

var installScanLogOnce sync.Once

// InstallScanLogCapture routes every scan's log lines (logrus and the std log
// package) into that scan's log. Safe to call more than once.
func InstallScanLogCapture() {
	RegisterPhaseLogHook()
	installScanLogOnce.Do(func() {
		log.SetOutput(&scanStdLogWriter{w: log.Writer()})
	})
}

// RecordScanWarning logs a warning in the scan's log and counts it in the
// scan's error_count, so a scan that finished with problems says so in the
// scans list instead of looking clean.
func RecordScanWarning(scanID, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	GetLogger().Warnf("[WARN] %s", msg)
	if scanID != "" {
		if err := db.IncrementScanErrorCount(scanID, 1); err != nil {
			GetLogger().Debugf("error_count update failed for %s: %v", scanID, err)
		}
	}
}

// SafeCall runs fn and turns a panic into an error, so one module's bug fails
// its phase instead of crashing the server and every scan on it.
func SafeCall(fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal panic: %v", r)
			GetLogger().Errorf("[PANIC] %v\n%s", r, debugStack())
		}
	}()
	return fn()
}

func debugStack() string {
	buf := make([]byte, 8<<10)
	return string(buf[:runtime.Stack(buf, false)])
}
