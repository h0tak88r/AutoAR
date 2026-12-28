package utils

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// phaseLogEntry is a single captured log line.
type phaseLogEntry struct {
	Timestamp time.Time      `json:"timestamp"`
	Level     string         `json:"level"`
	Message   string         `json:"message"`
	Fields    map[string]any `json:"fields,omitempty"`
}

// phaseLogBuffer holds entries for one (scanID + phaseKey) combination.
type phaseLogBuffer struct {
	mu      sync.RWMutex
	entries []phaseLogEntry
	dropped int // lines past maxPhaseLogEntries, reported when the buffer is saved
}

// maxPhaseLogEntries caps one buffer so a chatty module cannot hold unbounded
// memory; the rest of its lines still reach the live stream and stdout.
const maxPhaseLogEntries = 5000

// phaseLogHook is a global logrus hook that routes entries to the right
// per-phase buffer based on the scan and phase of the goroutine that logged.
type phaseLogHook struct {
	mu      sync.RWMutex
	buffers map[string]*phaseLogBuffer // key = "scanID:phaseKey"
}

var (
	globalPhaseLogHook = &phaseLogHook{
		buffers: make(map[string]*phaseLogBuffer),
	}
	phaseLogHookMu     sync.Mutex
	phaseLogHookLogger *logrus.Logger // the logger the hook is installed on
)

// Levels returns all log levels.
func (h *phaseLogHook) Levels() []logrus.Level {
	return logrus.AllLevels
}

// Fire captures the log entry when the goroutine that logged belongs to a scan
// (directly, or as a worker the scan started; see currentLogContext).
func (h *phaseLogHook) Fire(entry *logrus.Entry) error {
	scanID, phaseKey := currentLogContext()
	if scanID == "" {
		return nil
	}
	fields := make(map[string]any, len(entry.Data))
	for k, v := range entry.Data {
		fields[k] = v
	}
	captureScanLogLine(scanID, phaseKey, entry.Level.String(), entry.Message, fields)
	return nil
}

// captureScanLogLine stores one line in the scan's buffer for phaseKey (the
// scan-level log when phaseKey is empty) and forwards it to the live stream.
func captureScanLogLine(scanID, phaseKey, level, msg string, fields map[string]any) {
	if phaseKey == "" {
		phaseKey = ScanLogKey
	}
	if r := relay.Load(); r != nil {
		r.Log(phaseKey, level, msg, fields)
		return
	}
	h := globalPhaseLogHook
	key := scanID + ":" + phaseKey

	h.mu.RLock()
	buf, ok := h.buffers[key]
	h.mu.RUnlock()
	if !ok {
		h.mu.Lock()
		buf, ok = h.buffers[key]
		if !ok {
			buf = &phaseLogBuffer{entries: make([]phaseLogEntry, 0, 128)}
			h.buffers[key] = buf
		}
		h.mu.Unlock()
	}

	buf.mu.Lock()
	if len(buf.entries) < maxPhaseLogEntries {
		buf.entries = append(buf.entries, phaseLogEntry{
			Timestamp: time.Now(),
			Level:     level,
			Message:   msg,
			Fields:    fields,
		})
	} else {
		buf.dropped++
	}
	buf.mu.Unlock()

	forwardScanLogLine(scanID, phaseKey, level, msg)
}

// RegisterPhaseLogHook installs the global phase log hook on the current
// logrus logger, again if the logger was replaced (InitLogger builds a new one).
func RegisterPhaseLogHook() {
	logger := GetLogger()
	if logger == nil {
		return
	}
	phaseLogHookMu.Lock()
	defer phaseLogHookMu.Unlock()
	if phaseLogHookLogger == logger {
		return
	}
	logger.AddHook(globalPhaseLogHook)
	phaseLogHookLogger = logger
}

// StartPhaseLogCapture ensures the hook is registered and returns a flush func.
func StartPhaseLogCapture(scanID, phaseKey string) func() {
	RegisterPhaseLogHook()
	return func() {
		_ = FlushPhaseLogBuffer(scanID, phaseKey)
	}
}

// FlushPhaseLogBuffer appends captured logs for a scanID+phaseKey to disk and
// drops the in-memory buffer. A line logged afterwards starts a new buffer, which
// ReleaseScanLog or the next flush saves; readers merge the file and the buffer.
func FlushPhaseLogBuffer(scanID, phaseKey string) error {
	key := scanID + ":" + phaseKey

	globalPhaseLogHook.mu.Lock()
	buf, ok := globalPhaseLogHook.buffers[key]
	delete(globalPhaseLogHook.buffers, key)
	globalPhaseLogHook.mu.Unlock()

	if !ok || buf == nil {
		return nil
	}

	buf.mu.Lock()
	entries := make([]phaseLogEntry, len(buf.entries))
	copy(entries, buf.entries)
	if buf.dropped > 0 {
		entries = append(entries, phaseLogEntry{
			Timestamp: time.Now(),
			Level:     "warning",
			Message:   fmt.Sprintf("%d more line(s) not kept here (limit %d per log); they are in the container log", buf.dropped, maxPhaseLogEntries),
		})
	}
	buf.entries = nil // prevent any concurrent access from reading stale data
	buf.dropped = 0
	buf.mu.Unlock()

	if len(entries) == 0 {
		return nil
	}

	logDir := filepath.Join(GetScanResultsDir(scanID), "phase-logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return err
	}

	filename := sanitizePhaseKey(phaseKey) + ".jsonl"
	path := filepath.Join(logDir, filename)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}

// ReadPhaseLogBuffer returns the current in-memory entries for a phase
// without flushing or deleting the buffer.
func ReadPhaseLogBuffer(scanID, phaseKey string) []phaseLogEntry {
	key := scanID + ":" + phaseKey
	globalPhaseLogHook.mu.RLock()
	buf, ok := globalPhaseLogHook.buffers[key]
	globalPhaseLogHook.mu.RUnlock()
	if !ok || buf == nil {
		return nil
	}
	buf.mu.RLock()
	defer buf.mu.RUnlock()
	out := make([]phaseLogEntry, len(buf.entries))
	copy(out, buf.entries)
	return out
}

// ReadPhaseLogFile reads the persisted JSONL log file for a scan+phase.
func ReadPhaseLogFile(scanID, phaseKey string) ([]phaseLogEntry, error) {
	filename := sanitizePhaseKey(phaseKey) + ".jsonl"
	if !filepath.IsLocal(scanID) || strings.ContainsAny(scanID, `/\`) || !filepath.IsLocal(filename) {
		return nil, nil // no scan has such an id
	}
	path := filepath.Join(GetScanResultsDir(scanID), "phase-logs", filename)

	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var entries []phaseLogEntry
	for line := range bytes.Lines(raw) {
		var e phaseLogEntry
		// A malformed line, such as one a full disk cut off, is left out.
		if json.Unmarshal(line, &e) == nil {
			entries = append(entries, e)
		}
	}
	return entries, nil
}

var sanitizeRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

func sanitizePhaseKey(key string) string {
	s := strings.ToLower(strings.TrimSpace(key))
	s = sanitizeRe.ReplaceAllString(s, "_")
	s = strings.Trim(s, "_")
	if s == "" {
		return "unknown"
	}
	return s
}
