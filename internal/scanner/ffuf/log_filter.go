package ffuf

import (
	"github.com/h0tak88r/AutoAR/internal/logger"
	"io"
	"log"
	"strings"
	"sync"
)

// LogFilter suppresses noisy log output
type LogFilter struct {
	w io.Writer
}

func (f *LogFilter) Write(p []byte) (n int, err error) {
	s := string(p)
	// The filter is process-wide (std log), so it must only mute ffuf's
	// per-request noise: lines from AutoAR's own code (the scan runner, a phase,
	// a module tag) pass even when they quote a "context canceled" error, or a
	// failed or cancelled scan lost its reason in the log.
	if isAutoARLine(s) {
		return f.w.Write(p)
	}
	// Filter out specific noisy errors
	if strings.Contains(s, "read tcp") && strings.Contains(s, "connection reset by peer") {
		return len(p), nil
	}
	if strings.Contains(s, "context canceled") {
		return len(p), nil
	}
	if strings.Contains(s, "remote error: tls: unrecognized name") {
		return len(p), nil
	}
	if strings.Contains(s, "Client.Timeout exceeded") {
		return len(p), nil
	}
	return f.w.Write(p)
}

// isAutoARLine reports whether a log line comes from AutoAR code rather than
// ffuf's HTTP client: those are tagged "[runner]", "[ERROR]", "[WARN]", "[OK]",
// "[INFO]", "[SUMMARY]" or "[WORKFLOW".
func isAutoARLine(s string) bool {
	for _, tag := range []string{"[runner]", "[ERROR]", "[WARN]", "[OK]", "[INFO]", "[SUMMARY]", "[WORKFLOW", "[scan "} {
		if strings.Contains(s, tag) {
			return true
		}
	}
	return false
}

var logFilterOnce sync.Once

// setupLogFilter configures the global logger to filter noisy messages
func setupLogFilter() {
	logFilterOnce.Do(func() {
		// Wrap existing writer (stderr by default)
		currentWriter := log.Writer()
		log.SetOutput(&LogFilter{w: currentWriter})
		logger.GetLogger().Infof("[DEBUG] Global log filter installed to silence FFuf noise")
	})
}
