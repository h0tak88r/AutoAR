package traffic

import (
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
)

// installProxyLogFilterOnce guards installation of the proxy log formatter.
var installProxyLogFilterOnce sync.Once

// installProxyLogFilter removes go-mitmproxy's cancellation noise from the
// error output without affecting any other log entry.
//
// go-mitmproxy logs every error it did not expect at error level together with
// a goroutine stack (proxy/helper.go: logErr -> log.Errorf("%v\n%s", err,
// debug.Stack())). Its allowlist only covers broken pipes, TLS handshake
// timeouts and closed connections. A request cancelled when an intent is
// stopped fails with "context canceled", and a dial cut off by a task deadline
// fails with "context deadline exceeded"; neither is on that list. Every stop
// then writes a stack dump per in-flight request to the process stderr (the
// host's docker logs). server.StartLogCapture captures Go's standard log, not
// logrus, so these lines do not pass through /api/logs.
//
// A logrus formatter inspects the structured entry rather than the formatted
// line:
//   - only error-level entries are eligible;
//   - panic recovery entries ("Recovered: ...") are never touched;
//   - the decision uses only the first line of entry.Message, so request
//     fields (such as url=...) and stack frames cannot trigger it;
//   - "context canceled" errors are dropped;
//   - "context deadline exceeded" errors are kept as one concise line without
//     the goroutine stack, since that error can also indicate a real timeout.
func installProxyLogFilter() {
	installProxyLogFilterOnce.Do(func() {
		log.SetFormatter(&proxyLogFormatter{base: &log.TextFormatter{}})
	})
}

type proxyLogFormatter struct {
	base log.Formatter
}

func (f *proxyLogFormatter) Format(entry *log.Entry) ([]byte, error) {
	if entry == nil {
		return nil, nil
	}
	if entry.Level == log.ErrorLevel && !strings.HasPrefix(entry.Message, "Recovered:") {
		head := entry.Message
		if i := strings.IndexByte(head, '\n'); i >= 0 {
			head = head[:i]
		}
		switch {
		case isContextCanceled(head):
			// Consume the cancellation: it is expected teardown noise.
			return []byte{}, nil
		case isContextDeadlineExceeded(head):
			// Keep the deadline visible but without the stack dump tail.
			clone := *entry
			clone.Message = head
			return f.base.Format(&clone)
		}
	}
	return f.base.Format(entry)
}

// isContextCanceled reports whether the error line ends with Go's
// context.Canceled text. Requiring the suffix avoids matching a URL that
// merely contains the phrase while the actual failure is something else.
func isContextCanceled(head string) bool {
	return strings.HasSuffix(head, "context canceled")
}

// isContextDeadlineExceeded reports whether the error line reports a deadline.
func isContextDeadlineExceeded(head string) bool {
	return strings.Contains(head, "context deadline exceeded")
}
