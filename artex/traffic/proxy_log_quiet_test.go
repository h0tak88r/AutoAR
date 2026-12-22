package traffic

import (
	"bytes"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
)

func newTestProxyLogger(out *bytes.Buffer) *log.Logger {
	logger := log.New()
	logger.SetOutput(out)
	logger.SetFormatter(&proxyLogFormatter{base: &log.TextFormatter{DisableTimestamp: true, DisableColors: true}})
	return logger
}

func TestProxyLogFormatterDropsCanceledError(t *testing.T) {
	var out bytes.Buffer
	logger := newTestProxyLogger(&out)
	logger.WithFields(log.Fields{"in": "Proxy.attacker.attack", "method": "GET", "url": "https://cancel.example"}).
		Error(`Get "https://cancel.example": context canceled` + "\n" +
			`goroutine 65216 [running]:` + "\n" +
			`runtime/debug.Stack()`)
	if out.Len() != 0 {
		t.Fatalf("canceled error reached the log output:\n%s", out.String())
	}
}

func TestProxyLogFormatterKeepsDeadlineAsSingleLine(t *testing.T) {
	var out bytes.Buffer
	logger := newTestProxyLogger(&out)
	logger.WithFields(log.Fields{"in": "Proxy.attacker.attack", "method": "POST", "url": "https://deadline.example"}).
		Error(`Post "https://deadline.example": context deadline exceeded` + "\n" +
			`goroutine 65216 [running]:` + "\n" +
			`runtime/debug.Stack()`)
	got := out.String()
	if !strings.Contains(got, "context deadline exceeded") {
		t.Fatalf("deadline error was dropped:\n%s", got)
	}
	if strings.Contains(got, "goroutine") || strings.Contains(got, "runtime/debug.Stack") {
		t.Fatalf("deadline error kept its stack dump:\n%s", got)
	}
	if n := strings.Count(got, "\n"); n != 1 {
		t.Fatalf("deadline error has %d lines, want 1:\n%s", n, got)
	}
}

func TestProxyLogFormatterKeepsRealErrors(t *testing.T) {
	tests := []struct {
		name string
		log  func(*log.Logger)
		want string
	}{
		{
			name: "url field contains a cancellation phrase",
			log: func(l *log.Logger) {
				l.WithField("url", "https://example.com/context canceled").
					Error(`Get "https://example.com": tls: bad certificate`)
			},
			want: "tls: bad certificate",
		},
		{
			name: "url in the error line contains a cancellation phrase",
			log: func(l *log.Logger) {
				l.Error(`Get "https://example.com/context canceled": tls: bad certificate`)
			},
			want: "tls: bad certificate",
		},
		{
			name: "deadline phrase in url but another error",
			log: func(l *log.Logger) {
				l.WithField("url", "https://example.com/context deadline exceeded").
					Error(`Get "https://example.com": tls: bad certificate`)
			},
			want: "tls: bad certificate",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			logger := newTestProxyLogger(&out)
			tc.log(logger)
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("real proxy error was dropped: %q", out.String())
			}
		})
	}
}

func TestProxyLogFormatterNeverDropsRecoveredPanics(t *testing.T) {
	tests := []struct {
		name  string
		level func(*log.Logger)
	}{
		{
			name:  "warning",
			level: func(l *log.Logger) { l.Warn("Recovered: context canceled\nstack") },
		},
		{
			name:  "error",
			level: func(l *log.Logger) { l.Error("Recovered: context canceled\nstack") },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			logger := newTestProxyLogger(&out)
			logger.WithField("url", "https://example.com/context deadline exceeded")
			tc.level(logger)
			got := out.String()
			if !strings.Contains(got, "Recovered: context canceled") {
				t.Fatalf("addon panic recovery was dropped: %q", got)
			}
		})
	}
}

// TestInstallProxyLogFilterIsIdempotent checks repeated installation does not
// fail or panic. sync.Once guarantees the formatter is installed once.
func TestInstallProxyLogFilterIsIdempotent(t *testing.T) {
	installProxyLogFilter()
	installProxyLogFilter()
}
