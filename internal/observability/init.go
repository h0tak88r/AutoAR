package observability

import (
	"os"

	"github.com/rs/zerolog"
)

// Logger is the bootstrap logger. It exists so a failure to initialize the real
// application logger still has somewhere to be reported (see
// internal/cmd/root.go), which is this package's only remaining job.
//
// It used to also set up an OpenTelemetry TracerProvider behind
// AUTOAR_TRACING_ENABLED, with StartSpan/LogWithTrace/SpanFromContext/EndSpan
// helpers. Nothing in the codebase ever started a span, so the whole OTel SDK
// was linked into the binary to configure a tracer that produced no traces, and
// every one of those helpers was unreachable. Removed; if tracing is wanted
// later it should be added together with the spans that use it.
var Logger *zerolog.Logger

// Init prepares the bootstrap logger. Safe to call more than once.
func Init() {
	if Logger == nil {
		logger := zerolog.New(zerolog.ConsoleWriter{Out: os.Stdout}).
			With().
			Timestamp().
			Str("service", "autoar").
			Logger()
		Logger = &logger
	}
}
