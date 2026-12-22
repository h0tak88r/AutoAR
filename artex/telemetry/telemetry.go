// Package telemetry exports ARTEX's LLM and tool calls as OpenTelemetry traces,
// following the OTel GenAI semantic conventions. It is opt-in: nothing is
// created, started or sent unless an OTLP endpoint is configured through the
// standard OTEL_EXPORTER_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_TRACES_ENDPOINT
// variable, and OTEL_SDK_DISABLED=true always turns it off.
package telemetry

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// instrumentationName is the tracer name every ARTEX span is created under.
const instrumentationName = "github.com/Autumn-27/artex"

// defaultAttributeValueLengthLimit caps attribute values unless the operator
// sets a valid OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT, so a captured tool output or
// model reply cannot produce an arbitrarily large span.
const defaultAttributeValueLengthLimit = 16384

// active holds the tracer of the provider ARTEX exports through; nil while
// export is off. ARTEX never reads or sets the OpenTelemetry global, so a
// provider installed by anything else in the process cannot turn its spans on.
var active atomic.Pointer[activeTracer]

type activeTracer struct{ tracer trace.Tracer }

var noopTracer = noop.NewTracerProvider().Tracer(instrumentationName)

// Init configures trace export from the standard OTEL_* environment variables.
// When no OTLP endpoint is set, or OTEL_SDK_DISABLED is true, export stays off
// and it returns a no-op shutdown. The returned shutdown flushes buffered
// spans; bound it with a context deadline.
func Init(ctx context.Context, serviceVersion string) (shutdown func(context.Context) error, err error) {
	noopShutdown := func(context.Context) error { return nil }
	if !configured() {
		SetTracerProvider(nil)
		return noopShutdown, nil
	}

	exporter, err := otlptracehttp.New(ctx)
	if err != nil {
		return noopShutdown, err
	}
	// Defaults first, then the environment, so OTEL_SERVICE_NAME and
	// OTEL_RESOURCE_ATTRIBUTES override them.
	res, err := resource.New(ctx,
		resource.WithAttributes(
			attribute.String("service.name", "artex"),
			attribute.String("service.version", serviceVersion),
		),
		resource.WithFromEnv(),
	)
	if err != nil {
		return noopShutdown, err
	}
	// The SDK reports "no limit" (-1) both when the variables are unset and
	// when they do not parse, so either way the default cap applies.
	limits := sdktrace.NewSpanLimits()
	if limits.AttributeValueLengthLimit < 0 {
		limits.AttributeValueLengthLimit = defaultAttributeValueLengthLimit
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
		sdktrace.WithRawSpanLimits(limits),
	)
	SetTracerProvider(tp)
	return tp.Shutdown, nil
}

// configured reports whether the environment asks for trace export.
func configured() bool {
	if disabled, err := strconv.ParseBool(strings.TrimSpace(os.Getenv("OTEL_SDK_DISABLED"))); err == nil && disabled {
		return false
	}
	return strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")) != "" ||
		strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")) != ""
}

// SetTracerProvider makes tp the provider ARTEX's spans are created with, which
// turns them on, and returns a function that restores the previous provider.
// A nil tp turns them off. Init calls it; tests use it to record spans in
// memory.
func SetTracerProvider(tp trace.TracerProvider) (restore func()) {
	var next *activeTracer
	if tp != nil {
		next = &activeTracer{tracer: tp.Tracer(instrumentationName)}
	}
	prev := active.Swap(next)
	return func() { active.Store(prev) }
}

// Enabled reports whether ARTEX's spans are on.
func Enabled() bool { return active.Load() != nil }

// Tracer returns the tracer ARTEX's spans are created with: a no-op tracer
// while export is off.
func Tracer() trace.Tracer {
	if a := active.Load(); a != nil {
		return a.tracer
	}
	return noopTracer
}

// ContentMode says which signals may carry message and tool content.
type ContentMode int

const (
	// ContentNone exports no prompts, replies or tool arguments/results.
	ContentNone ContentMode = iota
	// ContentSpan adds content attributes to spans.
	ContentSpan
)

// ContentModeFromEnv reads OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT, the
// opt-in the GenAI semantic conventions define. ARTEX emits no GenAI events, so
// SPAN_AND_EVENT behaves as SPAN_ONLY and EVENT_ONLY as NO_CONTENT; an unknown
// value is NO_CONTENT. It reads the variable on every call.
func ContentModeFromEnv() ContentMode {
	switch strings.ToUpper(strings.TrimSpace(os.Getenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT"))) {
	case "SPAN_ONLY", "SPAN_AND_EVENT":
		return ContentSpan
	default:
		return ContentNone
	}
}

// CaptureReasoning reports whether ARTEX_OTEL_CAPTURE_REASONING is true: model
// reasoning (thinking) is exported only with this separate opt-in, on top of a
// content mode that exports the reply. It reads the variable on every call.
func CaptureReasoning() bool {
	on, err := strconv.ParseBool(strings.TrimSpace(os.Getenv("ARTEX_OTEL_CAPTURE_REASONING")))
	return err == nil && on
}
