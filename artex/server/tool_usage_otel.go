package server

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	actool "github.com/Autumn-27/norma/tool"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/Autumn-27/artex/telemetry"
)

// offToolSpan is what startToolSpan returns while telemetry is off: ending it
// is free.
var offToolSpan trace.Span = noop.Span{}

// startToolSpan opens the GenAI "execute_tool {tool}" internal span for one
// catalog tool call. The returned ctx carries the span, so anything the tool
// traces nests under it. While telemetry is off it returns ctx and a no-op
// span without building anything.
func (m *meteredTool) startToolSpan(ctx context.Context, tc *actool.ToolContext) (context.Context, trace.Span) {
	if !telemetry.Enabled() {
		return ctx, offToolSpan
	}
	toolName := m.toolKey
	if toolName == "" {
		toolName = m.CoreTool.Name()
	}
	name := telemetry.OperationExecuteTool
	if toolName != "" {
		name += " " + toolName
	}
	attrs := []attribute.KeyValue{
		attribute.String(telemetry.AttrOperationName, telemetry.OperationExecuteTool),
		attribute.String(telemetry.AttrToolType, telemetry.ToolTypeFunction),
	}
	for _, kv := range [...]struct{ key, value string }{
		{telemetry.AttrToolName, toolName},
		{telemetry.AttrToolCallID, toolUseID(tc)},
		{telemetry.AttrAgentName, m.agentKey},
		{telemetry.AttrTaskID, positiveID(m.ri.TaskID)},
		{telemetry.AttrIntentID, positiveID(m.ri.IntentID)},
	} {
		if kv.value != "" {
			attrs = append(attrs, attribute.String(kv.key, kv.value))
		}
	}
	return telemetry.Tracer().Start(ctx, name,
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(attrs...))
}

// endToolSpan records the call's arguments, result and outcome on span. It
// does not end the span; the caller defers that so a panic in the tool still
// closes it.
func endToolSpan(span trace.Span, input json.RawMessage, res actool.Result, err error) {
	if !span.IsRecording() {
		return
	}
	if telemetry.ContentModeFromEnv() == telemetry.ContentSpan {
		if len(input) > 0 {
			span.SetAttributes(attribute.String(telemetry.AttrToolCallArguments, string(input)))
		}
		if out := res.Flatten(); out != "" {
			span.SetAttributes(attribute.String(telemetry.AttrToolCallResult, out))
		}
	}
	kind := toolErrorType(res, err)
	if kind != "" {
		// The status carries the error type, not err.Error(): tool errors can
		// include target output or other content.
		span.SetAttributes(attribute.String(telemetry.AttrErrorType, kind))
		span.SetStatus(codes.Error, kind)
	}
}

// endToolSpanPanic marks the span failed after a tool panicked. The panic value
// is deliberately not recorded: it can carry runtime or target data (paths,
// responses, credentials) that the content-capture opt-in does not cover. The
// span gets a fixed exception.type marker and status only; the caller still
// re-panics after ending it, so panic propagation is unchanged.
func endToolSpanPanic(span trace.Span) {
	if !span.IsRecording() {
		return
	}
	span.SetAttributes(
		attribute.String(telemetry.AttrErrorType, "_OTHER"),
		attribute.String(telemetry.AttrExceptionType, "panic"),
	)
	span.SetStatus(codes.Error, "_OTHER")
}

// toolErrorType maps a tool call's outcome to a low-cardinality error.type
// value, or "" when the call succeeded.
func toolErrorType(res actool.Result, err error) string {
	switch {
	case err == nil && !res.IsError:
		return ""
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	case err != nil:
		return "_OTHER"
	default:
		return "tool_error"
	}
}

func toolUseID(tc *actool.ToolContext) string {
	if tc == nil {
		return ""
	}
	return tc.ToolUseID
}

func positiveID(id int64) string {
	if id <= 0 {
		return ""
	}
	return strconv.FormatInt(id, 10)
}
