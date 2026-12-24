package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/telemetry"
)

// captureToolSpans makes an in-memory exporter ARTEX's tracer provider for
// the test and turns content capture off unless the test turns it on.
func captureToolSpans(t *testing.T) *tracetest.InMemoryExporter {
	t.Helper()
	t.Setenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT", "")
	// Attribute-count limits from the shell would drop the attributes the
	// tests check.
	t.Setenv("OTEL_ATTRIBUTE_COUNT_LIMIT", "")
	t.Setenv("OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT", "")
	exporter := tracetest.NewInMemoryExporter()
	// AlwaysSample: an OTEL_TRACES_SAMPLER in the developer's shell must not
	// drop the spans these tests look for.
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter), sdktrace.WithSampler(sdktrace.AlwaysSample()))
	restore := telemetry.SetTracerProvider(tp)
	t.Cleanup(func() {
		restore()
		_ = tp.Shutdown(context.Background())
	})
	return exporter
}

func toolSpanAttrs(s tracetest.SpanStub) map[attribute.Key]attribute.Value {
	out := make(map[attribute.Key]attribute.Value, len(s.Attributes))
	for _, kv := range s.Attributes {
		out[kv.Key] = kv.Value
	}
	return out
}

func onlyToolSpan(t *testing.T, exporter *tracetest.InMemoryExporter) tracetest.SpanStub {
	t.Helper()
	spans := exporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want exactly 1: %+v", len(spans), spans)
	}
	return spans[0]
}

func TestMeterToolEmitsExecuteToolSpan(t *testing.T) {
	exporter := captureToolSpans(t)
	base := actool.Build(actool.Spec{
		Name: "record_fact",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	recorder := &recordingToolUsage{}
	ri := agent.RunInfo{TaskID: 42, ExplorationID: 8, IntentID: 9, SessionID: "session-1"}
	wrapped := meterTool(base, recorder, "record_fact", "worker", ri)

	input := json.RawMessage(`{"secret":"not persisted"}`)
	if _, err := wrapped.Call(context.Background(), input, &actool.ToolContext{ToolUseID: "call-1"}); err != nil {
		t.Fatal(err)
	}
	s := onlyToolSpan(t, exporter)
	if s.Name != "execute_tool record_fact" {
		t.Errorf("span name = %q, want %q", s.Name, "execute_tool record_fact")
	}
	if s.SpanKind != trace.SpanKindInternal {
		t.Errorf("span kind = %v, want internal", s.SpanKind)
	}
	attrs := toolSpanAttrs(s)
	want := map[attribute.Key]string{
		"gen_ai.operation.name": "execute_tool",
		"gen_ai.tool.name":      "record_fact",
		"gen_ai.tool.type":      "function",
		"gen_ai.tool.call.id":   "call-1",
		"gen_ai.agent.name":     "worker",
		"artex.task.id":         "42",
		"artex.intent.id":       "9",
	}
	for k, v := range want {
		if got := attrs[k].AsString(); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if _, ok := attrs["gen_ai.tool.call.arguments"]; ok {
		t.Error("gen_ai.tool.call.arguments exported without OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT")
	}
	if _, ok := attrs["gen_ai.tool.call.result"]; ok {
		t.Error("gen_ai.tool.call.result exported without OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT")
	}
	if s.Status.Code == codes.Error {
		t.Errorf("status = error (%q), want unset", s.Status.Description)
	}
}

func TestMeterToolSpanContentOnlyWhenOptedIn(t *testing.T) {
	exporter := captureToolSpans(t)
	t.Setenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT", "SPAN_ONLY")
	base := actool.Build(actool.Spec{
		Name: "record_fact",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("stored fact"), nil
		},
	})
	wrapped := meterTool(base, &recordingToolUsage{}, "record_fact", "worker", agent.RunInfo{})

	input := json.RawMessage(`{"asset_ids":[1]}`)
	if _, err := wrapped.Call(context.Background(), input, nil); err != nil {
		t.Fatal(err)
	}
	attrs := toolSpanAttrs(onlyToolSpan(t, exporter))
	if got := attrs["gen_ai.tool.call.arguments"].AsString(); got != string(input) {
		t.Errorf("gen_ai.tool.call.arguments = %q, want %q", got, input)
	}
	if got := attrs["gen_ai.tool.call.result"].AsString(); got != "stored fact" {
		t.Errorf("gen_ai.tool.call.result = %q, want %q", got, "stored fact")
	}
}

func TestMeterToolSpanMarksToolErrorResult(t *testing.T) {
	exporter := captureToolSpans(t)
	base := actool.Build(actool.Spec{
		Name: "list_facts",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Errorf("target refused"), nil
		},
	})
	wrapped := meterTool(base, &recordingToolUsage{}, "list_facts", "worker", agent.RunInfo{})

	if _, err := wrapped.Call(context.Background(), nil, nil); err != nil {
		t.Fatal(err)
	}
	s := onlyToolSpan(t, exporter)
	if s.Status.Code != codes.Error {
		t.Errorf("status = %v, want error", s.Status.Code)
	}
	attrs := toolSpanAttrs(s)
	if got := attrs["error.type"].AsString(); got != "tool_error" {
		t.Errorf("error.type = %q, want %q", got, "tool_error")
	}
	if _, ok := attrs["gen_ai.tool.call.result"]; ok {
		t.Error("gen_ai.tool.call.result exported without OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT")
	}
}

func TestMeterToolSpanMarksReturnedErrorWithoutContent(t *testing.T) {
	exporter := captureToolSpans(t)
	base := actool.Build(actool.Spec{
		Name: "list_facts",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Result{}, errors.New("ledger unavailable: SECRET-OUTPUT")
		},
	})
	wrapped := meterTool(base, &recordingToolUsage{}, "list_facts", "worker", agent.RunInfo{})

	if _, err := wrapped.Call(context.Background(), nil, nil); err == nil {
		t.Fatal("Call returned no error, want the tool's")
	}
	s := onlyToolSpan(t, exporter)
	if s.Status.Code != codes.Error {
		t.Errorf("status = %v, want error", s.Status.Code)
	}
	if got := toolSpanAttrs(s)["error.type"].AsString(); got != "_OTHER" {
		t.Errorf("error.type = %q, want %q", got, "_OTHER")
	}
	if strings.Contains(s.Status.Description, "SECRET-OUTPUT") {
		t.Errorf("status description %q carries the tool error text", s.Status.Description)
	}
	for _, kv := range s.Attributes {
		if strings.Contains(kv.Value.Emit(), "SECRET-OUTPUT") {
			t.Errorf("attribute %s carries the tool error text", kv.Key)
		}
	}
}

func TestMeterToolSpanCancelledErrorType(t *testing.T) {
	exporter := captureToolSpans(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	base := actool.Build(actool.Spec{
		Name: "list_facts",
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Result{}, ctx.Err()
		},
	})
	wrapped := meterTool(base, &recordingToolUsage{}, "list_facts", "worker", agent.RunInfo{})

	if _, err := wrapped.Call(ctx, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Call error = %v, want context.Canceled", err)
	}
	if got := toolSpanAttrs(onlyToolSpan(t, exporter))["error.type"].AsString(); got != "canceled" {
		t.Errorf("error.type = %q, want %q", got, "canceled")
	}
}

func TestMeterToolSpanWithoutRecorder(t *testing.T) {
	// Spans do not depend on the tool_usage ledger or the database.
	exporter := captureToolSpans(t)
	base := actool.Build(actool.Spec{
		Name: "record_fact",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	wrapped := meterTool(base, nil, "record_fact", "worker", agent.RunInfo{TaskID: 7})
	if _, err := wrapped.Call(context.Background(), nil, nil); err != nil {
		t.Fatal(err)
	}
	s := onlyToolSpan(t, exporter)
	if s.Name != "execute_tool record_fact" {
		t.Fatalf("span name = %q, want %q", s.Name, "execute_tool record_fact")
	}
	attrs := toolSpanAttrs(s)
	if _, ok := attrs["gen_ai.tool.call.id"]; ok {
		t.Error("gen_ai.tool.call.id is set although the call has no ToolUseID")
	}
	if _, ok := attrs["artex.intent.id"]; ok {
		t.Error("artex.intent.id is set although the run has no intent")
	}
}

func TestMeterToolUnwrappedWhenTelemetryOffAndNoRecorder(t *testing.T) {
	restore := telemetry.SetTracerProvider(nil)
	defer restore()
	base := actool.Build(actool.Spec{
		Name: "record_fact",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Result{}, nil
		},
	})
	if wrapped := meterTool(base, nil, "record_fact", "worker", agent.RunInfo{}); wrapped != base {
		t.Fatalf("meterTool wrapped the tool with telemetry off and no recorder: %T", wrapped)
	}
}

func TestMeterToolSpanPanicClosesSpanWithoutLeakingPanicText(t *testing.T) {
	exporter := captureToolSpans(t)
	const secret = "SECRET-PANIC-PAYLOAD"
	base := actool.Build(actool.Spec{
		Name: "record_fact",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			panic("boom: " + secret)
		},
	})
	wrapped := meterTool(base, &recordingToolUsage{}, "record_fact", "worker", agent.RunInfo{})

	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = wrapped.Call(context.Background(), json.RawMessage(`{"x":"`+secret+`"}`), nil)
	}()
	if recovered == nil {
		t.Fatal("panic did not propagate out of Call")
	}

	// onlyToolSpan sees an ended span with the panic attributes and no raw text.
	s := onlyToolSpan(t, exporter)
	if s.Status.Code != codes.Error {
		t.Errorf("status = %v, want error", s.Status.Code)
	}
	if strings.Contains(s.Status.Description, secret) {
		t.Errorf("status description %q carries the panic text", s.Status.Description)
	}
	attrs := toolSpanAttrs(s)
	if got := attrs["error.type"].AsString(); got != "_OTHER" {
		t.Errorf("error.type = %q, want %q", got, "_OTHER")
	}
	if got := attrs["exception.type"].AsString(); got != "panic" {
		t.Errorf("exception.type = %q, want %q", got, "panic")
	}
	if _, ok := attrs["exception.message"]; ok {
		t.Error("exception.message is set while content capture is off")
	}
	for _, kv := range s.Attributes {
		if strings.Contains(kv.Value.Emit(), secret) {
			t.Errorf("attribute %s carries the panic text", kv.Key)
		}
	}
	for _, ev := range s.Events {
		if strings.Contains(ev.Name, secret) {
			t.Errorf("event name %q carries the panic text", ev.Name)
		}
		for _, kv := range ev.Attributes {
			if strings.Contains(kv.Value.Emit(), secret) {
				t.Errorf("event attribute %s carries the panic text", kv.Key)
			}
		}
	}
}
