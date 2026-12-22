package llmrec

import (
	"context"
	"errors"
	"iter"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/telemetry"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// spanProvider answers "hi" with 100 input tokens (40 of them read from the
// cache), 20 output tokens and stop reason end_turn, through both paths.
type spanProvider struct{}

func (spanProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 100, CacheReadTokens: 40}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "hi"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 20}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (spanProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("hi")}},
		"end_turn", llm.Usage{InputTokens: 100, OutputTokens: 20, CacheReadTokens: 40}, nil
}

// captureSpans makes an in-memory exporter ARTEX's tracer provider for the
// test and turns content capture off unless the test turns it on.
func captureSpans(t *testing.T) *tracetest.InMemoryExporter {
	t.Helper()
	t.Setenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT", "")
	t.Setenv("ARTEX_OTEL_CAPTURE_REASONING", "")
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

func spanCtx(t *testing.T) context.Context {
	return transcript.WithSessionID(t.Context(), "exp7-worker-i3")
}

func spanRecorder(pg *db.DB, enabled bool) *Recorder {
	return recorderFor(spanProvider{}, pg, enabled)
}

func recorderFor(p llm.Provider, pg *db.DB, enabled bool) *Recorder {
	return Wrap(p, pg, "glm-5.3", "default", "", "", func() bool { return enabled }).
		WithFormat(llm.FormatOpenAI)
}

// cacheWriteProvider reports tokens written to the prompt cache.
type cacheWriteProvider struct{ completeProvider }

func (cacheWriteProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("hi")}},
		"end_turn", llm.Usage{InputTokens: 100, OutputTokens: 20, CacheWriteTokens: 12}, nil
}

// errorProvider fails the way norma does on an HTTP error: the response body,
// which may echo the prompt, is part of the error text.
type errorProvider struct{ completeProvider }

func (errorProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{},
		errors.New(`openai: status 422: {"error":"invalid request","input":"SECRET-PROMPT"}`)
}

// field returns the value of key in a structured (map) attribute value.
func field(m []attribute.KeyValue, key string) attribute.Value {
	for _, kv := range m {
		if string(kv.Key) == key {
			return kv.Value
		}
	}
	return attribute.Value{}
}

func drain(t *testing.T, seq iter.Seq2[llm.StreamEvent, error]) {
	t.Helper()
	for _, err := range seq {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func onlySpan(t *testing.T, exporter *tracetest.InMemoryExporter) tracetest.SpanStub {
	t.Helper()
	spans := exporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want exactly 1: %+v", len(spans), spans)
	}
	return spans[0]
}

func attrsOf(s tracetest.SpanStub) map[attribute.Key]attribute.Value {
	out := make(map[attribute.Key]attribute.Value, len(s.Attributes))
	for _, kv := range s.Attributes {
		out[kv.Key] = kv.Value
	}
	return out
}

func assertChatSpan(t *testing.T, s tracetest.SpanStub) {
	t.Helper()
	if s.Name != "chat glm-5.3" {
		t.Errorf("span name = %q, want %q", s.Name, "chat glm-5.3")
	}
	if s.SpanKind != trace.SpanKindClient {
		t.Errorf("span kind = %v, want client", s.SpanKind)
	}
	attrs := attrsOf(s)
	wantStr := map[attribute.Key]string{
		"gen_ai.operation.name":  "chat",
		"gen_ai.provider.name":   "openai",
		"gen_ai.request.model":   "glm-5.3",
		"gen_ai.conversation.id": "exp7-worker-i3",
		"gen_ai.agent.name":      "worker",
		"artex.task.id":          "7",
		"artex.llm.profile":      "default",
	}
	for k, want := range wantStr {
		if got := attrs[k].AsString(); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	wantInt := map[attribute.Key]int64{
		"gen_ai.usage.input_tokens":            100,
		"gen_ai.usage.output_tokens":           20,
		"gen_ai.usage.cache_read.input_tokens": 40,
	}
	for k, want := range wantInt {
		if got := attrs[k].AsInt64(); got != want {
			t.Errorf("%s = %d, want %d", k, got, want)
		}
	}
	if got := attrs["gen_ai.response.finish_reasons"].AsStringSlice(); len(got) != 1 || got[0] != "end_turn" {
		t.Errorf("gen_ai.response.finish_reasons = %v, want [end_turn]", got)
	}
	if _, ok := attrs["gen_ai.usage.cache_write.input_tokens"]; ok {
		t.Error("gen_ai.usage.cache_write.input_tokens is set although it is zero")
	}
	if s.Status.Code == codes.Error {
		t.Errorf("status = error (%q), want unset", s.Status.Description)
	}
}

func TestStreamSpanCarriesGenAIAttributes(t *testing.T) {
	exporter := captureSpans(t)
	drain(t, spanRecorder(nil, false).Stream(spanCtx(t), llm.CompletionRequest{}))
	assertChatSpan(t, onlySpan(t, exporter))
}

func TestStreamSpanHasNoContentByDefault(t *testing.T) {
	// Body recording is on, so the recorder holds the reply text; it must
	// still stay out of the span. Recording bodies needs a database.
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	exporter := captureSpans(t)
	drain(t, spanRecorder(pg, true).Stream(spanCtx(t), llm.CompletionRequest{}))
	if _, ok := attrsOf(onlySpan(t, exporter))["gen_ai.output.messages"]; ok {
		t.Fatal("gen_ai.output.messages exported without OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT")
	}
}

func TestStreamSpanContentOnlyWhenOptedIn(t *testing.T) {
	exporter := captureSpans(t)
	t.Setenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT", "SPAN_ONLY")
	drain(t, spanRecorder(nil, false).Stream(spanCtx(t), llm.CompletionRequest{}))
	v := attrsOf(onlySpan(t, exporter))["gen_ai.output.messages"]
	// Semantic conventions: a structured AnyValue, never a JSON string.
	if v.Type() != attribute.SLICE {
		t.Fatalf("gen_ai.output.messages has type %v, want a structured slice", v.Type())
	}
	msgs := v.AsSlice()
	if len(msgs) != 1 {
		t.Fatalf("got %d output messages, want 1", len(msgs))
	}
	msg := msgs[0].AsMap()
	if role := field(msg, "role").AsString(); role != "assistant" {
		t.Errorf("role = %q, want assistant", role)
	}
	parts := field(msg, "parts").AsSlice()
	if len(parts) != 1 || field(parts[0].AsMap(), "type").AsString() != "text" ||
		field(parts[0].AsMap(), "content").AsString() != "hi" {
		t.Fatalf("parts = %v, want one text part \"hi\"", field(msg, "parts").Emit())
	}
}

func assertErrorSpan(t *testing.T, s tracetest.SpanStub, wantType string) {
	t.Helper()
	if s.Status.Code != codes.Error {
		t.Errorf("status = %v, want error", s.Status.Code)
	}
	if got := attrsOf(s)["error.type"].AsString(); got != wantType {
		t.Errorf("error.type = %q, want %q", got, wantType)
	}
}

func TestStreamAbandonedEndsSpanOnceWithError(t *testing.T) {
	exporter := captureSpans(t)
	for _, err := range spanRecorder(nil, false).Stream(spanCtx(t), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
		break
	}
	assertErrorSpan(t, onlySpan(t, exporter), "stream_abandoned")
}

func TestStreamCancelledEndsSpanOnce(t *testing.T) {
	exporter := captureSpans(t)
	ctx, cancel := context.WithCancel(spanCtx(t))
	defer cancel()
	for _, err := range spanRecorder(nil, false).Stream(ctx, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		break
	}
	assertErrorSpan(t, onlySpan(t, exporter), "canceled")
}

func TestCompleteSpanCarriesGenAIAttributes(t *testing.T) {
	exporter := captureSpans(t)
	if _, _, _, err := spanRecorder(nil, false).Complete(spanCtx(t), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	assertChatSpan(t, onlySpan(t, exporter))
}

func TestSpanIndependentOfLLMRecord(t *testing.T) {
	// llm_record off and no database: nothing is written anywhere, but the
	// span is still exported with its usage.
	exporter := captureSpans(t)
	drain(t, spanRecorder(nil, false).Stream(spanCtx(t), llm.CompletionRequest{}))
	s := onlySpan(t, exporter)
	if got := attrsOf(s)["gen_ai.usage.input_tokens"].AsInt64(); got != 100 {
		t.Fatalf("gen_ai.usage.input_tokens = %d, want 100", got)
	}
}

func TestSpanCarriesCacheWriteTokens(t *testing.T) {
	exporter := captureSpans(t)
	if _, _, _, err := recorderFor(cacheWriteProvider{}, nil, false).Complete(spanCtx(t), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if got := attrsOf(onlySpan(t, exporter))["gen_ai.usage.cache_write.input_tokens"].AsInt64(); got != 12 {
		t.Fatalf("gen_ai.usage.cache_write.input_tokens = %d, want 12", got)
	}
}

func TestErrorSpanCarriesNoResponseBody(t *testing.T) {
	// Content capture is off, so nothing from the provider's response body
	// may reach the span: not in an attribute, not in the status.
	exporter := captureSpans(t)
	if _, _, _, err := recorderFor(errorProvider{}, nil, false).Complete(spanCtx(t), llm.CompletionRequest{}); err == nil {
		t.Fatal("Complete returned no error, want the provider's")
	}
	s := onlySpan(t, exporter)
	assertErrorSpan(t, s, "_OTHER")
	if strings.Contains(s.Status.Description, "SECRET-PROMPT") {
		t.Errorf("status description %q carries the response body", s.Status.Description)
	}
	for _, kv := range s.Attributes {
		if strings.Contains(kv.Value.Emit(), "SECRET-PROMPT") {
			t.Errorf("attribute %s carries the response body", kv.Key)
		}
	}
}

// reasoningProvider streams a thought before the answer.
type reasoningProvider struct{ completeProvider }

func (reasoningProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 10}},
			{Type: llm.SEThinkingDelta, Text: "thought"},
			{Type: llm.SETextDelta, Text: "hi"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 5}},
			{Type: llm.SEMessageStop},
		} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

// partTypes lists the part types of the span's single output message.
func partTypes(t *testing.T, s tracetest.SpanStub) []string {
	t.Helper()
	msgs := attrsOf(s)["gen_ai.output.messages"].AsSlice()
	if len(msgs) != 1 {
		t.Fatalf("got %d output messages, want 1", len(msgs))
	}
	var types []string
	for _, p := range field(msgs[0].AsMap(), "parts").AsSlice() {
		types = append(types, field(p.AsMap(), "type").AsString())
	}
	return types
}

func TestReasoningNeedsItsOwnOptIn(t *testing.T) {
	exporter := captureSpans(t)
	t.Setenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT", "SPAN_ONLY")
	drain(t, recorderFor(reasoningProvider{}, nil, false).Stream(spanCtx(t), llm.CompletionRequest{}))
	if got := partTypes(t, onlySpan(t, exporter)); !slices.Equal(got, []string{"text"}) {
		t.Fatalf("parts = %v without ARTEX_OTEL_CAPTURE_REASONING, want only the text", got)
	}

	exporter.Reset()
	t.Setenv("ARTEX_OTEL_CAPTURE_REASONING", "true")
	drain(t, recorderFor(reasoningProvider{}, nil, false).Stream(spanCtx(t), llm.CompletionRequest{}))
	if got := partTypes(t, onlySpan(t, exporter)); !slices.Equal(got, []string{"text", "reasoning"}) {
		t.Fatalf("parts = %v with ARTEX_OTEL_CAPTURE_REASONING=true, want text then reasoning", got)
	}
}

// With telemetry off, the span hooks cost nothing: no attributes are built and
// the reply is not read out of the message, even with content capture set.
func TestSpanWorkAllocatesNothingWhenTelemetryOff(t *testing.T) {
	t.Setenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT", "SPAN_ONLY")
	r := spanRecorder(nil, false)
	ctx := spanCtx(t)
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		llm.TextBlock("a"), llm.TextBlock("b"), {Type: llm.BlockThinking, Thinking: "t"},
	}}
	usage := llm.Usage{InputTokens: 100, OutputTokens: 20, CacheReadTokens: 40}
	allocs := testing.AllocsPerRun(100, func() {
		_, span := r.startSpan(ctx, "exp7-worker-i3", "7", "worker")
		r.endCompleteSpan(span, msg, "end_turn", usage, nil)
	})
	if allocs != 0 {
		t.Fatalf("span work with telemetry off allocates %v times per call, want 0", allocs)
	}
}
