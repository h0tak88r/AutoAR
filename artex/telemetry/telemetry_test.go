package telemetry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
)

// clearOTelEnv unsets every variable Init reads, so a test starts from "not
// configured" whatever the developer's shell exports, and turns ARTEX's spans
// off afterwards so tests do not leak an SDK provider into each other.
func clearOTelEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_SDK_DISABLED", "OTEL_SERVICE_NAME", "OTEL_RESOURCE_ATTRIBUTES",
		"OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT", "OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT",
		"OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT", "ARTEX_OTEL_CAPTURE_REASONING",
		"OTEL_TRACES_SAMPLER", "OTEL_TRACES_SAMPLER_ARG",
		"OTEL_EXPORTER_OTLP_COMPRESSION", "OTEL_EXPORTER_OTLP_TRACES_COMPRESSION",
		"OTEL_ATTRIBUTE_COUNT_LIMIT", "OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT",
	} {
		t.Setenv(k, "")
	}
	t.Cleanup(func() { SetTracerProvider(nil) })
}

// otlpSink is an OTLP/HTTP trace endpoint that keeps every request it receives.
type otlpSink struct {
	mu       sync.Mutex
	paths    []string
	ctypes   []string
	requests []*coltracepb.ExportTraceServiceRequest
}

func newOTLPSink(t *testing.T) (*otlpSink, *httptest.Server) {
	t.Helper()
	s := &otlpSink{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := &coltracepb.ExportTraceServiceRequest{}
		if err := proto.Unmarshal(body, req); err != nil {
			t.Errorf("decode OTLP body: %v", err)
		}
		s.mu.Lock()
		s.paths = append(s.paths, r.Method+" "+r.URL.Path)
		s.ctypes = append(s.ctypes, r.Header.Get("Content-Type"))
		s.requests = append(s.requests, req)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return s, srv
}

func TestInitDisabledWithoutEndpoint(t *testing.T) {
	clearOTelEnv(t)
	shutdown, err := Init(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if Enabled() {
		t.Fatal("Enabled() = true with no OTLP endpoint configured")
	}
	_, span := Tracer().Start(context.Background(), "probe")
	if span.IsRecording() {
		t.Fatal("span is recording while telemetry is disabled")
	}
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

func TestSDKDisabledWins(t *testing.T) {
	clearOTelEnv(t)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
	t.Setenv("OTEL_SDK_DISABLED", "true")
	shutdown, err := Init(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer shutdown(context.Background())
	if Enabled() {
		t.Fatal("Enabled() = true although OTEL_SDK_DISABLED=true")
	}
}

func TestInitEnabledExportsToEndpoint(t *testing.T) {
	clearOTelEnv(t)
	sink, srv := newOTLPSink(t)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", srv.URL+"/v1/traces")
	shutdown, err := Init(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !Enabled() {
		t.Fatal("Enabled() = false with OTEL_EXPORTER_OTLP_TRACES_ENDPOINT set")
	}
	_, span := Tracer().Start(context.Background(), "probe")
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.requests) == 0 {
		t.Fatal("endpoint received no export")
	}
	if sink.paths[0] != "POST /v1/traces" {
		t.Fatalf("request = %q, want POST /v1/traces", sink.paths[0])
	}
	if sink.ctypes[0] != "application/x-protobuf" {
		t.Fatalf("Content-Type = %q, want application/x-protobuf", sink.ctypes[0])
	}
	res := map[string]string{}
	for _, kv := range sink.requests[0].GetResourceSpans()[0].GetResource().GetAttributes() {
		res[kv.GetKey()] = kv.GetValue().GetStringValue()
	}
	if res["service.name"] != "artex" {
		t.Fatalf("service.name = %q, want artex", res["service.name"])
	}
	if res["service.version"] != "v1.2.3" {
		t.Fatalf("service.version = %q, want v1.2.3", res["service.version"])
	}
}

func TestInitUnreachableEndpointDoesNotBlock(t *testing.T) {
	clearOTelEnv(t)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://127.0.0.1:1/v1/traces")
	shutdown, err := Init(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	start := time.Now()
	for i := 0; i < 100; i++ {
		_, span := Tracer().Start(context.Background(), "probe")
		span.End()
	}
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Fatalf("ending 100 spans took %v with the collector down, want < 50ms", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start = time.Now()
	_ = shutdown(ctx) // an export error is expected; only the time bound matters
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("shutdown took %v with a 2s context, want < 3s", d)
	}
}

func TestContentModeFromEnv(t *testing.T) {
	cases := map[string]ContentMode{
		"":               ContentNone,
		"no_content":     ContentNone,
		"span_only":      ContentSpan,
		"SPAN_AND_EVENT": ContentSpan,
		"EVENT_ONLY":     ContentNone,
		"garbage":        ContentNone,
	}
	for in, want := range cases {
		t.Setenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT", in)
		if got := ContentModeFromEnv(); got != want {
			t.Errorf("ContentModeFromEnv() with %q = %v, want %v", in, got, want)
		}
	}
}

// exportedBigAttributeLength exports one span carrying a 20000-character
// attribute through Init and returns the length the collector received.
func exportedBigAttributeLength(t *testing.T) int {
	t.Helper()
	sink, srv := newOTLPSink(t)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", srv.URL+"/v1/traces")
	shutdown, err := Init(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	_, span := Tracer().Start(context.Background(), "probe")
	span.SetAttributes(attribute.String("big", strings.Repeat("x", 20000)))
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.requests) == 0 {
		t.Fatal("endpoint received no export")
	}
	spans := sink.requests[0].GetResourceSpans()[0].GetScopeSpans()[0].GetSpans()
	for _, kv := range spans[0].GetAttributes() {
		if kv.GetKey() == "big" {
			return len(kv.GetValue().GetStringValue())
		}
	}
	t.Fatal("attribute \"big\" missing from the exported span")
	return 0
}

func TestContentAttributeTruncatedByDefaultLimit(t *testing.T) {
	clearOTelEnv(t)
	if n := exportedBigAttributeLength(t); n != 16384 {
		t.Fatalf("exported attribute length = %d, want 16384", n)
	}
}

func TestInvalidLengthLimitKeepsDefaultCap(t *testing.T) {
	clearOTelEnv(t)
	t.Setenv("OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT", "16k")
	if n := exportedBigAttributeLength(t); n != 16384 {
		t.Fatalf("with an invalid limit the exported attribute length = %d, want the 16384 default", n)
	}
}

func TestValidLengthLimitIsHonoured(t *testing.T) {
	clearOTelEnv(t)
	t.Setenv("OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT", "100")
	if n := exportedBigAttributeLength(t); n != 100 {
		t.Fatalf("exported attribute length = %d, want the configured 100", n)
	}
}

// A provider that something else in the process installed as the OTel global
// must not turn ARTEX's spans on.
func TestTracerIgnoresGlobalProviderWhenDisabled(t *testing.T) {
	clearOTelEnv(t)
	exporter := tracetest.NewInMemoryExporter()
	global := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(global)
	t.Cleanup(func() {
		otel.SetTracerProvider(prev)
		_ = global.Shutdown(context.Background())
	})
	if _, err := Init(context.Background(), "v1.2.3"); err != nil {
		t.Fatalf("Init: %v", err)
	}
	_, span := Tracer().Start(context.Background(), "probe")
	span.End()
	if n := len(exporter.GetSpans()); n != 0 {
		t.Fatalf("telemetry is off, but %d span(s) reached a provider installed by someone else", n)
	}
}

func TestProviderName(t *testing.T) {
	cases := map[llm.Format]string{
		"anthropic":        "anthropic",
		"openai":           "openai",
		"openai-responses": "openai",
		"bedrock-gateway":  "aws.bedrock",
		"ollama":           "ollama",
	}
	for in, want := range cases {
		if got := ProviderName(in); got != want {
			t.Errorf("ProviderName(%q) = %q, want %q", in, got, want)
		}
	}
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

func TestOutputMessages(t *testing.T) {
	kv := OutputMessages("hi", "", "end_turn")
	if kv.Key != AttrOutputMessages {
		t.Fatalf("key = %q, want %q", kv.Key, AttrOutputMessages)
	}
	if kv.Value.Type() != attribute.SLICE {
		t.Fatalf("value type = %v, want a structured slice, not a JSON string", kv.Value.Type())
	}
	msgs := kv.Value.AsSlice()
	if len(msgs) != 1 || field(msgs[0].AsMap(), "role").AsString() != "assistant" {
		t.Fatalf("messages = %s, want one assistant message", kv.Value.Emit())
	}
	msg := msgs[0].AsMap()
	parts := field(msg, "parts").AsSlice()
	if len(parts) != 1 || field(parts[0].AsMap(), "type").AsString() != "text" ||
		field(parts[0].AsMap(), "content").AsString() != "hi" {
		t.Fatalf("parts = %s, want only a text part \"hi\" (empty reasoning left out)", field(msg, "parts").Emit())
	}
	if got := field(msg, "finish_reason").AsString(); got != "end_turn" {
		t.Fatalf("finish_reason = %q, want end_turn", got)
	}

	parts = field(OutputMessages("hi", "thought", "end_turn").Value.AsSlice()[0].AsMap(), "parts").AsSlice()
	if len(parts) != 2 || field(parts[1].AsMap(), "type").AsString() != "reasoning" ||
		field(parts[1].AsMap(), "content").AsString() != "thought" {
		t.Fatalf("parts = %v, want a reasoning part after the text", parts)
	}
}

// A long reply is cut inside the structure, so what reaches the collector
// still has its shape: the default limit applies to each string.
func TestOutputMessagesTruncatedPerString(t *testing.T) {
	clearOTelEnv(t)
	sink, srv := newOTLPSink(t)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", srv.URL+"/v1/traces")
	shutdown, err := Init(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	_, span := Tracer().Start(context.Background(), "probe")
	span.SetAttributes(OutputMessages(strings.Repeat("x", 20000), "", "end_turn"))
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.requests) == 0 {
		t.Fatal("endpoint received no export")
	}
	spans := sink.requests[0].GetResourceSpans()[0].GetScopeSpans()[0].GetSpans()
	for _, kv := range spans[0].GetAttributes() {
		if kv.GetKey() != AttrOutputMessages {
			continue
		}
		msgs := kv.GetValue().GetArrayValue().GetValues()
		if len(msgs) != 1 {
			t.Fatalf("exported %d messages, want 1 (value %v)", len(msgs), kv.GetValue())
		}
		var content string
		for _, f := range msgs[0].GetKvlistValue().GetValues() {
			if f.GetKey() == "parts" {
				for _, pf := range f.GetValue().GetArrayValue().GetValues()[0].GetKvlistValue().GetValues() {
					if pf.GetKey() == "content" {
						content = pf.GetValue().GetStringValue()
					}
				}
			}
		}
		if len(content) != 16384 {
			t.Fatalf("exported text part length = %d, want 16384", len(content))
		}
		return
	}
	t.Fatal("gen_ai.output.messages missing from the exported span")
}
