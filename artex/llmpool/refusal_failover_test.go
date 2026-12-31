package llmpool

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// refusalSink observes the stop reasons and usage reported by the production
// llmrec wrapper for every member attempt, including a refused one.
type refusalSink struct {
	mu     sync.Mutex
	stops  []string
	usages []llm.Usage
}

func (s *refusalSink) addStop(stop string) {
	s.mu.Lock()
	s.stops = append(s.stops, stop)
	s.mu.Unlock()
}

func (s *refusalSink) addUsage(u llm.Usage) {
	s.mu.Lock()
	s.usages = append(s.usages, u)
	s.mu.Unlock()
}

func (s *refusalSink) snapshot() ([]string, []llm.Usage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.stops...), append([]llm.Usage(nil), s.usages...)
}

func refusalCtx() (context.Context, *refusalSink) {
	s := &refusalSink{}
	ctx := llmrec.WithStopSink(context.Background(), s.addStop)
	ctx = llmrec.WithUsageSink(ctx, s.addUsage)
	return ctx, s
}

// refusalHTTPProvider builds a real Norma provider for format against a local
// HTTP server and wraps it with the production recorder, so the refusal stop
// reason and usage travel the same path as in a deployment.
func refusalHTTPProvider(t *testing.T, format, model string, handle http.HandlerFunc) (llm.Provider, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handle(w, r)
	}))
	t.Cleanup(srv.Close)

	cfg := agent.ConfigFrom(format, model, srv.URL, "test-key", "")
	cfg.Retry.ConnectAttempts = -1
	cfg.Retry.EmptyAttempts = -1
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider(%s): %v", format, err)
	}
	return llmrec.Wrap(prov, nil, model, model, "", "", func() bool { return false }), &hits
}

func anthropicRefusalSSE(w http.ResponseWriter, stop string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("event: message_start\n" +
		`data: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","model":"refusing","content":[],"stop_reason":null,"usage":{"input_tokens":12,"output_tokens":0}}}` + "\n\n" +
		"event: message_delta\n" +
		`data: {"type":"message_delta","delta":{"stop_reason":"` + stop + `"},"usage":{"output_tokens":0}}` + "\n\n" +
		"event: message_stop\n" +
		`data: {"type":"message_stop"}` + "\n\n"))
}

func anthropicTextSSE(w http.ResponseWriter, text string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("event: message_start\n" +
		`data: {"type":"message_start","message":{"id":"m2","type":"message","role":"assistant","model":"backup","content":[],"stop_reason":null,"usage":{"input_tokens":9,"output_tokens":0}}}` + "\n\n" +
		"event: content_block_start\n" +
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"` + text + `"}}` + "\n\n" +
		"event: content_block_stop\n" +
		`data: {"type":"content_block_stop","index":0}` + "\n\n" +
		"event: message_delta\n" +
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}` + "\n\n" +
		"event: message_stop\n" +
		`data: {"type":"message_stop"}` + "\n\n"))
}

func anthropicJSONReply(w http.ResponseWriter, text, stop string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	content := "[]"
	if text != "" {
		content = `[{"type":"text","text":"` + text + `"}]`
	}
	_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"test","content":` + content +
		`,"stop_reason":"` + stop + `","usage":{"input_tokens":10,"output_tokens":2}}`))
}

func openAIRefusalSSE(w http.ResponseWriter, stop, text string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	if text != "" {
		_, _ = w.Write([]byte(`data: {"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"` + text + `"}}]}` + "\n\n"))
	}
	_, _ = w.Write([]byte(`data: {"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"` + stop + `"}]}` + "\n\n" +
		"data: [DONE]\n\n"))
}

func openAIJSONReply(w http.ResponseWriter, text, finish string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	content := "null"
	if text != "" {
		content = `"` + text + `"`
	}
	_, _ = w.Write([]byte(`{"id":"c","object":"chat.completion","model":"test","choices":[{"index":0,"message":{"role":"assistant","content":` + content +
		`},"finish_reason":"` + finish + `"}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`))
}

// A provider that answers HTTP 200 but ends with a refusal stop reason must be
// retried on the next profile in the chain, for both Anthropic ("refusal") and
// OpenAI-compatible ("content_filter") wire formats and both call paths. The
// refused attempt stays recorded and does not change the profile's breaker.
func TestRefusalStopFailsOverOnHTTP200(t *testing.T) {
	formats := []struct {
		format      string
		refusalStop string
		okFinish    string
	}{
		{"anthropic", "refusal", "end_turn"},
		{"openai", "content_filter", "stop"},
	}
	for _, tc := range formats {
		for _, api := range []string{"stream", "complete"} {
			t.Run(tc.format+"/"+api, func(t *testing.T) {
				refuse := func(w http.ResponseWriter, _ *http.Request) {
					if tc.format == "anthropic" {
						if api == "stream" {
							anthropicRefusalSSE(w, tc.refusalStop)
						} else {
							anthropicJSONReply(w, "", tc.refusalStop)
						}
						return
					}
					if api == "stream" {
						openAIRefusalSSE(w, tc.refusalStop, "")
					} else {
						openAIJSONReply(w, "", tc.refusalStop)
					}
				}
				answer := func(w http.ResponseWriter, _ *http.Request) {
					if tc.format == "anthropic" {
						if api == "stream" {
							anthropicTextSSE(w, "backup-answer")
						} else {
							anthropicJSONReply(w, "backup-answer", "end_turn")
						}
						return
					}
					if api == "stream" {
						openAIRefusalSSE(w, "stop", "backup-answer")
					} else {
						openAIJSONReply(w, "backup-answer", "stop")
					}
				}
				primary, hitsPrimary := refusalHTTPProvider(t, tc.format, "primary", refuse)
				backup, hitsBackup := refusalHTTPProvider(t, tc.format, "backup", answer)

				reg := NewRegistry(nil, nil)
				// One earlier transient failure is on record. A refusal is health
				// neutral: it must neither add a failure nor clear the old one.
				reg.Trip(1, "earlier transient failure", false)

				p := New([]*Member{
					member(1, "primary", 10, primary),
					member(2, "backup", 5, backup),
				}, reg)
				ctx, sink := refusalCtx()
				req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}

				var (
					gotText   string
					gotStop   string
					gotUsage  llm.Usage
					streamErr error
				)
				if api == "stream" {
					gotText, streamErr = drain(p.Stream(ctx, req))
				} else {
					var msg llm.Message
					msg, gotStop, gotUsage, streamErr = p.Complete(ctx, req)
					gotText = msg.Text()
				}
				if streamErr != nil {
					t.Fatalf("%s %s: err = %v, want failover to backup", tc.format, api, streamErr)
				}
				if gotText != "backup-answer" {
					t.Fatalf("text = %q, want %q", gotText, "backup-answer")
				}
				if api == "complete" && gotStop != "end_turn" {
					t.Fatalf("Complete stop reason = %q, want end_turn", gotStop)
				}
				if hitsPrimary.Load() != 1 || hitsBackup.Load() != 1 {
					t.Fatalf("HTTP hits: primary=%d backup=%d, want 1/1", hitsPrimary.Load(), hitsBackup.Load())
				}

				stops, usages := sink.snapshot()
				if len(stops) != 2 || stops[0] != tc.refusalStop || stops[1] != "end_turn" {
					t.Fatalf("recorded stop reasons = %v, want [%s end_turn]", stops, tc.refusalStop)
				}
				if len(usages) != 2 {
					t.Fatalf("recorded usage rows = %d, want one per attempt", len(usages))
				}
				if api == "complete" {
					var want llm.Usage
					for _, u := range usages {
						want.Add(u)
					}
					if gotUsage.InputTokens != want.InputTokens || gotUsage.OutputTokens != want.OutputTokens {
						t.Fatalf("Complete usage = %+v, want sum of both attempts %+v", gotUsage, want)
					}
				}

				st := reg.Get(1)
				if st.Fails != 1 || st.Trips != 0 || st.Open() {
					t.Fatalf("refused profile state = %+v, want the earlier single failure untouched", st)
				}
			})
		}
	}
}

// A single-member chain, or a chain whose last member also refuses, surfaces
// the refusal unchanged and leaves breaker health alone.
func TestRefusalStopSurfacedWhenNoFallback(t *testing.T) {
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}
	refusalEvents := [][]llm.StreamEvent{{{Type: llm.SEMessageDelta, StopReason: "refusal"}}}

	t.Run("single member", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		reg.Trip(1, "earlier transient failure", false)
		a := &fakeProv{name: "a", events: refusalEvents}
		p := New([]*Member{member(1, "a", RankActive, a)}, reg)

		text, err := drain(p.Stream(context.Background(), req))
		if err != nil || text != "" {
			t.Fatalf("Stream = %q, %v, want empty refusal with no error", text, err)
		}
		msg, sr, _, err := p.Complete(context.Background(), req)
		if err != nil || msg.Text() != "" || sr != "refusal" {
			t.Fatalf("Complete = %q, %q, %v, want empty refusal with no error", msg.Text(), sr, err)
		}
		if a.calls != 2 {
			t.Fatalf("provider calls = %d, want 2", a.calls)
		}
		if st := reg.Get(1); st.Fails != 1 || st.Trips != 0 || st.Open() {
			t.Fatalf("state = %+v, want the earlier single failure untouched", st)
		}
	})

	t.Run("every member refuses", func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		a := &fakeProv{name: "a", events: refusalEvents}
		b := &fakeProv{name: "b", events: refusalEvents}
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

		text, err := drain(p.Stream(context.Background(), req))
		if err != nil || text != "" {
			t.Fatalf("Stream = %q, %v, want empty refusal with no error", text, err)
		}
		msg, sr, _, err := p.Complete(context.Background(), req)
		if err != nil || msg.Text() != "" || sr != "refusal" {
			t.Fatalf("Complete = %q, %q, %v, want empty refusal with no error", msg.Text(), sr, err)
		}
		if a.calls != 2 || b.calls != 2 {
			t.Fatalf("provider calls: a=%d b=%d, want 2/2 (both attempted per call)", a.calls, b.calls)
		}
		if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 || st.Open() {
			t.Fatalf("first refused profile state = %+v, want neutral", st)
		}
	})
}

// A refusal after partial output has reached the caller is not retried: the
// pool's hard rule forbids replaying once output was delivered.
func TestRefusalStopAfterOutputIsNotRetried(t *testing.T) {
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}
	reg := NewRegistry(nil, nil)
	reg.Trip(1, "earlier transient failure", false)
	a := &fakeProv{name: "a", events: [][]llm.StreamEvent{{
		{Type: llm.SETextDelta, Text: "partial"},
		{Type: llm.SEMessageDelta, StopReason: "refusal"},
	}}}
	b := okProv("b", "backup")
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	text, err := drain(p.Stream(context.Background(), req))
	if err != nil || text != "partial" {
		t.Fatalf("Stream = %q, %v, want partial / nil", text, err)
	}
	if a.calls != 1 || b.calls != 0 {
		t.Fatalf("calls: a=%d b=%d, want 1/0 (no failover after output)", a.calls, b.calls)
	}
	if st := reg.Get(1); st.Fails != 1 || st.Trips != 0 || st.Open() {
		t.Fatalf("state = %+v, want the earlier single failure untouched", st)
	}
}

// Repeated refusals must never trip the breaker and must not clear an existing
// failure record.
func TestRefusalStopNeverTripsBreaker(t *testing.T) {
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}
	reg := NewRegistry(nil, nil)
	a := &fakeProv{name: "a", events: [][]llm.StreamEvent{{{Type: llm.SEMessageDelta, StopReason: "refusal"}}}}
	b := okProv("b", "ok")
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	for i := range softTripAfter + 2 {
		if got, err := drain(p.Stream(context.Background(), req)); err != nil || got != "ok" {
			t.Fatalf("stream %d = %q, %v, want backup answer", i+1, got, err)
		}
		if msg, _, _, err := p.Complete(context.Background(), req); err != nil || msg.Text() != "ok" {
			t.Fatalf("complete %d = %q, %v, want backup answer", i+1, msg.Text(), err)
		}
	}
	if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 || st.Open() {
		t.Fatalf("state after repeated refusals = %+v, want neutral", st)
	}
}

// An ordinary successful stop reason stays on the primary profile.
func TestNormalStopDoesNotFailOver(t *testing.T) {
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}
	a := &fakeProv{name: "a", events: [][]llm.StreamEvent{{{Type: llm.SETextDelta, Text: "primary"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}}}
	b := okProv("b", "backup")
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))

	if got, err := drain(p.Stream(context.Background(), req)); err != nil || got != "primary" {
		t.Fatalf("Stream = %q, %v, want primary", got, err)
	}
	if msg, _, _, err := p.Complete(context.Background(), req); err != nil || msg.Text() != "primary" {
		t.Fatalf("Complete = %q, %v, want primary", msg.Text(), err)
	}
	if a.calls != 2 || b.calls != 0 {
		t.Fatalf("calls: a=%d b=%d, want 2/0", a.calls, b.calls)
	}
}
