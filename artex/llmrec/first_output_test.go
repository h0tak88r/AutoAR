package llmrec

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
)

type timingProvider struct {
	completeProvider
	events []llm.StreamEvent
	err    error
}

func (p timingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range p.events {
			if !yield(ev, nil) {
				return
			}
		}
		if p.err != nil {
			yield(llm.StreamEvent{}, p.err)
		}
	}
}

func TestFirstOutputMetering(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	for _, tc := range []struct {
		format     llm.Format
		delta, end string
	}{
		{llm.FormatAnthropic, `{"type":"content_block_delta","delta":{"type":"text_delta","text":"first"}}`, `{"type":"message_stop"}`},
		{llm.FormatOpenAIResponses, `{"type":"response.output_text.delta","delta":"first"}`, `{"type":"response.completed"}`},
	} {
		for _, status := range []string{"error", "ok"} {
			t.Run(string(tc.format)+"/"+status, func(t *testing.T) {
				profile := uuid.NewString()
				defer pg.Exec("DELETE FROM llm_usage WHERE profile_name=$1", profile)
				source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprintf(w, "data: %s\n\n", tc.delta)
					if status == "ok" {
						fmt.Fprintf(w, "data: %s\n\n", tc.end)
					}
				}))
				defer source.Close()
				p, err := llm.NewProvider(llm.Config{Format: tc.format, BaseURL: source.URL, Model: "fixture", APIKey: "fixture", HTTPClient: source.Client()})
				if err != nil {
					t.Fatal(err)
				}
				r := Wrap(p, pg, "fixture", profile, "", "", func() bool { return false }).WithFormat(tc.format)
				for _, err := range r.Stream(t.Context(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}}) {
					if err != nil {
						t.Fatal(err)
					}
				}
				var got string
				var ms *int
				if err := pg.QueryRow("SELECT status,ttft_ms FROM llm_usage WHERE profile_name=$1", profile).Scan(&got, &ms); err != nil {
					t.Fatal(err)
				}
				if got != status || ms == nil {
					t.Fatalf("status %q, measured %t, want %q with first output", got, ms != nil, status)
				}
			})
		}
	}
	t.Run("first output survives later text and failure", func(t *testing.T) {
		profile := uuid.NewString()
		defer pg.Exec("DELETE FROM llm_usage WHERE profile_name=$1", profile)
		p := timingProvider{events: []llm.StreamEvent{
			{Type: llm.SEThinkingDelta, Text: "first"},
			{Type: llm.SETextDelta, Text: "second"},
		}, err: errors.New("stream failed")}
		r := Wrap(p, pg, "fixture", profile, "", "", func() bool { return false })
		var streamErr error
		for ev, err := range r.Stream(t.Context(), llm.CompletionRequest{}) {
			if ev.Type == llm.SEThinkingDelta {
				// Only a lower bound: slow scheduling cannot shorten the gap.
				time.Sleep(20 * time.Millisecond)
			}
			streamErr = err
		}
		var gap *int
		var status string
		if err := pg.QueryRow("SELECT latency_ms-ttft_ms, status FROM llm_usage WHERE profile_name=$1", profile).Scan(&gap, &status); err != nil {
			t.Fatal(err)
		}
		if streamErr != p.err || status != "error" || gap == nil || *gap < 20 {
			t.Fatalf("expected a failed stream with at least 20ms after first output, got status %q, err %v", status, streamErr)
		}
	})
	for _, tc := range []struct {
		name     string
		event    llm.StreamEvent
		measured bool
	}{
		{"atomic", llm.StreamEvent{}, false},
		{"framing", llm.StreamEvent{Type: llm.SEMessageStart}, false},
		{"empty", llm.StreamEvent{Type: llm.SETextDelta}, false},
		{"usage", llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 1}}, false},
		{"text", llm.StreamEvent{Type: llm.SETextDelta, Text: "sample"}, true},
		{"thinking", llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "sample"}, true},
		{"tool", llm.StreamEvent{Type: llm.SEToolUseStart, ToolName: "example"}, true},
		{"input", llm.StreamEvent{Type: llm.SEToolInputJSON, Text: "{}"}, true},
		{"stop early", llm.StreamEvent{Type: llm.SETextDelta, Text: "sample"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := uuid.NewString()
			defer pg.Exec("DELETE FROM llm_usage WHERE profile_name=$1", profile)
			p := timingProvider{events: []llm.StreamEvent{tc.event, {Type: llm.SEMessageStop}}}
			r := Wrap(p, pg, "fixture", profile, "", "", func() bool { return false })
			wantStatus := "ok"
			if tc.name == "atomic" {
				if _, _, _, err := r.Complete(t.Context(), llm.CompletionRequest{}); err != nil {
					t.Fatal(err)
				}
			} else {
				for _, err := range r.Stream(t.Context(), llm.CompletionRequest{}) {
					if err != nil {
						t.Fatal(err)
					}
					if tc.name == "stop early" {
						wantStatus = "error"
						break
					}
				}
			}
			var first *int
			var latency int
			var status string
			if err := pg.QueryRow("SELECT ttft_ms, latency_ms, status FROM llm_usage WHERE profile_name=$1", profile).Scan(&first, &latency, &status); err != nil {
				t.Fatal(err)
			}
			if (first != nil) != tc.measured || first != nil && (*first < 0 || *first > latency) || status != wantStatus {
				t.Fatalf("measured=%t, status=%s, total=%d", first != nil, status, latency)
			}
		})
	}
}
