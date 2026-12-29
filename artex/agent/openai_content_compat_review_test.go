package agent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// Even when a gateway labels an SSE response as JSON, a requested stream must
// stay streaming: the first text delta has to arrive before the server closes
// the body.
func TestOpenAIContentCompatStreamJSONContentType(t *testing.T) {
	t.Parallel()
	firstSeen := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		flusher, _ := w.(http.Flusher)
		write := func(s string) {
			_, _ = io.WriteString(w, s)
			if flusher != nil {
				flusher.Flush()
			}
		}
		write("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":[{\"type\":\"text\",\"text\":\"hel\"}]}}]}\n\n")
		select {
		case <-firstSeen:
		case <-r.Context().Done():
			return
		}
		write("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo\"}}]}\n\n")
		write("data: [DONE]\n\n")
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "mistral-large-latest", srv.URL+"/v1", "synthetic-key", "")
	cfg.Stream = true
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var text strings.Builder
	sawFirst := false
	for ev, err := range p.Stream(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("go")}}) {
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			text.WriteString(ev.Text)
			if !sawFirst && ev.Text == "hel" {
				sawFirst = true
				close(firstSeen)
			}
		}
	}
	if got, want := text.String(), "hello"; got != want {
		t.Fatalf("streamed text=%q, want %q", got, want)
	}
}

type openAIContentErrorBody struct{}

func (openAIContentErrorBody) Read([]byte) (int, error) { return 0, errors.New("read boom") }
func (openAIContentErrorBody) Close() error             { return nil }

type openAIContentRoundTripFunc func(*http.Request) (*http.Response, error)

func (f openAIContentRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// A body read error must stay on the response body side of RoundTrip, so Norma
// does not mistake it for a connection failure and re-send the completion POST.
func TestOpenAIContentCompatReadErrorStaysOnBody(t *testing.T) {
	t.Parallel()
	req, err := http.NewRequest(http.MethodPost, "http://provider.test/v1/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json")
	tr := openAIContentCompatTransport{base: openAIContentRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       openAIContentErrorBody{},
		}, nil
	})}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip returned body read error: %v", err)
	}
	if resp == nil || resp.Body == nil {
		t.Fatal("RoundTrip returned no response body")
	}
	if _, err := io.ReadAll(resp.Body); err == nil || !strings.Contains(err.Error(), "read boom") {
		t.Fatalf("body read error = %v, want read boom", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestOpenAIContentJSONBodyLimit(t *testing.T) {
	t.Parallel()
	raw := `{"choices":[]}`
	over := &openAIContentJSONBody{rc: io.NopCloser(strings.NewReader(raw)), limit: 8}
	if _, err := io.ReadAll(over); err == nil || !strings.Contains(err.Error(), "exceeds 8") {
		t.Fatalf("oversized body error = %v, want exceeds 8", err)
	}
	atLimit := &openAIContentJSONBody{rc: io.NopCloser(strings.NewReader(raw)), limit: int64(len(raw))}
	got, err := io.ReadAll(atLimit)
	if err != nil {
		t.Fatalf("body at limit: %v", err)
	}
	if string(got) != raw {
		t.Fatalf("body at limit = %q, want %q", got, raw)
	}
}
