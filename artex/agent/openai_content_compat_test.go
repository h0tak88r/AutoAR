package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestOpenAIContentCompatTransportNonStreaming(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"resp-1","choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"thinking","thinking":[{"type":"text","text":"hidden"}],"closed":true},{"type":"text","text":"hel"},{"type":"text","text":"lo"}],"reasoning_content":"kept"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":4}}`))
	}))
	defer srv.Close()

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"stream":false}`))
	if err != nil {
		t.Fatal(err)
	}
	tr := openAIContentCompatTransport{base: http.DefaultTransport}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Choices []struct {
			Message struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("rewritten body is invalid JSON: %v (%s)", err, body)
	}
	if len(got.Choices) != 1 || got.Choices[0].Message.Content != "hello" || got.Choices[0].Message.ReasoningContent != "kept" || got.Choices[0].FinishReason != "stop" {
		t.Fatalf("unexpected rewritten response: %+v (%s)", got, body)
	}
	if resp.ContentLength != -1 || resp.Header.Get("Content-Length") != "" {
		t.Fatalf("stale length after rewrite: ContentLength=%d header=%q", resp.ContentLength, resp.Header.Get("Content-Length"))
	}
}

func TestOpenAIContentCompatCompleteAndConnection(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path = %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"resp-2","choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"thinking","thinking":[{"type":"text","text":"plan"}]},{"type":"text","text":"OK"}]},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`))
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "mistral-large-latest", srv.URL+"/v1", "synthetic-key", "")
	cfg.Stream = false
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	msg, stop, _, err := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if msg.Text() != "OK" || stop != "end_turn" {
		t.Fatalf("Complete text=%q stop=%q, want OK/end_turn", msg.Text(), stop)
	}
	_, reply, err := TestConnection(context.Background(), cfg)
	if err != nil {
		t.Fatalf("TestConnection: %v", err)
	}
	if strings.TrimSpace(reply) != "OK" {
		t.Fatalf("TestConnection reply=%q, want OK", reply)
	}
}

func TestOpenAIContentCompatStream(t *testing.T) {
	firstSeen := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path = %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, _ := w.(http.Flusher)
		write := func(s string) {
			_, _ = io.WriteString(w, s)
			if flusher != nil {
				flusher.Flush()
			}
		}
		thinking := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":[{\"type\":\"thinking\",\"thinking\":[{\"type\":\"text\",\"text\":\"plan\"}]}]},\"finish_reason\":null}]}\n\n"
		// Split this frame across two writes to exercise line buffering.
		write(thinking[:17])
		time.Sleep(2 * time.Millisecond)
		write(thinking[17:])
		write("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":[{\"type\":\"thinking\",\"thinking\":[{\"type\":\"text\",\"text\":\"more\"}]},{\"type\":\"text\",\"text\":\"I\"}]},\"finish_reason\":null}]}\n\n")
		select {
		case <-firstSeen:
		case <-r.Context().Done():
			return
		case <-time.After(3 * time.Second):
			t.Error("first text delta was not streamed before the server finished")
			return
		}
		write("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"'ll analyze the situation.\"},\"finish_reason\":null}]}\n\n")
		write("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":[{\"type\":\"thinking\",\"thinking\":[{\"type\":\"text\",\"text\":\"calling tool\"}]}],\"tool_calls\":[{\"index\":0,\"id\":\"call-1\",\"type\":\"function\",\"function\":{\"name\":\"list_goals\",\"arguments\":\"{}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n")
		write("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":21}}\n\n")
		write("data: [DONE]\n\n")
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "mistral-large-latest", srv.URL+"/v1", "synthetic-key", "")
	cfg.Stream = true
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var text strings.Builder
	var toolName string
	var stopReason string
	var usage llm.Usage
	sawStart := false
	for ev, err := range p.Stream(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("go")}}) {
		if err != nil {
			t.Fatalf("Stream: %v", err)
		}
		switch ev.Type {
		case llm.SETextDelta:
			text.WriteString(ev.Text)
			if !sawStart && ev.Text == "I" {
				sawStart = true
				close(firstSeen)
			}
		case llm.SEToolUseStart:
			toolName = ev.ToolName
		case llm.SEMessageDelta:
			stopReason = ev.StopReason
			usage = ev.Usage
		}
	}
	if got, want := text.String(), "I'll analyze the situation."; got != want {
		t.Fatalf("streamed text=%q, want %q", got, want)
	}
	if toolName != "list_goals" || stopReason != "tool_use" || usage.InputTokens != 30 || usage.OutputTokens != 21 {
		t.Fatalf("tool=%q stop=%q usage=%+v, want list_goals/tool_use/30+21", toolName, stopReason, usage)
	}
}

func TestOpenAIContentCompatPlainStringAndMalformedLinesThrough(t *testing.T) {
	t.Parallel()
	plainJSON := `{"choices":[{"message":{"role":"assistant","content":"plain text"}}]}`
	sse := "event: message\n: keep\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"plain\"}}]}\n\ndata: not-json\n\ndata: [DONE]\n\n"
	cases := []struct {
		name        string
		contentType string
		body        string
		want        string
	}{
		{name: "plain_json", contentType: "application/json", body: plainJSON, want: plainJSON},
		{name: "plain_sse_and_malformed", contentType: "text/event-stream", body: sse, want: sse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			req, err := http.NewRequest(http.MethodPost, srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			tr := openAIContentCompatTransport{base: http.DefaultTransport}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("body changed: got %q want %q", got, tc.want)
			}
		})
	}
}
