package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
)

// An OpenAI-compatible gateway (OpenRouter, LiteLLM, vLLM) reports a failure
// after the 200 as an error frame in the stream.
func TestOpenAIInStreamError(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"after partial text": "data: {\"choices\":[{\"delta\":{\"content\":\"I will now\"}}]}\n\n" +
			"data: {\"error\":{\"message\":\"upstream overloaded\",\"code\":502}}\n\ndata: [DONE]\n\n",
		"before any text":             "data: {\"error\":{\"message\":\"upstream overloaded\",\"code\":502}}\n\n",
		"last line without a newline": "data: {\"error\":{\"message\":\"upstream overloaded\",\"code\":502}}",
		"last line after data line without separator": "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n" +
			"data: {\"error\":{\"message\":\"upstream overloaded\",\"code\":502}}",
		"last line after data line without separator with LF": "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n" +
			"data: {\"error\":{\"message\":\"upstream overloaded\",\"code\":502}}\n",
		"last line after data line without separator with CRLF": "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\r\n" +
			"data: {\"error\":{\"message\":\"upstream overloaded\",\"code\":502}}\r\n",
		"last line after data line without separator before blank line": "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n" +
			"data: {\"error\":{\"message\":\"upstream overloaded\",\"code\":502}}\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			p, err := Config{Format: llm.FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "m", Stream: true,
				Retry: RetryConfig{EmptyAttempts: -1, ConnectAttempts: -1}}.NewProvider()
			if err != nil {
				t.Fatal(err)
			}
			var text, stop string
			var streamErr error
			for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}) {
				if err != nil {
					streamErr = err
					break
				}
				if ev.Type == llm.SETextDelta {
					text += ev.Text
				}
				if ev.Type == llm.SEMessageDelta {
					stop = ev.StopReason
				}
			}
			if streamErr == nil {
				t.Fatalf("provider error swallowed: text=%q stop=%q err=nil", text, stop)
			}
			if msg := streamErr.Error(); !strings.Contains(msg, "upstream overloaded") || llmpolicy.HTTPStatus(msg) != 502 {
				t.Fatalf("error lost its message or status: %v", streamErr)
			}
		})
	}
}

func TestOpenAIStreamErrorIgnoresOrdinaryFrames(t *testing.T) {
	t.Parallel()
	for _, frame := range []string{
		"data: [DONE]\n",
		`data: {"choices":[{"delta":{"content":"{\"error\":1}"}}]}` + "\n",
		`data: {"choices":[],"error":null}` + "\n",
		`data: {"choices":[],"error":{ }}` + "\n",
	} {
		if payload := strings.TrimPrefix(frame, "data: "); !strings.Contains(payload, "[DONE]") && !json.Valid([]byte(payload)) {
			t.Fatalf("invalid fixture %q", frame)
		}
		if err := openAIStreamError([]byte(frame)); err != nil {
			t.Errorf("%q: %v", frame, err)
		}
	}
	if err := openAIStreamError([]byte(`data: {"error":"boom"}` + "\n")); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("string error = %v", err)
	}
}
