package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func readOpenAIContentResponse(t *testing.T, req *http.Request, resp *http.Response) string {
	t.Helper()
	tr := openAIContentCompatTransport{base: openAIContentRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return resp, nil
	})}
	gotResp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if gotResp == nil || gotResp.Body == nil {
		t.Fatal("RoundTrip returned no body")
	}
	defer gotResp.Body.Close()
	body, err := io.ReadAll(gotResp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return string(body)
}

func openAIContentTestRequest(t *testing.T, accept string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://provider.test/v1/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	return req
}

func TestOpenAIContentCompatNonStreamingIgnoresSSEResponseType(t *testing.T) {
	t.Parallel()
	const body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":[{\"type\":\"text\",\"text\":\"hello\"}]}}]}\n\n"
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	req := openAIContentTestRequest(t, "application/json")
	got := readOpenAIContentResponse(t, req, resp)
	if got != body {
		t.Fatalf("non-streaming response was rewritten: got %q want %q", got, body)
	}
}

func TestOpenAIContentCompatNonOKStatusIsNotNormalized(t *testing.T) {
	t.Parallel()
	const body = `{"choices":[{"index":0,"message":{"content":[{"type":"text","text":"hello"}]}}]}`
	resp := &http.Response{
		StatusCode: http.StatusCreated,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
	req := openAIContentTestRequest(t, "application/json")
	got := readOpenAIContentResponse(t, req, resp)
	if got != body {
		t.Fatalf("non-200 response was rewritten: got %q want %q", got, body)
	}
}

func TestOpenAIContentCompatMalformedChunksStayUnchanged(t *testing.T) {
	t.Parallel()
	bodies := []string{
		`{"choices":[{"index":0,"message":{"content":[{"type":"text","text":42}]}}]}`,
		`{"choices":[{"index":0,"message":{"content":[{"type":5,"text":"hi"}]}}]}`,
		`{"choices":[{"index":0,"message":{"content":[42]}}]}`,
	}
	for _, body := range bodies {
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}
		req := openAIContentTestRequest(t, "application/json")
		if got := readOpenAIContentResponse(t, req, resp); got != body {
			t.Fatalf("malformed chunk response was rewritten: got %q want %q", got, body)
		}
	}
}

func TestOpenAIContentCompatSSELimits(t *testing.T) {
	t.Parallel()
	t.Run("line limit", func(t *testing.T) {
		body := newOpenAIContentSSEBody(io.NopCloser(strings.NewReader("data: " + strings.Repeat("x", 40) + "\n\n")))
		body.maxLineBytes = 32
		if _, err := io.ReadAll(body); err == nil || !strings.Contains(err.Error(), "SSE line exceeds 32") {
			t.Fatalf("line overflow error = %v", err)
		}
	})
	t.Run("event limit", func(t *testing.T) {
		line := "data: " + strings.Repeat("x", 20) + "\n"
		body := newOpenAIContentSSEBody(io.NopCloser(strings.NewReader(line + line + "\n")))
		body.maxLineBytes = 64
		body.maxEventBytes = 40
		if _, err := io.ReadAll(body); err == nil || !strings.Contains(err.Error(), "SSE event exceeds 40") {
			t.Fatalf("event overflow error = %v", err)
		}
	})
	t.Run("comments pass through without event buffering", func(t *testing.T) {
		input := strings.Repeat(": keep\n", 8) + "data: [DONE]\n\n"
		body := newOpenAIContentSSEBody(io.NopCloser(strings.NewReader(input)))
		body.maxLineBytes = 16
		body.maxEventBytes = 16
		got, err := io.ReadAll(body)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(got) != input {
			t.Fatalf("comments changed: got %q want %q", got, input)
		}
	})
	t.Run("incomplete final line is discarded", func(t *testing.T) {
		raw := `data: {"choices":[{"index":0,"delta":{"content":[{"type":"text","text":"x"}]}}]}`
		body := newOpenAIContentSSEBody(io.NopCloser(strings.NewReader(raw)))
		got, err := io.ReadAll(body)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("incomplete final line emitted: %q", got)
		}
	})
}

func TestOpenAIContentCompatSplitSSEDataLines(t *testing.T) {
	t.Parallel()
	const body = "event: message\n" +
		"data: {\"choices\":[{\"index\":0,\"delta\":\n" +
		"data: {\"content\":[{\"type\":\"text\",\"text\":\"hello\"}]},\"finish_reason\":\"stop\"}]}\n" +
		"\n" +
		"data: [DONE]\n\n"
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
	req := openAIContentTestRequest(t, "text/event-stream")
	got := readOpenAIContentResponse(t, req, resp)
	if !strings.Contains(got, "event: message\n") || !strings.HasSuffix(got, "data: [DONE]\n\n") {
		t.Fatalf("event framing changed unexpectedly: %q", got)
	}
	var dataLines []string
	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(line, "data: {") {
			dataLines = append(dataLines, strings.TrimPrefix(line, "data: "))
		}
	}
	if len(dataLines) != 1 {
		t.Fatalf("got %d data lines, want one normalized data line: %q", len(dataLines), got)
	}
	var parsed struct {
		Choices []struct {
			Delta struct {
				Content string `json:"content"`
			} `json:"delta"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal([]byte(dataLines[0]), &parsed); err != nil {
		t.Fatalf("normalized data line is invalid JSON: %v (%q)", err, dataLines[0])
	}
	if len(parsed.Choices) != 1 || parsed.Choices[0].Delta.Content != "hello" || parsed.Choices[0].FinishReason != "stop" {
		t.Fatalf("unexpected normalized delta: %+v (%q)", parsed, dataLines[0])
	}
}
