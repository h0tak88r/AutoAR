package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// DefaultOpenAIModel is the model the plain openai (Chat Completions) format
// uses when no model is set and the request resolves to OpenAI's public API.
// OpenAI dates the old gpt-4o alias for shutdown on 2027-01-14 and lists
// gpt-6-luna as its replacement.
const DefaultOpenAIModel = "gpt-6-luna"

// DefaultOpenAIReasoningEffort is the reasoning effort gpt-6-luna needs on
// /v1/chat/completions: the model otherwise defaults to medium, which that
// endpoint rejects with function tools.
const DefaultOpenAIReasoningEffort = "none"

// openAIUsesOfficialEndpoint reports whether an openai-format request resolves
// to OpenAI's public API rather than an operator-supplied gateway. An empty
// base URL means the SDK default; OPENAI_BASE_URL overrides that default, so
// it is checked too and treated as custom unless it names api.openai.com.
func openAIUsesOfficialEndpoint(baseURL string) bool {
	raw := strings.TrimSpace(baseURL)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("OPENAI_BASE_URL"))
	}
	if raw == "" {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "https") && strings.EqualFold(u.Hostname(), "api.openai.com")
}

// ApplyOpenAIDefaults fills the request parameters the default Chat
// Completions model requires when a config resolves to it and leaves them
// unset: reasoning_effort "none" and the max_completion_tokens output-cap
// key. Explicitly configured values are kept.
func ApplyOpenAIDefaults(c *Config) {
	if c == nil || c.Format != llm.FormatOpenAI || strings.TrimSpace(c.Model) != DefaultOpenAIModel {
		return
	}
	if strings.TrimSpace(c.ReasoningEffort) == "" {
		c.ReasoningEffort = DefaultOpenAIReasoningEffort
	}
	if strings.TrimSpace(c.MaxTokensField) == "" {
		c.MaxTokensField = llm.MaxTokensFieldCompletion
	}
}

// openAIReasoningEffortNoneTransport injects `"reasoning_effort":"none"` into
// a Chat Completions request body. NewProvider withholds "none" from Norma's
// Config.ReasoningEffort: Norma treats every non-empty ReasoningEffort
// (including "none") as thinking mode and then injects reasoning_content
// placeholders into replayed tool-call turns, which OpenAI rejects with 400.
type openAIReasoningEffortNoneTransport struct {
	base http.RoundTripper
}

func (t openAIReasoningEffortNoneTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	merged, err := mergeOpenAIReasoningEffortNone(req)
	if err != nil {
		return nil, err
	}
	return t.base.RoundTrip(merged)
}

func mergeOpenAIReasoningEffortNone(req *http.Request) (*http.Request, error) {
	if req.Method != http.MethodPost || !strings.HasSuffix(strings.TrimRight(req.URL.Path, "/"), "/chat/completions") {
		return req, nil
	}
	if req.Body == nil {
		return nil, errors.New("Chat Completions request has no body")
	}
	raw, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read Chat Completions request: %w", err)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil || body == nil {
		return nil, errors.New("Chat Completions request is not a JSON object")
	}
	if val, ok := body["reasoning_effort"]; ok {
		var current string
		_ = json.Unmarshal(val, &current)
		if !strings.EqualFold(strings.TrimSpace(current), DefaultOpenAIReasoningEffort) {
			return nil, fmt.Errorf("Chat Completions request already sets reasoning_effort %q", current)
		}
	} else {
		body["reasoning_effort"] = json.RawMessage(`"none"`)
	}
	merged, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("encode Chat Completions request: %w", err)
	}
	clone := req.Clone(req.Context())
	clone.Body = io.NopCloser(bytes.NewReader(merged))
	clone.ContentLength = int64(len(merged))
	clone.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(merged)), nil }
	return clone, nil
}
