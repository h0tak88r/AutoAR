package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestOpenAIDefaultModel(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "sk-x")
	t.Setenv("ARTEX_LLM_MODEL", "")
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("OPENAI_BASE_URL", "")

	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv() returned ok=false with OPENAI_API_KEY set")
	}
	if c.Format != llm.FormatOpenAI || c.Model != DefaultOpenAIModel {
		t.Fatalf("FromEnv format=%v model=%q, want openai / %q", c.Format, c.Model, DefaultOpenAIModel)
	}
	if c.ReasoningEffort != DefaultOpenAIReasoningEffort || c.MaxTokensField != llm.MaxTokensFieldCompletion {
		t.Fatalf("FromEnv reasoning_effort=%q max_tokens_field=%q, want none / max_completion_tokens", c.ReasoningEffort, c.MaxTokensField)
	}

	fc := ConfigFrom("openai", "", "", "sk-x", "")
	if fc.Model != DefaultOpenAIModel || fc.ReasoningEffort != DefaultOpenAIReasoningEffort || fc.MaxTokensField != llm.MaxTokensFieldCompletion {
		t.Fatalf("ConfigFrom defaults model=%q reasoning_effort=%q max_tokens_field=%q", fc.Model, fc.ReasoningEffort, fc.MaxTokensField)
	}
}

func TestOpenAIDefaultsStayOffCustomBaseURL(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "openai")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "sk-x")
	t.Setenv("ARTEX_LLM_MODEL", "")
	t.Setenv("ARTEX_LLM_BASE_URL", "https://gateway.example/v1")
	t.Setenv("OPENAI_BASE_URL", "")

	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv() returned ok=false")
	}
	if c.Model != "gpt-4o" || c.ReasoningEffort != "" || c.MaxTokensField != "" {
		t.Fatalf("custom gateway FromEnv model=%q reasoning_effort=%q max_tokens_field=%q, want old fallback", c.Model, c.ReasoningEffort, c.MaxTokensField)
	}

	// OPENAI_BASE_URL is the other way a custom endpoint reaches the SDK.
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("OPENAI_BASE_URL", "https://gateway.example/v1")
	c, ok = FromEnv()
	if !ok || c.Model != "gpt-4o" || c.ReasoningEffort != "" || c.MaxTokensField != "" {
		t.Fatalf("OPENAI_BASE_URL custom gateway: ok=%v model=%q reasoning_effort=%q max_tokens_field=%q", ok, c.Model, c.ReasoningEffort, c.MaxTokensField)
	}

	fc := ConfigFrom("openai", "", "https://gateway.example/v1", "sk-x", "")
	if fc.Model != "gpt-4o" || fc.ReasoningEffort != "" || fc.MaxTokensField != "" {
		t.Fatalf("custom gateway ConfigFrom model=%q reasoning_effort=%q max_tokens_field=%q", fc.Model, fc.ReasoningEffort, fc.MaxTokensField)
	}

	// An explicit model choice gets the parameters that model needs, even on
	// a gateway; an explicit effort is never replaced.
	explicit := ConfigFrom("openai", DefaultOpenAIModel, "https://gateway.example/v1", "sk-x", "")
	if explicit.ReasoningEffort != DefaultOpenAIReasoningEffort || explicit.MaxTokensField != llm.MaxTokensFieldCompletion {
		t.Fatalf("explicit %s defaults reasoning_effort=%q max_tokens_field=%q", DefaultOpenAIModel, explicit.ReasoningEffort, explicit.MaxTokensField)
	}
	explicit.ReasoningEffort = "low"
	ApplyOpenAIDefaults(&explicit)
	if explicit.ReasoningEffort != "low" {
		t.Fatalf("ApplyOpenAIDefaults replaced explicit reasoning_effort with %q", explicit.ReasoningEffort)
	}

	other := ConfigFrom("openai", "gpt-4o", "", "sk-x", "")
	if other.ReasoningEffort != "" || other.MaxTokensField != "" {
		t.Fatalf("explicit other model got defaults reasoning_effort=%q max_tokens_field=%q", other.ReasoningEffort, other.MaxTokensField)
	}
}

// TestOpenAIReasoningEffortNoneWirePayload pins the request body for the
// default Chat Completions model: reasoning_effort "none" and
// max_completion_tokens on the wire, and no reasoning_content injected into a
// replayed tool-call turn (#1192). Passing "none" through Norma's
// ReasoningEffort would turn on thinking mode and add that field.
func TestOpenAIReasoningEffortNoneWirePayload(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Errorf("request body is not JSON: %v\n%s", err, raw)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", DefaultOpenAIModel, srv.URL+"/v1", "sk-x", "")
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	assistant := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		llm.TextBlock("running"),
		{Type: llm.BlockToolUse, ID: "call_1", Name: "Bash", Input: json.RawMessage(`{"command":"true"}`)},
	}}
	toolResult := llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText("call_1", "ok", false)}}
	_, _, _, err = p.Complete(context.Background(), llm.CompletionRequest{
		MaxTokens: 4096,
		Messages:  []llm.Message{llm.UserText("go"), assistant, toolResult},
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if got["reasoning_effort"] != "none" {
		t.Fatalf("wire reasoning_effort=%v, want none", got["reasoning_effort"])
	}
	if got["max_completion_tokens"] != float64(4096) {
		t.Fatalf("wire max_completion_tokens=%v, want 4096", got["max_completion_tokens"])
	}
	if _, ok := got["max_tokens"]; ok {
		t.Fatalf("wire carried legacy max_tokens next to max_completion_tokens")
	}
	if _, ok := got["thinking"]; ok {
		t.Fatalf("wire carried a thinking field: %v", got["thinking"])
	}
	msgs, _ := got["messages"].([]any)
	foundToolCall := false
	for _, raw := range msgs {
		m, _ := raw.(map[string]any)
		if m["role"] != "assistant" {
			continue
		}
		if _, ok := m["tool_calls"]; ok {
			foundToolCall = true
		}
		if _, ok := m["reasoning_content"]; ok {
			t.Fatalf("replayed tool-call assistant message carries reasoning_content: %v", m)
		}
	}
	if !foundToolCall {
		t.Fatalf("test request did not replay the tool-call turn: %v", got["messages"])
	}
}
