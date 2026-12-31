package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestConfigFromProfileAppliesOpenAIDefaults(t *testing.T) {
	t.Setenv("OPENAI_BASE_URL", "")
	t.Run("empty model on public endpoint resolves the default model and its parameters", func(t *testing.T) {
		cfg, ok := configFromProfile(&db.LLMProfile{Format: "openai", APIKey: "sk-x", Streaming: true})
		if !ok {
			t.Fatal("configFromProfile ok=false")
		}
		if cfg.Model != agent.DefaultOpenAIModel || cfg.ReasoningEffort != agent.DefaultOpenAIReasoningEffort || cfg.MaxTokensField != llm.MaxTokensFieldCompletion {
			t.Fatalf("model=%q reasoning_effort=%q max_tokens_field=%q", cfg.Model, cfg.ReasoningEffort, cfg.MaxTokensField)
		}
	})
	t.Run("custom gateway keeps the old empty-model fallback", func(t *testing.T) {
		cfg, ok := configFromProfile(&db.LLMProfile{Format: "openai", BaseURL: "https://gateway.example/v1", APIKey: "sk-x", Streaming: true})
		if !ok {
			t.Fatal("configFromProfile ok=false")
		}
		if cfg.Model != "gpt-4o" || cfg.ReasoningEffort != "" || cfg.MaxTokensField != "" {
			t.Fatalf("model=%q reasoning_effort=%q max_tokens_field=%q", cfg.Model, cfg.ReasoningEffort, cfg.MaxTokensField)
		}
	})
	t.Run("stored gpt-6-luna profile gets unset parameters defaulted", func(t *testing.T) {
		cfg, ok := configFromProfile(&db.LLMProfile{Format: "openai", BaseURL: "https://gateway.example/v1", Model: agent.DefaultOpenAIModel, APIKey: "sk-x", Streaming: true})
		if !ok {
			t.Fatal("configFromProfile ok=false")
		}
		if cfg.ReasoningEffort != agent.DefaultOpenAIReasoningEffort || cfg.MaxTokensField != llm.MaxTokensFieldCompletion {
			t.Fatalf("reasoning_effort=%q max_tokens_field=%q", cfg.ReasoningEffort, cfg.MaxTokensField)
		}
	})
	t.Run("stored explicit values are preserved", func(t *testing.T) {
		cfg, ok := configFromProfile(&db.LLMProfile{Format: "openai", Model: agent.DefaultOpenAIModel, APIKey: "sk-x", ReasoningEffort: "low", MaxTokensField: llm.MaxTokensFieldCompletion, Streaming: true})
		if !ok {
			t.Fatal("configFromProfile ok=false")
		}
		if cfg.ReasoningEffort != "low" || cfg.MaxTokensField != llm.MaxTokensFieldCompletion {
			t.Fatalf("reasoning_effort=%q max_tokens_field=%q", cfg.ReasoningEffort, cfg.MaxTokensField)
		}
	})
}
