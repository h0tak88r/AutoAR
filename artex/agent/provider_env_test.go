package agent

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// ARTEX_LLM_PROVIDER is matched regardless of case and surrounding spaces. A
// miss used to fall through to anthropic: "Ollama" then sent ANTHROPIC_API_KEY
// to the Ollama base URL.
func TestFromEnvProviderIsCaseInsensitive(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
	t.Setenv("OPENAI_API_KEY", "sk-oai")
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("ARTEX_LLM_MODEL", "")
	for _, tc := range []struct {
		env  string
		want llm.Format
		key  string
	}{
		{"Ollama", FormatOllama, ""},
		{" OLLAMA ", FormatOllama, ""},
		{"OpenAI", llm.FormatOpenAI, "sk-oai"},
		{"OpenAI-Responses", llm.FormatOpenAIResponses, "sk-oai"},
		{"Anthropic", llm.FormatAnthropic, "sk-ant-secret"},
	} {
		t.Setenv("ARTEX_LLM_PROVIDER", tc.env)
		c, ok := FromEnv()
		if !ok {
			t.Fatalf("%q: FromEnv returned ok=false", tc.env)
		}
		if c.Format != tc.want || c.APIKey != tc.key {
			t.Fatalf("%q: format=%v key=%q, want format=%v key=%q", tc.env, c.Format, c.APIKey, tc.want, tc.key)
		}
	}
}

// FromEnv and ConfigFrom normalize an Ollama base URL the same way. A pasted
// full endpoint with a trailing slash was tolerated by the profile path but
// not by the environment path.
func TestFromEnvOllamaBaseURLMatchesProfile(t *testing.T) {
	const pasted = "http://127.0.0.1:11434/v1/chat/completions/"
	t.Setenv("ARTEX_LLM_PROVIDER", "ollama")
	t.Setenv("ARTEX_LLM_BASE_URL", pasted)
	t.Setenv("ARTEX_LLM_MODEL", "")
	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false")
	}
	profile := ConfigFrom("ollama", "", pasted, "", "")
	if profile.BaseURL != "http://127.0.0.1:11434/v1" {
		t.Fatalf("ConfigFrom BaseURL=%q, want http://127.0.0.1:11434/v1", profile.BaseURL)
	}
	if c.BaseURL != profile.BaseURL {
		t.Fatalf("FromEnv BaseURL=%q, ConfigFrom BaseURL=%q", c.BaseURL, profile.BaseURL)
	}
}

// normalizeOllamaBaseURL accepts every shape operators paste for the local
// endpoint: empty, host and port with or without a slash, the /v1 root, and a
// full /chat/completions endpoint with or without a trailing slash.
func TestNormalizeOllamaBaseURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"empty uses default", "", DefaultOllamaBaseURL},
		{"host and port", "http://host:11434", "http://host:11434/v1"},
		{"trailing slash", "http://host:11434/", "http://host:11434/v1"},
		{"v1 base", "http://host:11434/v1", "http://host:11434/v1"},
		{"full endpoint", "http://host:11434/v1/chat/completions", "http://host:11434/v1"},
		{"full endpoint with space and slash", "http://host:11434/v1/chat/completions /", "http://host:11434/v1"},
		{"full endpoint with trailing slash", "http://host:11434/v1/chat/completions/", "http://host:11434/v1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeOllamaBaseURL(tc.raw); got != tc.want {
				t.Fatalf("normalizeOllamaBaseURL(%q)=%q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestBedrockGatewayEnvDoesNotInheritPublicProviderKey(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "bedrock-gateway")
	t.Setenv("ARTEX_LLM_BASE_URL", "https://gateway.example.com/bedrock")
	t.Setenv("ARTEX_LLM_MODEL", "test.model")
	t.Setenv("ANTHROPIC_API_KEY", "unrelated-anthropic-key")
	t.Setenv("ARTEX_LLM_API_KEY", "")
	if _, ok := FromEnv(); ok {
		t.Fatal("gateway inherited an unrelated key")
	}
	t.Setenv("ARTEX_LLM_API_KEY", "synthetic-gateway-token")
	t.Setenv("ARTEX_LLM_CUSTOM_HEADERS", "X-Example-Route: demo")
	c, ok := FromEnv()
	if !ok || c.Format != FormatBedrockGateway || c.APIKey != "synthetic-gateway-token" || c.CustomHeaders != "X-Example-Route: demo" {
		t.Fatal("gateway environment was not resolved")
	}
}
