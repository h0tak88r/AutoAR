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

func TestOpenAIResponsesExtraBodyOnWire(t *testing.T) {
	t.Parallel()
	wire := make(chan []byte, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/responses" {
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		wire <- body
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"OK"}]}]}`))
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai-responses", "gpt-5.6-sol", srv.URL+"/v1", "synthetic-key", "")
	cfg.Stream = false
	cfg.ExtraBody = `{"access_programs":{"cyber":"daybreak_blue"}}`
	cfg.HTTPTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		var body map[string]json.RawMessage
		if err := json.Unmarshal([]byte(requestBodySnapshot(req)), &body); err != nil {
			t.Errorf("custom transport received invalid request body: %v", err)
		}
		if _, ok := body["access_programs"]; !ok {
			t.Error("custom transport did not receive extra Responses arguments")
		}
		return http.DefaultTransport.RoundTrip(req)
	})
	provider, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = provider.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Model          string            `json:"model"`
		Store          *bool             `json:"store"`
		AccessPrograms map[string]string `json:"access_programs"`
	}
	if err := json.Unmarshal(<-wire, &got); err != nil {
		t.Fatal(err)
	}
	if got.Model != "gpt-5.6-sol" || got.AccessPrograms["cyber"] != "daybreak_blue" || got.Store == nil || *got.Store {
		t.Fatalf("Responses request fields changed or extra arguments missing: %+v", got)
	}
}

func TestOpenAIResponsesExtraBodyRejectsCoreFields(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{`{"model":"other"}`, `{"input":"other"}`, `{"store":true}`, `{"prompt_cache_key":"other"}`, `[]`} {
		if _, err := ParseExtraBody(raw); err == nil {
			t.Errorf("ParseExtraBody(%q) accepted a replacement or non-object", raw)
		}
		cfg := ConfigFrom("openai-responses", "gpt-5.6-sol", "", "synthetic-key", "")
		cfg.ExtraBody = raw
		if _, err := cfg.NewProvider(); err == nil {
			t.Errorf("NewProvider accepted extra arguments %q", raw)
		}
	}
}

// TestConfigFromOpenAIResponses locks the openai-responses format wiring:
// ConfigFrom resolves the Responses format, strips a full /responses endpoint
// back to the API base, and Provider() round-trips the short name. NewProvider
// must build a working provider for it.
func TestConfigFromOpenAIResponses(t *testing.T) {
	t.Parallel()
	c := ConfigFrom("openai-responses", "gpt-5", "https://gw.example/v1/responses", "sk-x", "")
	if c.Format != llm.FormatOpenAIResponses {
		t.Fatalf("format=%v, want FormatOpenAIResponses", c.Format)
	}
	if c.BaseURL != "https://gw.example/v1" {
		t.Fatalf("base_url=%q, want the /responses suffix stripped", c.BaseURL)
	}
	if c.Provider() != "openai-responses" {
		t.Fatalf("Provider()=%q", c.Provider())
	}
	if !c.Stream { // default streaming preserved
		t.Fatal("Stream should default true")
	}
	if _, err := c.NewProvider(); err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
}

// TestOpenAIResponsesDefaultModel: with no model set, the openai-responses
// format defaults to a model OpenAI still serves. gpt-5 shuts down on
// 2026-12-11 (OpenAI deprecations page); its listed replacement is gpt-6.2-sol.
// An explicitly chosen model is kept as is.
func TestOpenAIResponsesDefaultModel(t *testing.T) {
	const want = "gpt-6.2-sol"
	if c := ConfigFrom("openai-responses", "", "", "sk-x", ""); c.Model != want {
		t.Fatalf("ConfigFrom default model=%q, want %q", c.Model, want)
	}
	if c := ConfigFrom("openai-responses", " gpt-5 ", "", "sk-x", ""); c.Model != "gpt-5" {
		t.Fatalf("ConfigFrom explicit model=%q, want gpt-5 kept", c.Model)
	}

	t.Setenv("ARTEX_LLM_PROVIDER", "openai-responses")
	t.Setenv("OPENAI_API_KEY", "sk-oai")
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	t.Setenv("ARTEX_LLM_MODEL", "")
	c, ok := FromEnv()
	if !ok || c.Model != want {
		t.Fatalf("FromEnv default model=%q ok=%v, want %q", c.Model, ok, want)
	}
	t.Setenv("ARTEX_LLM_MODEL", "gpt-5")
	if c, ok := FromEnv(); !ok || c.Model != "gpt-5" {
		t.Fatalf("FromEnv explicit model=%q ok=%v, want gpt-5 kept", c.Model, ok)
	}
}
