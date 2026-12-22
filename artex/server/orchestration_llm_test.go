package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

type listedGlobalEngineLLM struct {
	Configured bool   `json:"configured"`
	Format     string `json:"format"`
	Model      string `json:"model"`
}

func llmTestServer(t *testing.T) *Server {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return &Server{m: m}
}

func configureEnvOnlyEngine(t *testing.T, s *Server) {
	t.Helper()
	t.Setenv("ARTEX_LLM_PROVIDER", "openai")
	t.Setenv("ARTEX_LLM_MODEL", "env-only-model")
	t.Setenv("ARTEX_LLM_BASE_URL", "https://user:base-secret@llm.example/v1")
	t.Setenv("ARTEX_LLM_PROXY", "http://user:proxy-secret@proxy.example:8080")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "sk-env-secret")
	cfg, ok := agent.FromEnv()
	if !ok {
		t.Fatal("agent.FromEnv did not resolve the test config")
	}
	s.cfgMu.Lock()
	s.llmCfg = cfg
	s.llmOn = true
	s.cfgMu.Unlock()
}

func TestListLLMProfilesReportsEnvOnlyEngine(t *testing.T) {
	s := llmTestServer(t)
	configureEnvOnlyEngine(t, s)

	tool := s.toolListLLMProfiles()
	for _, want := range []string{
		"profiles can be empty while engine.configured is true when environment settings configure the engine",
		"Task/agent profile pins and the failover pool can differ from the global default",
		"Never includes API keys, base URLs, or other secrets",
	} {
		if !strings.Contains(tool.Description(), want) {
			t.Fatalf("tool description does not contain %q: %q", want, tool.Description())
		}
	}
	result, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("list_llm_profiles: err=%v result=%s", err, result.Flatten())
	}
	text := result.Flatten()
	for _, secret := range []string{"sk-env-secret", "base-secret", "proxy-secret", "llm.example", "proxy.example"} {
		if strings.Contains(text, secret) {
			t.Fatalf("list_llm_profiles leaked %q: %s", secret, text)
		}
	}
	if strings.Contains(text, `"source"`) {
		t.Fatalf("list_llm_profiles reported an inferred engine source: %s", text)
	}
	var got struct {
		Profiles []map[string]any      `json:"profiles"`
		Engine   listedGlobalEngineLLM `json:"engine"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	want := listedGlobalEngineLLM{Configured: true, Format: "openai", Model: "env-only-model"}
	if got.Engine != want {
		t.Fatalf("engine=%+v, want %+v", got.Engine, want)
	}
}

func TestListLLMProfilesReportsUnconfiguredEngine(t *testing.T) {
	s := llmTestServer(t)

	result, err := s.toolListLLMProfiles().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("list_llm_profiles: err=%v result=%s", err, result.Flatten())
	}
	var got struct {
		Engine listedGlobalEngineLLM `json:"engine"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &got); err != nil {
		t.Fatal(err)
	}
	want := listedGlobalEngineLLM{}
	if got.Engine != want {
		t.Fatalf("engine=%+v, want %+v", got.Engine, want)
	}
}

// PG: an existing list_llm_profiles row with the original seeded description is
// upgraded once; operator text is preserved; and ToolResolve serves the new text.
func TestListLLMProfilesDescriptionUpgrade(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() { agent.SetToolResolve(nil) })
	pg := m.pg
	want := s.toolListLLMProfiles().Description()
	if want == "" || want == oldListLLMProfilesDescription {
		t.Fatalf("precondition: code description must differ from old text: %q", want)
	}

	old, err := pg.GetTool("list_llm_profiles")
	if err != nil || old == nil {
		t.Fatal("missing list_llm_profiles", err)
	}
	bindings, _ := json.Marshal(old.Agents)
	t.Cleanup(func() { _ = pg.UpdateTool(old.Key, old.Description, old.Schema, bindings, old.Enabled) })

	snapshot := func() (string, time.Time) {
		var desc string
		var updated time.Time
		if err := pg.QueryRow(`SELECT description, updated_at FROM tools WHERE key='list_llm_profiles'`).Scan(&desc, &updated); err != nil {
			t.Fatal(err)
		}
		return desc, updated
	}

	if err := pg.UpdateTool(old.Key, oldListLLMProfilesDescription, old.Schema, bindings, old.Enabled); err != nil {
		t.Fatal(err)
	}
	s.seedOrchestrationTools()
	desc1, updated1 := snapshot()
	if desc1 != want {
		t.Fatalf("old description not replaced: %q", desc1)
	}
	s.seedOrchestrationTools()
	desc2, updated2 := snapshot()
	if desc2 != desc1 || !updated2.Equal(updated1) {
		t.Fatalf("second run changed row: %q %v -> %q %v", desc1, updated1, desc2, updated2)
	}
	if got := resolvedListLLMProfilesDescription(t, s); got != want {
		t.Fatalf("ToolResolve serves %q, want %q", got, want)
	}

	if err := pg.UpdateTool(old.Key, "operator description", old.Schema, bindings, old.Enabled); err != nil {
		t.Fatal(err)
	}
	s.seedOrchestrationTools()
	if desc, _ := snapshot(); desc != "operator description" {
		t.Fatalf("operator description overwritten: %q", desc)
	}
}

func resolvedListLLMProfilesDescription(t *testing.T, s *Server) string {
	t.Helper()
	tools := agent.ToolResolve()(context.Background(), "auto", s.orchestrationTools())
	for _, tool := range tools {
		if tool.Name() == "list_llm_profiles" {
			return tool.Description()
		}
	}
	t.Fatal("auto lost list_llm_profiles")
	return ""
}
