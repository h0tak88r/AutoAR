package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpolicy"
)

func TestAffinityInputCompatibility(t *testing.T) {
	t.Parallel()
	ptr := func(s string) *string { return &s }
	stored := &db.LLMProfile{SessionHeaderKey: "X-Old", Options: llmpolicy.Options{SessionHeaderMode: "custom", SessionRecoveryMode: "off", PromptCacheKeyMode: "off"}}
	cases := []struct {
		name                       string
		in                         affinityInput
		saved                      *db.LLMProfile
		key, mode, recovery, cache string
	}{
		{"new defaults", affinityInput{}, nil, "", "off", "off", "off"},
		{"new cache off only", affinityInput{CacheKeyMode: ptr("off")}, nil, "", "off", "off", "off"},
		{"new cache auto only", affinityInput{CacheKeyMode: ptr("auto")}, nil, "", "off", "off", "auto"},
		{"new custom only", affinityInput{Header: ptr("X-Custom")}, nil, "X-Custom", "custom", "off", "off"},
		{"existing cache off only", affinityInput{CacheKeyMode: ptr("off")}, stored, "X-Old", "custom", "off", "off"},
		{"omitted preserves", affinityInput{}, stored, "X-Old", "custom", "off", "off"},
		{"legacy clear", affinityInput{Header: ptr("")}, stored, "", "off", "off", "off"},
		{"legacy custom", affinityInput{Header: ptr(" X-New ")}, stored, "X-New", "custom", "off", "off"},
		{"explicit auto", affinityInput{Header: ptr(""), HeaderMode: ptr("auto")}, stored, "", "auto", "off", "off"},
		{"independent modes", affinityInput{RecoveryMode: ptr("auto"), CacheKeyMode: ptr("session")}, stored, "X-Old", "custom", "auto", "session"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, o, err := resolveAffinityInput(tc.in, tc.saved)
			if err != nil || key != tc.key || o.SessionHeaderMode != tc.mode || o.SessionRecoveryMode != tc.recovery || o.PromptCacheKeyMode != tc.cache {
				t.Fatalf("key=%q options=%+v err=%v", key, o, err)
			}
		})
	}
	if _, _, err := resolveAffinityInput(affinityInput{HeaderMode: ptr("custom")}, nil); err == nil {
		t.Fatal("empty custom header accepted")
	}
}

func legacyAffinityServer(t *testing.T, mode string) (*Server, int64) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if _, err := m.pg.Exec("DELETE FROM llm_profiles WHERE name='default'"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), func(s *Server) { s.modelLookupIP = publicLookup })
	p := &db.LLMProfile{Name: "default", Format: "openai", Model: "test", BaseURL: "https://tokenhub.tencentmaas.com/v1", APIKey: "test-key", MaxTokens: 24576, MaxTokensField: "max_completion_tokens",
		Options: llmpolicy.Options{SessionHeaderMode: mode, SessionRecoveryMode: "off", PromptCacheKeyMode: "off"}}
	if mode == llmpolicy.Custom {
		p.SessionHeaderKey = "X-Private-Session"
		p.PromptCacheKeyMode = llmpolicy.Session
	}
	id, err := m.pg.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", id) })
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("load active profile")
	}
	if err := s.applyLLM(cfg); err != nil {
		t.Fatal(err)
	}
	return s, id
}

func legacyAffinitySave(t *testing.T, s *Server, format string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{"provider": format, "model": "updated-model", "base_url": "https://tokenhub.tencentmaas.com/v1", "api_key": "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.setLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm", bytes.NewReader(body)))
	return rec
}

func TestLegacyLLMSaveAppliesPersistedAffinity(t *testing.T) {
	for _, mode := range []string{llmpolicy.Off, llmpolicy.Custom} {
		t.Run(mode, func(t *testing.T) {
			s, id := legacyAffinityServer(t, mode)
			before, ok := s.loadProfileConfig(id)
			if !ok {
				t.Fatal("load original profile")
			}
			rec := legacyAffinitySave(t, s, "openai")
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
			}
			stored, ok := s.loadProfileConfig(id)
			if !ok {
				t.Fatal("load saved profile")
			}
			s.cfgMu.Lock()
			live := s.llmCfg
			s.cfgMu.Unlock()
			if stored.Options != before.Options || stored.SessionHeaderKey != before.SessionHeaderKey {
				t.Fatalf("saved overrides changed: before=%+v after=%+v", before.Options, stored.Options)
			}
			if live.Options != stored.Options || live.SessionHeaderKey != stored.SessionHeaderKey || live.Model != "updated-model" {
				t.Fatalf("runtime differs from saved profile: live=%+v stored=%+v", live.Options, stored.Options)
			}
			if stored.MaxTokens != before.MaxTokens || live.MaxTokens != before.MaxTokens || stored.MaxTokensField != before.MaxTokensField || live.MaxTokensField != before.MaxTokensField {
				t.Fatal("legacy update changed the configured output-token limit")
			}
			actual, err := live.CachePolicy()
			if err != nil {
				t.Fatal(err)
			}
			expected, err := before.CachePolicy()
			if err != nil {
				t.Fatal(err)
			}
			if actual != expected {
				t.Fatalf("policy changed: before=%+v after=%+v", expected, actual)
			}
		})
	}
}

func TestProfileAffinityAPICompatibility(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields map[string]any
		want   llmpolicy.Options
		key    string
		status int
	}{
		{"omitted preserves", nil, llmpolicy.Options{SessionHeaderMode: "custom", SessionRecoveryMode: "off", PromptCacheKeyMode: "session"}, "X-Private-Session", 200},
		{"legacy clear", map[string]any{"session_header_key": ""}, llmpolicy.Options{SessionHeaderMode: "off", SessionRecoveryMode: "off", PromptCacheKeyMode: "session"}, "", 200},
		{"explicit auto", map[string]any{"session_header_key": "", "session_header_mode": "auto", "session_recovery_mode": "auto", "prompt_cache_key_mode": "auto"}, llmpolicy.Options{SessionHeaderMode: "auto", SessionRecoveryMode: "auto", PromptCacheKeyMode: "auto"}, "", 200},
		{"explicit off", map[string]any{"session_header_mode": "off", "session_recovery_mode": "off", "prompt_cache_key_mode": "off"}, llmpolicy.Options{SessionHeaderMode: "off", SessionRecoveryMode: "off", PromptCacheKeyMode: "off"}, "X-Private-Session", 200},
		{"invalid header", map[string]any{"session_header_key": "Authorization"}, llmpolicy.Options{}, "", 400},
		{"incompatible protocol", map[string]any{"format": "anthropic"}, llmpolicy.Options{}, "", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, id := legacyAffinityServer(t, llmpolicy.Custom)
			before, ok := s.loadProfileConfig(id)
			if !ok {
				t.Fatal("load original profile")
			}
			body := map[string]any{"id": id, "name": "default", "format": "openai", "model": "test", "base_url": "https://tokenhub.tencentmaas.com/v1", "max_tokens": 24576, "max_tokens_field": "max_completion_tokens"}
			for k, v := range tc.fields {
				body[k] = v
			}
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(raw)))
			if rec.Code != tc.status {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
			}
			saved, ok := s.loadProfileConfig(id)
			if !ok {
				t.Fatal("load saved profile")
			}
			if tc.status != 200 {
				if saved != before {
					t.Fatal("rejected request changed the profile")
				}
				return
			}
			if saved.Options != tc.want || saved.SessionHeaderKey != tc.key || saved.APIKey != before.APIKey || saved.MaxTokens != before.MaxTokens || saved.MaxTokensField != before.MaxTokensField {
				t.Fatalf("saved settings differ: options=%+v header=%q cap=%d", saved.Options, saved.SessionHeaderKey, saved.MaxTokens)
			}
			s.cfgMu.Lock()
			live := s.llmCfg
			s.cfgMu.Unlock()
			if live.Options != saved.Options || live.SessionHeaderKey != saved.SessionHeaderKey || live.MaxTokens != saved.MaxTokens {
				t.Fatal("runtime differs from saved profile")
			}
		})
	}
}

func TestLegacyLLMProtocolChangeValidatesPersistedAffinity(t *testing.T) {
	for _, mode := range []string{llmpolicy.Custom, llmpolicy.Off} {
		t.Run(mode, func(t *testing.T) {
			s, id := legacyAffinityServer(t, mode)
			before, ok := s.loadProfileConfig(id)
			if !ok {
				t.Fatal("load original profile")
			}
			rec := legacyAffinitySave(t, s, "anthropic")
			saved, ok := s.loadProfileConfig(id)
			if !ok {
				t.Fatal("load saved profile")
			}
			if mode == llmpolicy.Custom { // explicit session key is incompatible with Messages
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("accepted incompatible profile: status=%d body=%s", rec.Code, rec.Body)
				}
				if saved.Format != before.Format || saved.Model != before.Model || saved.Options != before.Options {
					t.Fatalf("rejected request changed persisted profile: format=%s model=%s options=%+v", saved.Format, saved.Model, saved.Options)
				}
				s.cfgMu.Lock()
				live := s.llmCfg
				s.cfgMu.Unlock()
				if live.Format != before.Format || live.Model != before.Model || live.Options != before.Options {
					t.Fatal("rejected request changed runtime")
				}
			} else {
				if rec.Code != http.StatusOK || string(saved.Format) != "anthropic" {
					t.Fatalf("compatible protocol change failed: status=%d body=%s", rec.Code, rec.Body)
				}
			}
			if _, err := saved.NewProvider(); err != nil {
				t.Fatalf("profile unusable after protocol change: %v", err)
			}
		})
	}
}

func TestProfileAffinityReadFailureStatus(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{"missing", http.StatusNotFound},
		{"database unavailable", http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, id := legacyAffinityServer(t, llmpolicy.Off)
			// The fixture cleanup uses this handle too: remove its row before
			// closing the DB, so the failure case cannot leak a default profile.
			if _, err := s.m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", id); err != nil {
				t.Fatal(err)
			}
			if tc.status == http.StatusInternalServerError {
				if err := s.m.pg.Close(); err != nil {
					t.Fatal(err)
				}
			}
			body, err := json.Marshal(map[string]any{"id": id, "name": "default", "format": "openai", "model": "test"})
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
			if rec.Code != tc.status {
				t.Fatalf("status=%d, want=%d: %s", rec.Code, tc.status, rec.Body)
			}
		})
	}
}

func TestEnvAffinityDefaultsOff(t *testing.T) {
	skipWithoutDSN(t)
	t.Setenv("ARTEX_LLM_PROVIDER", "openai")
	t.Setenv("ARTEX_LLM_MODEL", "env-affinity-test")
	t.Setenv("ARTEX_LLM_BASE_URL", "https://tokenhub.tencentmaas.com/v1")
	t.Setenv("ARTEX_LLM_PROXY", "")
	t.Setenv("OPENAI_API_KEY", "test-key")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), func(s *Server) { s.modelLookupIP = publicLookup })
	s.cfgMu.Lock()
	cfg, on := s.llmCfg, s.llmOn
	s.cfgMu.Unlock()
	if !on || cfg.Model != "env-affinity-test" {
		t.Fatalf("environment config not applied: on=%t model=%q", on, cfg.Model)
	}
	policy, err := cfg.CachePolicy()
	if err != nil {
		t.Fatal(err)
	}
	if policy.SessionHeader != "" || policy.PromptCacheKey || policy.RecoverSession {
		t.Fatalf("environment config silently enabled affinity: %+v", policy)
	}
}
