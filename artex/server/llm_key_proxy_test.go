package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestLLMTestDoesNotSendSavedCredentialsThroughChangedProxy(t *testing.T) {
	t.Parallel()
	endpoint, endpointHits, _ := keyRecorder(t)
	var hits atomic.Int32
	var key, custom atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		key.Store(r.Header.Get("Authorization"))
		custom.Store(r.Header.Get("X-Route-Secret"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	t.Cleanup(proxy.Close)
	// The fake endpoint and proxy listen on loopback (test-only guard seam).
	s := &Server{llmCfg: agent.ConfigFrom("bedrock-gateway", "m", endpoint.URL, "saved-key", ""), allowLoopbackModels: true}
	s.llmCfg.CustomHeaders = "X-Route-Secret: saved-header"
	form := map[string]any{"provider": "bedrock-gateway", "model": "m", "base_url": endpoint.URL, "proxy": proxy.URL, "streaming": false}
	resp := postJSON(t, s.testLLM, "/api/llm/test", form)
	if resp["ok"] != false || hits.Load() != 0 || endpointHits.Load() != 0 {
		t.Fatalf("changed route contacted: %v proxy=%d endpoint=%d", resp, hits.Load(), endpointHits.Load())
	}
	form["api_key"] = "explicit-key"
	postJSON(t, s.testLLM, "/api/llm/test", form)
	if hits.Load() != 1 || key.Load() != "Bearer explicit-key" || custom.Load() != "" {
		t.Fatalf("explicit route: hits=%d key=%v custom=%v", hits.Load(), key.Load(), custom.Load())
	}
	delete(form, "api_key")
	s.llmCfg.Proxy = proxy.URL
	postJSON(t, s.testLLM, "/api/llm/test", form)
	if hits.Load() != 2 || key.Load() != "Bearer saved-key" || custom.Load() != "saved-header" {
		t.Fatalf("saved route: hits=%d key=%v custom=%v", hits.Load(), key.Load(), custom.Load())
	}
}

func TestLLMTestStoredProfileProxyCredentials(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.allowLoopbackModels = true // the fake endpoint and proxy listen on loopback (test-only guard seam)
	s.llmCfg = agent.Config{}
	endpoint, _, _ := keyRecorder(t)
	var hits atomic.Int32
	var header atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		header.Store(r.Header.Get("X-Route-Secret"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	t.Cleanup(proxy.Close)
	pid, err := m.pg.SaveProfile(&db.LLMProfile{Name: "route-test", Format: "bedrock-gateway", Model: "m", BaseURL: endpoint.URL, APIKey: "stored-key", CustomHeaders: "X-Route-Secret: stored-header"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid) })
	form := map[string]any{"profile_id": pid, "proxy": proxy.URL, "streaming": false}
	resp := postJSON(t, s.testLLM, "/api/llm/test", form)
	if resp["ok"] != false || hits.Load() != 0 {
		t.Fatalf("stored key followed changed proxy: %v hits=%d", resp, hits.Load())
	}
	form["api_key"] = "explicit-key"
	postJSON(t, s.testLLM, "/api/llm/test", form)
	if hits.Load() != 1 || header.Load() != "" {
		t.Fatalf("stored header followed changed proxy: hits=%d header=%v", hits.Load(), header.Load())
	}
}

func TestListLLMModelsDoesNotSendSavedKeyThroughChangedProxy(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	endpoint, endpointHits, _ := keyRecorder(t)
	var proxyHits atomic.Int32
	evilProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(evilProxy.Close)

	pid, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:    "models-route-test",
		Format:  "openai",
		Model:   "gpt-4o-mini",
		BaseURL: endpoint.URL,
		APIKey:  "sk-secret-list-models-key",
		Proxy:   "",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid) })

	resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider":   "openai",
		"base_url":   endpoint.URL,
		"proxy":      evilProxy.URL,
		"profile_id": pid,
	})
	if resp["ok"] != false || proxyHits.Load() != 0 || endpointHits.Load() != 0 {
		t.Fatalf("listLLMModels leaked key on changed proxy: %v proxyHits=%d endpointHits=%d", resp, proxyHits.Load(), endpointHits.Load())
	}
}
