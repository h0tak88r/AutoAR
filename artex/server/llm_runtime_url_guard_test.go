package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// fakeModelServer answers every request with one non-streaming chat completion
// and counts the requests it received.
func fakeModelServer(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","object":"chat.completion","model":"probe-model","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	t.Cleanup(fake.Close)
	return fake, &hits
}

// publicLookup resolves every name to one public address (modelLookupIP seam).
func publicLookup(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

func runtimeGuardServer(t *testing.T) (*Manager, *Server) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return m, New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
}

func completeOnce(p llm.Provider) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _, _, err := p.Complete(ctx, llm.CompletionRequest{
		System:   []string{"probe"},
		Messages: []llm.Message{llm.UserText("ping")},
	})
	return err
}

func saveProfileRequest(s *Server, profile map[string]any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(profile)
	rec := httptest.NewRecorder()
	s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
	return rec
}

// A profile whose base_url the connection test refuses (here a loopback
// address not listed in ARTEX_LLM_PRIVATE_ENDPOINTS) is refused when saved, and
// one stored by an earlier release is never contacted at run time: neither the
// per-profile provider nor the global one sends it a request or the stored key.
func TestLLMRuntimeRefusesGuardedBaseURL(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	m, s := runtimeGuardServer(t)
	fake, hits := fakeModelServer(t)
	base := fake.URL + "/v1"
	name := fmt.Sprintf("t-runtime-guard-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE name LIKE $1`, name+"%") })

	if rec := saveProfileRequest(s, map[string]any{"name": name + "-save", "format": "openai", "model": "probe-model", "base_url": base, "api_key": "synthetic-probe-key", "streaming": false}); rec.Code != http.StatusBadRequest {
		t.Errorf("saving a loopback base_url: HTTP %d %s, want 400", rec.Code, rec.Body.String())
	}
	if rec := saveProfileRequest(s, map[string]any{"name": name + "-proxy", "format": "openai", "model": "probe-model", "proxy": "http://" + fake.Listener.Addr().String(), "api_key": "synthetic-probe-key", "streaming": false}); rec.Code != http.StatusBadRequest {
		t.Errorf("saving a loopback proxy: HTTP %d %s, want 400", rec.Code, rec.Body.String())
	}

	// A profile stored before the save check existed.
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: name + "-stored", Format: "openai", Model: "probe-model", BaseURL: base, APIKey: "synthetic-probe-key"})
	if err != nil {
		t.Fatal(err)
	}
	if prov, _, ok := s.providerForProfile(id); ok {
		if err := completeOnce(prov); err == nil {
			t.Error("a completion through the stored loopback profile succeeded")
		}
	}
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		t.Fatal("stored profile does not load")
	}
	if err := s.applyLLM(cfg); err == nil {
		s.cfgMu.Lock()
		direct := s.llmDirect
		s.cfgMu.Unlock()
		if err := completeOnce(direct); err == nil {
			t.Error("a completion through the global provider succeeded")
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the loopback model server received %d requests carrying the stored key, want 0", n)
	}
}

// Local model servers the guard allows keep working, at save and at run time:
// an exact host:port listed in ARTEX_LLM_PRIVATE_ENDPOINTS, for an OpenAI
// compatible server (vLLM) and an Ollama profile, and the built-in Ollama
// default when the base URL is left empty.
func TestLLMRuntimeKeepsAllowedLocalServers(t *testing.T) {
	m, s := runtimeGuardServer(t)
	fake, hits := fakeModelServer(t)
	t.Setenv(LLMPrivateEndpointsEnv, fake.Listener.Addr().String())
	name := fmt.Sprintf("t-runtime-local-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE name LIKE $1`, name+"%") })

	check := func(t *testing.T, profile map[string]any, want int64) {
		t.Helper()
		before := hits.Load()
		rec := saveProfileRequest(s, profile)
		if rec.Code != http.StatusOK {
			t.Fatalf("save: HTTP %d %s, want 200", rec.Code, rec.Body.String())
		}
		var saved struct{ ID int64 }
		if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil || saved.ID == 0 {
			t.Fatalf("save answer %q: %v", rec.Body.String(), err)
		}
		prov, _, ok := s.providerForProfile(saved.ID)
		if !ok {
			t.Fatal("no provider for the saved profile")
		}
		if err := completeOnce(prov); err != nil {
			t.Fatalf("completion: %v", err)
		}
		if got := hits.Load() - before; got != want {
			t.Fatalf("model server received %d requests, want %d", got, want)
		}
	}
	t.Run("vllm", func(t *testing.T) {
		check(t, map[string]any{"name": name + "-vllm", "format": "openai", "model": "probe-model", "base_url": fake.URL + "/v1", "api_key": "synthetic-vllm-key", "streaming": false}, 1)
	})
	t.Run("ollama", func(t *testing.T) {
		check(t, map[string]any{"name": name + "-ollama", "format": "ollama", "model": "probe-model", "base_url": fake.URL, "streaming": false}, 1)
	})
	t.Run("ollama default", func(t *testing.T) {
		u := strings.TrimPrefix(strings.TrimSuffix(agent.DefaultOllamaBaseURL, "/v1"), "http://")
		ln, err := net.Listen("tcp", u)
		if err != nil {
			t.Skipf("the default Ollama address %s is in use: %v", u, err)
		}
		def := httptest.NewUnstartedServer(fake.Config.Handler)
		def.Listener.Close()
		def.Listener = ln
		def.Start()
		t.Cleanup(def.Close)
		t.Setenv(LLMPrivateEndpointsEnv, "")
		check(t, map[string]any{"name": name + "-ollama-default", "format": "ollama", "model": "probe-model", "streaming": false}, 1)
	})
}

// The escalation profile goes through the same guard: on a private endpoint that is not
// allowed it gets no request, and the worker's normal profile answers.
func TestLLMRuntimeRefusesGuardedEscalationProfile(t *testing.T) {
	l := newStallLab(t, nil)
	l.s.allowLoopbackModels = false
	t.Setenv(LLMPrivateEndpointsEnv, l.normal.host)
	l.ended(t, "exhausted", 2)
	l.want(t, "guarded escalation profile", 1, 0)
	l.wantTraces(t, [2]int64{l.normal.id, l.esc.id}, [2]int64{l.esc.id, l.normal.id})
	t.Setenv(LLMPrivateEndpointsEnv, l.normal.host+","+l.esc.host)
	l.s.invalidateProfileAgents()
	l.s.llmHealth.Reset(l.esc.id)
	l.want(t, "allowed escalation profile", 0, 1)
}
