package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestLLMModelsRejectsCrossOriginKeyRedirect(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "fixture" {
			t.Error("expected key on initial request")
		}
		http.Redirect(w, r, target.URL+"/models", http.StatusFound)
	}))
	defer origin.Close()
	s := &Server{allowLoopbackModels: true}
	resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{"provider": "anthropic", "base_url": origin.URL, "api_key": "fixture"})
	if resp["ok"] != false || hits.Load() != 0 {
		t.Fatalf("cross-origin target contacted %d times, response %v", hits.Load(), resp)
	}
}

// net/http caches environment proxy settings once per process.
func TestWebSearchProbeEnvironment(t *testing.T) {
	const child = "ARTEX_SEARCH_ENV_CHILD"
	if os.Getenv(child) == "1" {
		for _, backend := range []string{"ddgs", "brave-free", "tavily", "keenable"} {
			s := &Server{m: &Manager{webSearchBackend: backend, braveKey: "fixture", tavilyKey: "fixture", keenableKey: "fixture"}}
			resp := postJSON(t, s.testWebSearch, "/api/settings/web-search/test", map[string]any{"web_search_proxy": ""})
			msg, _ := resp["error"].(string)
			if resp["ok"] != false || !strings.Contains(msg, "environment proxy") {
				t.Errorf("%s: expected implicit proxy refusal, got %v", backend, resp)
			}
		}
		return
	}
	t.Parallel()
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer proxy.Close()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWebSearchProbeEnvironment$")
	// The child must not wait on the parent suite's database advisory lock.
	cmd.Env = append(os.Environ(), child+"=1", "HTTPS_PROXY="+proxy.URL, "https_proxy="+proxy.URL, "NO_PROXY=", "no_proxy=",
		"ARTEX_PG_DSN=postgres://artex@127.0.0.1:1/none?sslmode=disable&connect_timeout=2")
	if out, err := cmd.CombinedOutput(); err != nil || hits.Load() != 0 {
		t.Fatalf("environment proxy hits %d, child error %v: %s", hits.Load(), err, out)
	}
}

func TestWebSearchProbeProfileOrigin(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	previous, err := m.pg.ActiveProfile()
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer proxy.Close()
	p := &db.LLMProfile{Name: "search-origin", Format: "anthropic", APIKey: "fixture", Model: "fixture", Proxy: proxy.URL, BaseURL: "https://other.invalid/anthropic"}
	id, err := m.pg.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
		if previous != nil {
			_ = m.pg.SetActiveProfile(previous.ID)
		}
	}()
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: m.pg, webSearchBackend: deepSeekWebSearchBackend, webSearchProxy: proxy.URL}, allowLoopbackModels: true,
		modelLookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}}
	for _, tc := range []struct {
		base string
		want int32
	}{
		{"https://other.invalid/anthropic", 0},
		{"https://api.deepseek.com/other", 0},
		{"https://api.deepseek.com/anthropic", 1},
	} {
		hits.Store(0)
		p.ID, p.BaseURL = id, tc.base
		if _, err := m.pg.SaveProfile(p); err != nil {
			t.Fatal(err)
		}
		postJSON(t, s.testWebSearch, "/api/settings/web-search/test", map[string]any{"web_search_proxy": "__masked__"})
		if hits.Load() != tc.want {
			t.Errorf("%s: proxy hits %d, want %d", tc.base, hits.Load(), tc.want)
		}
	}
}

func TestWebSearchProbeRoutes(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("HTTP/1.1 403 fixture-detail\r\nContent-Length: 0\r\n\r\n"))
	}))
	defer proxy.Close()
	for _, tc := range []struct {
		name, backend, storedProxy, formProxy, key string
		allowLocal                                 bool
		wantHits                                   int32
	}{
		{"private proxy", "ddgs", "", proxy.URL, "", false, 0},
		{"private saved proxy", "ddgs", proxy.URL, "__masked__", "", false, 0},
		{"saved Brave key", "brave-free", "", proxy.URL, "", true, 0},
		{"saved Tavily key", "tavily", "", proxy.URL, "", true, 0},
		{"saved optional key", "keenable", "", proxy.URL, "", true, 0},
		{"same masked route", "brave-free", proxy.URL, "__masked__", "", true, 1},
		{"explicit key", "brave-free", "", proxy.URL, "new-fixture", true, 1},
		{"keyless backend", "ddgs", "", proxy.URL, "", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			s := &Server{m: &Manager{webSearchBackend: tc.backend, webSearchProxy: tc.storedProxy, braveKey: "fixture", tavilyKey: "fixture", keenableKey: "fixture"}, allowLoopbackModels: tc.allowLocal}
			resp := postJSON(t, s.testWebSearch, "/api/settings/web-search/test", map[string]any{"web_search_backend": tc.backend, "web_search_proxy": tc.formProxy, "brave_search_api_key": tc.key})
			msg, _ := resp["error"].(string)
			if resp["ok"] != false || msg == "" || strings.Contains(msg, "fixture") || strings.Contains(msg, "127.0.0.1") || hits.Load() != tc.wantHits {
				t.Fatalf("unexpected probe result %v, proxy hits %d, want %d", resp, hits.Load(), tc.wantHits)
			}
		})
	}
}
