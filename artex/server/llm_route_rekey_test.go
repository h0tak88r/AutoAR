package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// A blank api_key on a profile save keeps the stored key. For every format,
// that key may only stay with the provider, base URL and proxy it was saved
// for: a changed route without a new key is refused and leaves the profile
// unchanged. Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestProfileRouteChangeNeedsKeyForEveryFormat(t *testing.T) {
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
	t.Cleanup(cancel)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.allowLoopbackModels = true // the routes below are loopback addresses (test-only guard seam)

	const oldKey = "synthetic-old-key"
	const header = "X-Example-Route: synthetic-route"
	for _, format := range []string{"openai", "openai-responses", "anthropic", "bedrock-gateway", "ollama"} {
		t.Run(format, func(t *testing.T) {
			name := fmt.Sprintf("t-rekey-%s-%d", format, time.Now().UnixNano())
			oldBase, newBase := "http://127.0.0.1:40121/old", "http://127.0.0.1:40122/new"
			oldProxy, newProxy := "http://127.0.0.1:40131", "http://127.0.0.1:40132"
			saved := &db.LLMProfile{Name: name, Format: format, Model: "test.model", BaseURL: oldBase, Proxy: oldProxy, APIKey: oldKey}
			if format == "bedrock-gateway" {
				saved.CustomHeaders = header
			}
			id, err := m.pg.SaveProfile(saved)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
			post := func(base, proxy, key string) int {
				t.Helper()
				body, _ := json.Marshal(map[string]any{"id": id, "name": name, "format": format, "model": "test.model", "base_url": base, "proxy": proxy, "api_key": key, "streaming": false})
				rec := httptest.NewRecorder()
				s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body)))
				return rec.Code
			}
			unchanged := func(what string) {
				t.Helper()
				p, err := m.pg.ProfileByID(id)
				if err != nil || p == nil || p.BaseURL != oldBase || p.Proxy != oldProxy || p.APIKey != oldKey {
					t.Fatalf("%s: refused save changed the stored profile (err %v)", what, err)
				}
				if format == "bedrock-gateway" && p.CustomHeaders != header {
					t.Fatalf("%s: refused save dropped the gateway headers", what)
				}
			}

			if code := post(newBase, oldProxy, ""); code != http.StatusBadRequest {
				t.Fatalf("base URL change without a key: HTTP %d, want 400", code)
			}
			unchanged("base URL change")
			if code := post(oldBase, newProxy, ""); code != http.StatusBadRequest {
				t.Fatalf("proxy change without a key: HTTP %d, want 400", code)
			}
			unchanged("proxy change")
			if code := post(oldBase, "", ""); code != http.StatusBadRequest {
				t.Fatalf("proxy removal without a key: HTTP %d, want 400", code)
			}
			unchanged("proxy removal")
			// The list returns the proxy masked; echoing the mask is the same route.
			if code := post(oldBase+"/", notify.MaskedPrefix+"0131", ""); code != http.StatusOK {
				t.Fatalf("same route with the masked proxy: HTTP %d, want 200", code)
			}
			unchanged("same route")

			if code := post(newBase, newProxy, "synthetic-new-key"); code != http.StatusOK {
				t.Fatalf("route change with a new key: HTTP %d, want 200", code)
			}
			p, err := m.pg.ProfileByID(id)
			if err != nil || p == nil || p.BaseURL != newBase || p.Proxy != newProxy || p.APIKey != "synthetic-new-key" || p.CustomHeaders != "" {
				t.Fatalf("route change with a new key was not stored as sent, or kept old headers (err %v)", err)
			}
		})
	}
}

func legacyRouteSave(t *testing.T, s *Server, provider, base, proxy, key string, want int) {
	t.Helper()
	form := map[string]string{"provider": provider, "model": "probe-model", "base_url": base, "proxy": proxy}
	if key != "" {
		form["api_key"] = key
	}
	body, err := json.Marshal(form)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.setLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm", bytes.NewReader(body)))
	if rec.Code != want {
		t.Fatalf("legacy %s save: HTTP %d, want %d", provider, rec.Code, want)
	}
}

func TestLegacyLLMRouteRequiresExplicitKey(t *testing.T) {
	m, s := runtimeGuardServer(t)
	s.allowLoopbackModels = true
	original, originalHits := fakeModelServer(t)
	var auth atomic.Value
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		auth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"c","object":"chat.completion","model":"probe-model","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`)
	}))
	t.Cleanup(other.Close)
	base := original.URL + "/v1"
	// A short key has no hint. The named profile can also be inactive.
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "default", Format: "openai", Model: "old", BaseURL: base, APIKey: "abc"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	legacyRouteSave(t, s, "ollama", base, "", "", http.StatusBadRequest)
	legacyRouteSave(t, s, "ollama", other.URL, "", "  ", http.StatusBadRequest)
	stored, err := m.pg.ProfileByID(id)
	if err != nil || stored == nil || stored.IsDefault || stored.Format != "openai" || stored.BaseURL != base || stored.APIKey != "abc" {
		t.Fatalf("refused edit changed the inactive default profile: %v", err)
	}
	// Retesting by ID still reaches the original profile exclusively.
	test := func() {
		t.Helper()
		if resp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{"profile_id": id}); resp["ok"] != true {
			t.Fatal("saved profile test failed")
		}
	}
	test()
	if originalHits.Load() != 1 || hits.Load() != 0 {
		t.Fatal("rejected edit redirected the saved profile test")
	}
	legacyRouteSave(t, s, "ollama", base, "", "synthetic-rotated", http.StatusOK)
	legacyRouteSave(t, s, "ollama", base+"/chat/completions", "", "", http.StatusOK)
	legacyRouteSave(t, s, "ollama", other.URL, "", "", http.StatusBadRequest)
	legacyRouteSave(t, s, "ollama", base, other.URL, "", http.StatusBadRequest)
	active, ok := s.currentLLMConfig()
	if !ok || active.BaseURL != base || active.Proxy != "" || active.APIKey != "synthetic-rotated" {
		t.Fatal("refused edit changed the live configuration or a same-route save lost its key")
	}
	test()
	if originalHits.Load() != 2 || hits.Load() != 0 {
		t.Fatal("saved Ollama test followed a refused route edit")
	}
	legacyRouteSave(t, s, "ollama", other.URL, "", "synthetic-new", http.StatusOK)
	test()
	if hits.Load() != 1 || auth.Load() != "Bearer synthetic-new" {
		t.Fatal("the new endpoint must receive only the explicitly supplied replacement")
	}
}

func TestLegacyLLMRejectsConcurrentRouteChange(t *testing.T) {
	m, s := runtimeGuardServer(t)
	const original = "https://first.example/v1"
	const updated = "https://second.example/v1"
	p := db.LLMProfile{Name: "default", Format: "ollama", Model: "old", BaseURL: original}
	id, err := m.pg.SaveProfile(&p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	// URL validation runs between the initial profile read and SaveProfile.
	// Use the lookup stub to commit another edit at exactly that point.
	s.modelLookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		p.ID, p.BaseURL, p.APIKey = id, updated, "synthetic-new"
		if _, err := m.pg.SaveProfile(&p); err != nil {
			t.Fatal(err)
		}
		return publicLookup(ctx, host)
	}
	legacyRouteSave(t, s, "ollama", original, "", "", http.StatusBadRequest)
	got, err := m.pg.ProfileByID(id)
	if err != nil || got == nil || got.IsDefault || got.BaseURL != updated || got.APIKey != "synthetic-new" {
		t.Fatalf("stale legacy save replaced or activated the concurrent edit: %v", err)
	}
}

func TestLegacyLLMKeylessRouteChanges(t *testing.T) {
	m, s := runtimeGuardServer(t)
	s.allowLoopbackModels = true
	first, _ := fakeModelServer(t)
	second, hits := fakeModelServer(t)
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "default", Format: "ollama", Model: "old", BaseURL: first.URL})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	legacyRouteSave(t, s, "ollama", second.URL, "", "", http.StatusOK)
	active, ok := s.currentLLMConfig()
	if !ok || active.BaseURL != second.URL+"/v1" || active.APIKey != "" {
		t.Fatal("keyless Ollama edit failed")
	}
	resp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{"profile_id": id})
	if resp["ok"] != true || hits.Load() != 1 {
		t.Fatal("keyless profile test did not reach the new endpoint")
	}
}

// The legacy single-provider endpoint (POST /api/llm) rewrites the "default"
// profile. A Bedrock gateway header saved for one egress proxy must not follow
// a proxy change. Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestLegacyLLMEndpointProxyChangeClearsGatewayHeaders(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	const header = "X-Example-Route: synthetic-route"
	base := "http://127.0.0.1:40141/bedrock"
	oldProxy, newProxy := "http://127.0.0.1:40151", "http://127.0.0.1:40152"
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "default", Format: "bedrock-gateway", Model: "test.model",
		BaseURL: base, Proxy: oldProxy, APIKey: "synthetic-old-token", CustomHeaders: header,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.allowLoopbackModels = true // the routes below are loopback addresses (test-only guard seam)
	post := func(proxy, token string) int {
		t.Helper()
		body, _ := json.Marshal(map[string]string{
			"provider": "bedrock-gateway", "model": "test.model", "base_url": base, "proxy": proxy, "api_key": token,
		})
		rec := httptest.NewRecorder()
		s.setLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm", bytes.NewReader(body)))
		return rec.Code
	}
	// Same route: token rotation keeps the gateway headers.
	if code := post(oldProxy, "synthetic-rotated-token"); code != http.StatusOK {
		t.Fatalf("same-route rotation: HTTP %d", code)
	}
	if p, err := m.pg.ProfileByID(id); err != nil || p.CustomHeaders != header {
		t.Fatalf("same-route rotation lost the gateway headers: %v", err)
	}
	// A new proxy without a token is refused: the stored token stays with its route.
	if code := post(newProxy, ""); code != http.StatusBadRequest {
		t.Fatalf("proxy change without a token: HTTP %d, want 400", code)
	}
	// A new proxy with a token is saved, and the old route's headers are cleared.
	if code := post(newProxy, "synthetic-new-token"); code != http.StatusOK {
		t.Fatalf("proxy change with a token: HTTP %d", code)
	}
	p, err := m.pg.ProfileByID(id)
	if err != nil || p.Proxy != newProxy || p.APIKey != "synthetic-new-token" || p.CustomHeaders != "" {
		t.Fatalf("proxy change kept the old route's gateway headers or was not stored: %v", err)
	}
}
