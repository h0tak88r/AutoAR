package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

func TestConnectionConfirmsProfileTimeout(t *testing.T) {
	t.Parallel()
	endpoint, _, _ := keyRecorder(t)
	s := &Server{allowLoopbackModels: true}
	for _, tc := range []struct{ input, want int }{{600, 600}, {0, 0}, {-1, -1}, {90000, 86400}} {
		resp := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
			"provider": "anthropic", "model": "m", "base_url": endpoint.URL, "api_key": "test",
			"streaming": false, "request_timeout_seconds": tc.input,
		})
		if resp["ok"] != true || resp["request_timeout_seconds"] != float64(tc.want) {
			t.Errorf("test timeout %d: want confirmation of %d, got %v", tc.input, tc.want, resp)
		}
	}
}

func TestConnectionRetestsSavedTimeout(t *testing.T) {
	m, s := runtimeGuardServer(t)
	s.allowLoopbackModels = true
	endpoint, hits, _ := keyRecorder(t)
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "saved timeout", Format: "anthropic", Model: "m", BaseURL: endpoint.URL,
		APIKey: "test", RequestTimeoutSeconds: 90,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", id) })
	body := map[string]any{"profile_id": id, "request_timeout_seconds": 600}
	test := func() map[string]any { return postJSON(t, s.testLLM, "/api/llm/test", body) }
	if r := test(); r["ok"] != true || r["request_timeout_seconds"] != float64(600) {
		t.Fatalf("draft test: %v", r)
	}
	delete(body, "request_timeout_seconds")
	if r := test(); r["ok"] != true || r["request_timeout_seconds"] != float64(90) {
		t.Fatalf("saved test: %v", r)
	}
	s.cfgMu.Lock()
	s.llmCfg = agent.ConfigFrom("anthropic", "m", endpoint.URL, "fixture-active", "")
	s.cfgMu.Unlock()
	if _, err := m.pg.Exec("UPDATE llm_profiles SET api_key=NULL WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	if r := test(); r["ok"] != false || hits.Load() != 2 {
		t.Fatal("a saved profile missing its key must fail without using the active key")
	}
	body["profile_id"] = -1
	if r := test(); r["ok"] != false || hits.Load() != 2 {
		t.Fatal("a missing profile must fail without a request")
	}
}

func TestSavedOllamaRetest(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	m, s := runtimeGuardServer(t)
	var auth atomic.Value
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"c","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`)
	}))
	t.Cleanup(fake.Close)
	failDefaultTransportDials(t)
	s.modelLookupIP = publicLookup
	s.modelDialContext = dialTestServerForHosts(map[string]string{
		"model.example:80": fake.Listener.Addr().String(), "127.0.0.1:11434": fake.Listener.Addr().String(),
	}, failDials(t, "unexpected endpoint"))
	for _, tc := range []struct{ name, url, key, want string }{
		{"gateway", "http://model.example/v1", "fixture", "Bearer fixture"},
		{"default", "http://127.0.0.1:11434/v1", "", "Bearer ollama"},
		{"other port", "http://127.0.0.1:11435/v1", "", ""},
		{"other path", "http://127.0.0.1:11434/custom/v1", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := m.pg.SaveProfile(&db.LLMProfile{Name: tc.name, Format: "ollama", Model: "m", BaseURL: tc.url, APIKey: tc.key})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", id) })
			s.cfgMu.Lock()
			s.llmCfg = agent.ConfigFrom("ollama", "m", tc.url, "fixture-global", "")
			s.cfgMu.Unlock()
			auth.Store("")
			res := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{"profile_id": id})
			if res["ok"] != (tc.want != "") || auth.Load() != tc.want {
				t.Fatalf("unexpected saved-profile result or authorization, ok=%v", res["ok"])
			}
			if tc.name == "default" {
				auth.Store("")
				draft := map[string]any{"profile_id": id, "base_url": tc.url}
				if r := postJSON(t, s.testLLM, "/api/llm/test", draft); r["ok"] != false || auth.Load() != "" {
					t.Fatal("an explicit endpoint must still pass the URL guard")
				}
			}
		})
	}
}

func TestProfileSaveReportsReloadFailure(t *testing.T) {
	isolateTimeoutTestDB(t)
	m, s := runtimeGuardServer(t)
	s.allowLoopbackModels = true
	endpoint, _, _ := keyRecorder(t)
	p := &db.LLMProfile{Name: "reload timeout", Format: "anthropic", Model: "m", BaseURL: endpoint.URL,
		APIKey: "fixture", RequestTimeoutSeconds: -1}
	id, err := m.pg.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", id) })
	active := postJSON(t, s.pgActivateProfile, "/api/llm/profiles/active", map[string]any{"id": id})
	if active["active_profile_reload"] != "applied" {
		t.Fatalf("activation: %v", active)
	}
	if _, err := m.pg.Exec("UPDATE llm_profiles SET api_key=NULL WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	form := map[string]any{"id": id, "name": p.Name, "format": p.Format, "model": p.Model,
		"base_url": endpoint.URL, "request_timeout_seconds": 600}
	r := postJSON(t, s.pgSaveProfile, "/api/llm/profiles", form)
	if r["request_timeout_seconds"] != float64(600) || r["active_profile_reload"] != "failed" {
		t.Fatalf("expected save with failed reload, got %v", r)
	}
	if cfg, ok := s.currentLLMConfig(); !ok || cfg.RequestTimeout != -time.Second {
		t.Fatal("a failed reload must preserve the running configuration")
	}
	if stored, err := m.pg.ProfileByID(id); err != nil || stored == nil || stored.RequestTimeoutSeconds != 600 {
		t.Fatalf("timeout was not saved: %v", err)
	}

	// Another editor repaired the profile and set a different limit before retry.
	p.ID, p.RequestTimeoutSeconds = id, 90
	if _, err := m.pg.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	retry := func() any {
		return postJSON(t, s.pgReloadActiveProfile, "/api/llm/profiles/reload", nil)["active_profile_reload"]
	}
	if got := retry(); got != "applied" {
		t.Fatalf("retry: %v", got)
	}
	if cfg, ok := s.currentLLMConfig(); !ok || cfg.RequestTimeout != 90*time.Second {
		t.Fatal("retry must reload the latest persisted value")
	}
	// An external update does not invalidate this server's warm caches.
	before := s.chatAgentForProfile(id)
	p.RequestTimeoutSeconds = 600
	if _, err := m.pg.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	// Fail the pool settings read after loading the new timeout. Neither
	// the active provider nor the profile caches may publish a partial reload.
	original := s.llmDirect
	if _, err := m.pg.Exec("ALTER TABLE settings RENAME TO hidden_settings"); err != nil {
		t.Fatal(err)
	}
	assertStillInstalled := func(status any) {
		t.Helper()
		cached, cfg, ok := s.providerForProfile(id)
		if status != "failed" || !ok || cached != original || s.llmDirect != original || s.chatAgentForProfile(id) != before ||
			cfg.RequestTimeout != 90*time.Second || s.llmCfg.RequestTimeout != 90*time.Second {
			t.Fatalf("inconsistent failed reload: status=%v cached=%v active=%v", status, cfg.RequestTimeout, s.llmCfg.RequestTimeout)
		}
	}
	assertStillInstalled(retry())
	form["streaming"] = p.Streaming
	form["request_timeout_seconds"] = 120
	saved := postJSON(t, s.pgSaveProfile, "/api/llm/profiles", form)
	if _, err := m.pg.Exec("ALTER TABLE hidden_settings RENAME TO settings"); err != nil {
		t.Fatal(err)
	}
	if saved["request_timeout_seconds"] != float64(120) {
		t.Fatalf("expected a committed edit and failed reload, got %v", saved)
	}
	assertStillInstalled(saved["active_profile_reload"])
	if got := retry(); got != "applied" || s.llmCfg.RequestTimeout != 120*time.Second {
		t.Fatalf("retry with stale provider: %v, runtime timeout %v", got, s.llmCfg.RequestTimeout)
	}
	fresh := s.chatAgentForProfile(id)
	if before == nil || fresh == nil || fresh == before {
		t.Fatal("profile chat still uses the old timeout")
	}
	direct := s.llmDirect
	if got := retry(); got != "applied" || s.llmDirect != direct || s.chatAgentForProfile(id) != fresh {
		t.Fatal("unchanged retry discarded the shared provider or chat")
	}
	p.Proxy = "unsupported://proxy.example"
	if _, err := m.pg.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	if got := retry(); got != "failed" || s.llmDirect != direct || s.chatAgentForProfile(id) != fresh {
		t.Fatal("failed retry displaced the working provider or chat")
	}
	if _, err := m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	if got := retry(); got != "inactive" {
		t.Fatalf("no active profile: %v", got)
	}
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}
	if got := retry(); got != "failed" {
		t.Fatalf("database unavailable: %v", got)
	}
}

func TestProfileEditsKeepInstalledPoolUntilRetry(t *testing.T) {
	isolateTimeoutTestDB(t)
	m, s := runtimeGuardServer(t)
	s.allowLoopbackModels = true
	endpoint, _, _ := keyRecorder(t)
	if err := m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	create := func(name string) int64 {
		t.Helper()
		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name: name, Format: "openai", Model: "fixture", BaseURL: endpoint.URL,
			APIKey: "fixture", Streaming: true, RequestTimeoutSeconds: 90,
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	active, standby := create("primary"), create("standby")
	if err := m.pg.SetActiveProfile(active); err != nil {
		t.Fatal(err)
	}
	if s.reapplyActiveProfile() != "applied" {
		t.Fatal("initial reload failed")
	}
	pool, ok := s.llmProv.(*llmpool.Pool)
	a, b := s.chatAgentForProfile(active), s.chatAgentForProfile(standby)
	if !ok || a == nil || b == nil || len(pool.Members()) != 2 {
		t.Fatal("expected both profiles to be cached")
	}
	if _, err := m.pg.Exec("ALTER TABLE settings RENAME TO hidden_settings"); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []struct {
		id      int64
		name    string
		seconds int
	}{
		{standby, "standby", 600},
		{active, "renamed", 300},
	} {
		saved := postJSON(t, s.pgSaveProfile, "/api/llm/profiles", map[string]any{
			"id": edit.id, "name": edit.name, "format": "openai", "model": "fixture",
			"base_url": endpoint.URL, "request_timeout_seconds": edit.seconds,
		})
		if saved["active_profile_reload"] != "failed" || saved["request_timeout_seconds"] != float64(edit.seconds) {
			t.Fatalf("expected a committed edit with a failed reload, got %v", saved)
		}
		for _, member := range pool.Members() {
			prov, cfg, ok := s.providerForProfile(member.ID)
			if !ok || prov != member.Prov || cfg.RequestTimeout != 90*time.Second {
				t.Errorf("saving %s split the provider cache for %s: timeout %v", edit.name, member.Name, cfg.RequestTimeout)
			}
		}
		if s.llmProv != pool || s.chatAgentForProfile(active) != a || s.chatAgentForProfile(standby) != b {
			t.Errorf("saving %s displaced the installed pool or chat", edit.name)
		}
	}
	if _, err := m.pg.Exec("ALTER TABLE hidden_settings RENAME TO settings"); err != nil {
		t.Fatal(err)
	}
	retry := postJSON(t, s.pgReloadActiveProfile, "/api/llm/profiles/reload", nil)
	if retry["active_profile_reload"] != "applied" || s.llmProf != "renamed" || s.llmCfg.RequestTimeout != 300*time.Second {
		t.Fatal("retry did not install the renamed active profile")
	}
	updated, ok := s.llmProv.(*llmpool.Pool)
	if !ok || len(updated.Members()) != 2 {
		t.Fatal("retry lost the fallback")
	}
	want := [...]time.Duration{300 * time.Second, 600 * time.Second}
	for i, id := range []int64{active, standby} {
		prov, cfg, ok := s.providerForProfile(id)
		member := updated.Members()[i]
		if !ok || member.ID != id || member.Prov != prov || cfg.RequestTimeout != want[i] {
			t.Errorf("retry did not refresh profile %d consistently", id)
		}
	}
	fresh := s.chatAgentForProfile(standby)
	if fresh == nil || fresh == b || s.reapplyActiveProfile() != "applied" || s.chatAgentForProfile(standby) != fresh {
		t.Fatal("expected the standby chat to change only on the first successful retry")
	}
}

func TestProfileReloadKeepsBoundLimiter(t *testing.T) {
	for _, tc := range []struct {
		name, status   string
		pool, excluded bool
	}{
		{"pool disabled", "applied", false, false},
		{"excluded", "applied", true, true},
		{"in pool", "applied", true, false},
		{"no active profile", "inactive", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateTimeoutTestDB(t)
			m, s := runtimeGuardServer(t)
			s.allowLoopbackModels = true
			endpoint, hits := fakeModelServer(t)
			if err := m.SetLLMPoolEnabled(tc.pool); err != nil {
				t.Fatal(err)
			}
			save := func(name string, excluded bool) int64 {
				t.Helper()
				id, err := m.pg.SaveProfile(&db.LLMProfile{
					Name: name, Format: "openai", Model: "probe-model", APIKey: "fixture",
					BaseURL: endpoint.URL + "/v1", RatePerMinute: 1, PoolExclude: excluded,
				})
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			if tc.status == "applied" {
				if err := m.pg.SetActiveProfile(save("active", false)); err != nil {
					t.Fatal(err)
				}
			}
			bound := save("bound", tc.excluded)
			reload := func() {
				t.Helper()
				if got := s.reapplyActiveProfile(); got != tc.status {
					t.Fatalf("reload: %s", got)
				}
			}
			reload()
			before, _, ok := s.providerForProfile(bound)
			if !ok {
				t.Fatal("bound profile unavailable")
			}
			if err := completeOnce(before); err != nil {
				t.Fatal(err)
			}
			reload()
			after, _, ok := s.providerForProfile(bound)
			if !ok {
				t.Fatal("lost bound profile on reload")
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			_, _, _, err := after.Complete(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}})
			if err == nil || hits.Load() != 1 || after != before {
				t.Errorf("unchanged profile reset its limit: requests=%d err=%v", hits.Load(), err)
			}

			if _, err := m.pg.Exec("UPDATE llm_profiles SET request_timeout_seconds=600 WHERE id=$1", bound); err != nil {
				t.Fatal(err)
			}
			reload()
			if fresh, cfg, ok := s.providerForProfile(bound); !ok || fresh == before || cfg.RequestTimeout != 600*time.Second {
				t.Fatal("bound profile kept a stale timeout")
			}
			if _, err := m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", bound); err != nil {
				t.Fatal(err)
			}
			reload()
			if _, _, ok := s.providerForProfile(bound); ok {
				t.Fatal("deleted profile remained available")
			}
		})
	}
}

func TestProfileReloadSkipsBrokenFallback(t *testing.T) {
	isolateTimeoutTestDB(t)
	m, s := runtimeGuardServer(t)
	s.allowLoopbackModels = true
	endpoint, _, _ := keyRecorder(t)
	if err := m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	save := func(name, proxy string) int64 {
		t.Helper()
		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name: name, Format: "openai", Model: name, BaseURL: endpoint.URL,
			APIKey: "fixture", Proxy: proxy, RequestTimeoutSeconds: 90,
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	active := save("primary", "")
	if err := m.pg.SetActiveProfile(active); err != nil {
		t.Fatal(err)
	}
	if s.reapplyActiveProfile() != "applied" || s.llmCfg.RequestTimeout != 90*time.Second {
		t.Fatal("initial profile not loaded")
	}
	save("broken", "unsupported://proxy.example")
	update := func(seconds int) {
		t.Helper()
		r := postJSON(t, s.pgSaveProfile, "/api/llm/profiles", map[string]any{
			"id": active, "name": "primary", "format": "openai", "model": "primary",
			"base_url": endpoint.URL, "request_timeout_seconds": seconds,
		})
		if r["active_profile_reload"] != "applied" || s.llmCfg.RequestTimeout != time.Duration(seconds)*time.Second {
			t.Errorf("reload = %v, timeout = %v, want %ds", r["active_profile_reload"], s.llmCfg.RequestTimeout, seconds)
		}
	}
	update(600)
	if s.llmProv != s.llmDirect {
		t.Error("expected the active provider alone")
	}
	healthy := save("healthy", "")
	update(120)
	pool, ok := s.llmProv.(*llmpool.Pool)
	if !ok || len(pool.Members()) != 2 || pool.Members()[0].ID != active || pool.Members()[1].ID != healthy {
		t.Fatal("expected only the active and healthy fallback profiles")
	}

	// Retry also reloads a changed standby without resetting the active limiter.
	if _, err := m.pg.Exec("UPDATE llm_profiles SET request_timeout_seconds=600 WHERE id=$1", healthy); err != nil {
		t.Fatal(err)
	}
	if got := s.reapplyActiveProfile(); got != "applied" {
		t.Fatalf("retry: %v", got)
	}
	reloaded, ok := s.llmProv.(*llmpool.Pool)
	if !ok || len(reloaded.Members()) != 2 || reloaded.Members()[0].Prov != pool.Members()[0].Prov {
		t.Fatal("retry changed the active provider or dropped the fallback")
	}
	prov, cfg, ok := s.providerForProfile(healthy)
	if !ok || cfg.RequestTimeout != 600*time.Second || prov != reloaded.Members()[1].Prov {
		t.Fatal("fallback did not pick up the saved timeout")
	}
}

func TestProfileReloadRejectsIncompleteSnapshot(t *testing.T) {
	m, s := runtimeGuardServer(t)
	if err := m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetLLMPoolEnabled(false) })
	save := func(name string, seconds int) int64 {
		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name: name, Model: name, Format: "openai", BaseURL: "https://model.example/v1",
			APIKey: "fixture", RequestTimeoutSeconds: seconds,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", id) })
		return id
	}
	a, b := save("first", 90), save("second", 600)
	if err := m.pg.SetActiveProfile(a); err != nil {
		t.Fatal(err)
	}
	if s.reapplyActiveProfile() != "applied" {
		t.Fatal("initial reload failed")
	}
	original, ok := s.llmProv.(*llmpool.Pool)
	if !ok || len(original.Members()) < 2 {
		t.Fatal("expected a working pool")
	}
	reject := func(change func()) {
		t.Helper()
		_, _, err := s.reloadLLM(func() (agent.Config, bool) {
			cfg, ok := s.loadLLMConfig()
			if !ok {
				t.Fatal("expected an active profile before the change")
			}
			change()
			return cfg, true
		})
		if err == nil {
			t.Error("accepted an incomplete profile snapshot")
		}
		if s.llmProv != original || s.llmHealthProfileID != a || s.llmCfg.RequestTimeout != 90*time.Second || s.llmProf != "first" {
			t.Error("an incomplete reload replaced the installed configuration")
		}
	}
	// Activate B between loading A's timeout and consulting the pool.
	first, err := m.pg.ActiveProfile()
	if err != nil || first == nil {
		t.Fatal("first profile unavailable")
	}
	reject(func() {
		if err := m.pg.SetActiveProfile(b); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := s.activePoolProfiles(first); err == nil {
		t.Error("accepted a pool with a different active profile")
	}
	reject(func() {
		if _, err := m.pg.Exec("UPDATE llm_profiles SET is_default=false WHERE id=$1", b); err != nil {
			t.Fatal(err)
		}
	})
	if err := m.pg.SetActiveProfile(b); err != nil {
		t.Fatal(err)
	}
	// Clean up before closing the fixture to force a database read failure.
	reject(func() {
		if _, err := m.pg.Exec("DELETE FROM llm_profiles WHERE id IN ($1,$2)", a, b); err != nil {
			t.Fatal(err)
		}
		if err := m.SetLLMPoolEnabled(false); err != nil {
			t.Fatal(err)
		}
		if err := m.pg.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestGlobalProfileReloadKeepsNewerTimeout(t *testing.T) {
	_, s := runtimeGuardServer(t)
	old := agent.ConfigFrom("openai", "example", "https://model.example/v1", "test", "")
	old.RequestTimeout = -time.Second
	newer := old
	newer.RequestTimeout = 90 * time.Second

	// Pause the first reload after reading its snapshot. Without serialization,
	// the second reload can finish first and the older settings win.
	done := make(chan struct{})
	var secondErr error
	_, _, firstErr := s.reloadLLM(func() (agent.Config, bool) {
		go func() {
			defer close(done)
			_, _, secondErr = s.reloadLLM(func() (agent.Config, bool) { return newer, true })
		}()
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
		}
		return old, true
	})
	<-done
	if firstErr != nil || secondErr != nil {
		t.Fatalf("reload errors: %v, %v", firstErr, secondErr)
	}
	if cfg, ok := s.currentLLMConfig(); !ok || cfg.RequestTimeout != 90*time.Second {
		t.Fatalf("global timeout = %s, want 90s", cfg.RequestTimeout)
	}
}

func TestProfileChatCacheRejectsLateBuild(t *testing.T) {
	t.Parallel()
	s := &Server{}
	s.invalidateProfileAgents()
	before := s.provCacheGen
	stale, fresh := new(agent.ChatAgent), new(agent.ChatAgent)
	s.invalidateProfileAgents() // save completes while the old chat is being built
	s.publishProfileChat(1, before, stale)
	if s.profChatAgents[1] != nil {
		t.Fatal("a late build repopulated the cache after a profile save")
	}
	s.publishProfileChat(1, s.provCacheGen, fresh)
	if got := s.publishProfileChat(1, before, stale); got != fresh || s.profChatAgents[1] != fresh {
		t.Fatal("a late build displaced the current chat")
	}
}

func TestConfigFromProfileRequestTimeout(t *testing.T) {
	t.Setenv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", "45s")
	cases := []struct {
		seconds    int
		want       time.Duration
		wantHeader time.Duration
	}{
		{0, 0, 45 * time.Second},
		{600, 10 * time.Minute, 10 * time.Minute},
		{-1, -time.Second, 0},
		{int(^uint(0) >> 1), 24 * time.Hour, 24 * time.Hour},
		{db.MaxLLMRequestTimeoutSeconds, 24 * time.Hour, 24 * time.Hour},
	}
	for _, tc := range cases {
		cfg, ok := configFromProfile(&db.LLMProfile{
			Name: "p", Format: "openai", Model: "m", BaseURL: "http://127.0.0.1:1/v1", APIKey: "k",
			RequestTimeoutSeconds: tc.seconds,
		})
		if !ok {
			t.Fatalf("seconds=%d: configFromProfile not ok", tc.seconds)
		}
		if cfg.RequestTimeout != tc.want {
			t.Fatalf("seconds=%d: RequestTimeout=%v want %v", tc.seconds, cfg.RequestTimeout, tc.want)
		}
		guarded := (&Server{}).guardModelConfig(cfg)
		tr := guarded.HTTPTransport.(*guardedModelTransport)
		if got := tr.base.ResponseHeaderTimeout; got != tc.wantHeader {
			t.Fatalf("seconds=%d: ResponseHeaderTimeout=%v want %v", tc.seconds, got, tc.wantHeader)
		}
	}
}

func TestProfileTimeoutDefaults(t *testing.T) {
	t.Parallel()
	if got := profileTimeoutSeconds(nil, nil); got != 0 {
		t.Fatalf("new profile timeout = %d, want 0", got)
	}
	stored := &db.LLMProfile{RequestTimeoutSeconds: 90}
	zero := 0
	if got := profileTimeoutSeconds(&zero, stored); got != 0 {
		t.Fatalf("explicit inheritance = %d, want 0", got)
	}
	if got := profileTimeoutSeconds(nil, &db.LLMProfile{}); got != 0 {
		t.Fatalf("legacy profile timeout = %d, want 0", got)
	}
}

func TestProfileSaveRequestTimeoutPreservedAndClamped(t *testing.T) {
	m, s := runtimeGuardServer(t)
	s.allowLoopbackModels = true
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(fake.Close)
	base := fake.URL + "/v1"
	name := fmt.Sprintf("t-req-timeout-%d", time.Now().UnixNano())
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: name, Format: "openai", Model: "probe-model",
		BaseURL: base, APIKey: "test-key", RequestTimeoutSeconds: 90,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	form := map[string]any{"id": id, "name": name, "format": "openai", "model": "probe-model", "base_url": base}
	checkSave := func(want int) {
		t.Helper()
		rec := saveProfileRequest(s, form)
		if rec.Code != http.StatusOK {
			t.Fatalf("save status=%d body=%s", rec.Code, rec.Body)
		}
		var saved struct {
			ID      int64 `json:"id"`
			Timeout *int  `json:"request_timeout_seconds"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil || saved.ID != id || saved.Timeout == nil || *saved.Timeout != want {
			t.Fatalf("expected acknowledgment of %d seconds, got %s", want, rec.Body)
		}
		if p, err := m.pg.ProfileByID(id); err != nil || p == nil || p.RequestTimeoutSeconds != want {
			t.Fatalf("expected %d seconds in storage, err=%v", want, err)
		}
	}
	checkSave(90) // omitted
	form["request_timeout_seconds"] = 600
	checkSave(600)
	form["request_timeout_seconds"] = -5
	checkSave(-1) // clamped
	form["request_timeout_seconds"] = 0
	checkSave(0) // explicitly restore inheritance
}
