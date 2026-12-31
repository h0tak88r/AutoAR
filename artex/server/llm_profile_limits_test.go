package server

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

func TestParseProfileMaxInFlight(t *testing.T) {
	cases := []struct {
		raw    string
		want   int
		wantOK bool
	}{
		{"", 0, true},
		{"   ", 0, true},
		{"0", 0, true},
		{"off", 0, true},
		{"OFF", 0, true},
		{"false", 0, true},
		{"none", 0, true},
		{"unlimited", 0, true},
		{"1", 1, true},
		{"2", 2, true},
		{" 16 ", 16, true},
		{"64", 64, true},
		{"-1", 0, false},
		{"65", 0, false},
		{"abc", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseProfileMaxInFlight(tc.raw)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("parseProfileMaxInFlight(%q) = (%d, %v), want (%d, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestDefaultProfileLimitsAreUnlimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var started atomic.Int32
		s := &Server{
			m:             &Manager{},
			llmLimits:     llmpool.NewProfileLimits(0),
			provByProfile: make(map[int64]*provEntry),
			modelLookupIP: func(ctx context.Context, _ string) ([]netip.Addr, error) {
				started.Add(1)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		p := &db.LLMProfile{
			ID: 7, Name: "fixture", Format: "openai", Model: "first",
			BaseURL: "https://fixture.invalid/v1", APIKey: "fixture",
		}
		cfg, ok := configFromProfile(p)
		if !ok {
			t.Fatal("invalid fixture profile")
		}
		cfg.Retry.ConnectAttempts = -1
		entry := s.prepareProfileProvider(p, cfg)
		if entry == nil {
			t.Fatal("failed to prepare fixture provider")
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("fixture")}}
		const concurrency = 8
		for range concurrency {
			go entry.prov.Complete(ctx, req)
		}
		synctest.Wait()
		if got := int(started.Load()); got != concurrency {
			t.Errorf("default unlimited profile admitted %d concurrent calls, want %d", got, concurrency)
		}
		cancel()
		synctest.Wait()
	})
}

func TestPreparedProfileSharesLimitAcrossReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var started atomic.Int32
		s := &Server{
			m:             &Manager{},
			llmLimits:     llmpool.NewProfileLimits(1),
			provByProfile: make(map[int64]*provEntry),
			// Hold each admitted request at the guard. No DNS or HTTP traffic.
			modelLookupIP: func(ctx context.Context, _ string) ([]netip.Addr, error) {
				started.Add(1)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		p := &db.LLMProfile{
			ID: 7, Name: "fixture", Format: "openai", Model: "first",
			BaseURL: "https://fixture.invalid/v1", APIKey: "fixture",
		}
		backup := &db.LLMProfile{
			ID: 8, Name: "backup", Format: "openai", Model: "backup",
			BaseURL: "https://backup.invalid/v1", APIKey: "backup",
		}
		prepare := func(prof *db.LLMProfile) *provEntry {
			t.Helper()
			cfg, ok := configFromProfile(prof)
			if !ok {
				t.Fatal("invalid fixture profile")
			}
			cfg.Retry.ConnectAttempts = -1
			entry := s.prepareProfileProvider(prof, cfg)
			if entry == nil {
				t.Fatal("failed to prepare fixture provider")
			}
			return entry
		}
		old := prepare(p)
		s.provByProfile[p.ID] = old
		if prepare(p) != old {
			t.Fatal("unchanged profile did not reuse its client")
		}
		// Exercise the real two-profile pooling path through poolForActive.
		pooled := s.poolForActive(p, old.prov, old.cfg, []*db.LLMProfile{p, backup}, map[int64]*provEntry{p.ID: old})
		if _, ok := pooled.(*llmpool.Pool); !ok {
			t.Fatal("two profiles did not construct an llmpool.Pool")
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("fixture")}}
		go pooled.Complete(ctx, req)
		synctest.Wait()
		if started.Load() != 1 {
			t.Fatal("pooled request did not reach the guard")
		}

		p.Model = "replacement"
		next := prepare(p)
		if next == old {
			t.Fatal("edited profile did not create a replacement client")
		}
		ctx2, cancel2 := context.WithCancel(t.Context())
		defer cancel2()
		go next.prov.Complete(ctx2, req)
		synctest.Wait()
		if started.Load() != 1 {
			t.Error("replacement client exceeded the profile limit")
		}
		cancel()
		synctest.Wait()
		if started.Load() != 2 {
			t.Error("replacement client did not receive the released slot")
		}
	})
}

func TestProfileLimitsEnforceExplicitCapAndShareWithEnvAndDreamer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var started atomic.Int32
		s := &Server{
			m:             &Manager{},
			llmLimits:     llmpool.NewProfileLimits(2),
			provByProfile: make(map[int64]*provEntry),
			modelLookupIP: func(ctx context.Context, _ string) ([]netip.Addr, error) {
				started.Add(1)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		cfg := agent.ConfigFrom("openai", "fixture", "https://fixture.invalid/v1", "fixture", "")
		cfg.Retry.ConnectAttempts = -1
		rawEnv, err := s.guardModelConfig(cfg).NewProvider()
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		envProv := s.llmLimits.Wrap(0, rawEnv)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("fixture")}}
		for range 5 {
			go envProv.Complete(ctx, req)
		}
		synctest.Wait()
		if got := started.Load(); got != 2 {
			t.Errorf("env provider admitted %d concurrent calls, want 2", got)
		}
		cancel()
		synctest.Wait()

		// A separate dreamer-configured provider for profile 7 shares the profile's ceiling.
		started.Store(0)
		p := &db.LLMProfile{
			ID: 7, Name: "fixture", Format: "openai", Model: "first",
			BaseURL: "https://fixture.invalid/v1", APIKey: "fixture",
		}
		profCfg, ok := configFromProfile(p)
		if !ok {
			t.Fatal("invalid fixture profile")
		}
		profCfg.Retry.ConnectAttempts = -1
		fg := s.prepareProfileProvider(p, profCfg)
		if fg == nil {
			t.Fatal("failed to prepare foreground provider")
		}
		dreamerCfg, _ := dreamerRequestConfig(profCfg)
		dreamerRaw, err := s.guardModelConfig(dreamerCfg).NewProvider()
		if err != nil {
			t.Fatalf("dreamer NewProvider: %v", err)
		}
		dreamerProv := s.llmLimits.Wrap(p.ID, dreamerRaw)

		ctx2, cancel2 := context.WithCancel(t.Context())
		defer cancel2()
		go fg.prov.Complete(ctx2, req)
		go fg.prov.Complete(ctx2, req)
		synctest.Wait()
		if got := started.Load(); got != 2 {
			t.Fatalf("foreground calls admitted %d, want 2", got)
		}
		ctx3, cancel3 := context.WithCancel(t.Context())
		defer cancel3()
		go dreamerProv.Complete(ctx3, req)
		synctest.Wait()
		if got := started.Load(); got != 2 {
			t.Errorf("dreamer call bypassed shared profile ceiling (started=%d, want 2)", got)
		}
		cancel2()
		synctest.Wait()
		if got := started.Load(); got != 3 {
			t.Errorf("dreamer call did not receive released slot (started=%d, want 3)", got)
		}
		cancel3()
		synctest.Wait()
	})
}
