package llmpolicy

import "testing"

func TestEndpointDefaultsAndOverrides(t *testing.T) {
	auto := Options{SessionHeaderMode: Auto, SessionRecoveryMode: Auto, PromptCacheKeyMode: Auto}
	cases := []struct {
		name, url, format, header string
		opts                      Options
		platform, wantHeader      string
		key, recovery             bool
	}{
		{"tokenhub", "https://tokenhub.tencentmaas.com/v1", "openai", "", auto, "tokenhub", "X-Session-ID", true, true},
		{"full endpoint", "https://TOKENHUB.TENCENTMAAS.COM:443/v1/chat/completions", "openai", "", auto, "tokenhub", "X-Session-ID", true, true},
		{"tokenhub unverified responses", "https://tokenhub.tencentmaas.com/v1", "openai-responses", "", auto, "unknown", "", false, false},
		{"openrouter messages", "https://openrouter.ai/api", "anthropic", "", auto, "openrouter", "x-session-id", false, false},
		{"fireworks", "https://api.fireworks.ai/inference/v1", "openai", "", auto, "fireworks", "x-session-affinity", false, false},
		{"ark", "https://ark.cn-beijing.volces.com/api/v3", "openai-responses", "", auto, "ark", "", true, false},
		{"opencode", "https://opencode.ai/inference/go/anthropic", "anthropic", "", auto, "opencode", "x-opencode-session", false, false},
		{"legacy opencode deferred", "https://opencode.ai/zen/v1", "openai", "", auto, "unknown", "", false, false},
		{"path boundary", "https://openrouter.ai/api-other", "openai", "", auto, "unknown", "", false, false},
		{"suffix spoof", "https://openrouter.ai.example.org/api", "openai", "", auto, "unknown", "", false, false},
		{"path spoof", "https://example.org/openrouter.ai/api", "openai", "", auto, "unknown", "", false, false},
		{"userinfo spoof", "https://openrouter.ai@example.org/api", "openai", "", auto, "unknown", "", false, false},
		{"port", "https://openrouter.ai:8443/api", "openai", "", auto, "unknown", "", false, false},
		{"private explicit", "http://localhost:9000/v1", "openai", "X-Custom", Options{PromptCacheKeyMode: Session}, "unknown", "X-Custom", true, false},
		{"off independent", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options{SessionHeaderMode: Off, PromptCacheKeyMode: Auto}, "tokenhub", "", true, false},
		{"cache off independent", "https://tokenhub.tencentmaas.com/v1", "openai", "X-Session-ID", Options{PromptCacheKeyMode: Off}, "tokenhub", "X-Session-ID", false, false},
		{"recovery off", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options{SessionHeaderMode: Auto, SessionRecoveryMode: Off, PromptCacheKeyMode: Auto}, "tokenhub", "X-Session-ID", true, false},
		{"custom override", "https://tokenhub.tencentmaas.com/v1", "openai", "X-Other", Options{SessionRecoveryMode: Auto, PromptCacheKeyMode: Auto}, "tokenhub", "X-Other", true, false},
		{"auto ignores retained name", "https://tokenhub.tencentmaas.com/v1", "openai", "X-Other", auto, "tokenhub", "X-Session-ID", true, true},
		{"zero options", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options{}, "tokenhub", "", false, false},
		{"cache off only", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options{PromptCacheKeyMode: Off}, "tokenhub", "", false, false},
		{"cache auto only", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options{PromptCacheKeyMode: Auto}, "tokenhub", "", true, false},
		{"header auto only", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options{SessionHeaderMode: Auto}, "tokenhub", "X-Session-ID", false, false},
		{"recovery auto only", "https://tokenhub.tencentmaas.com/v1", "openai", "", Options{SessionRecoveryMode: Auto}, "tokenhub", "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Resolve(tc.url, tc.format, tc.header, tc.opts)
			if err != nil || p.Platform != tc.platform || p.SessionHeader != tc.wantHeader || p.PromptCacheKey != tc.key || p.RecoverSession != tc.recovery {
				t.Fatalf("policy=%+v err=%v", p, err)
			}
		})
	}
}
func TestInvalidSettings(t *testing.T) {
	for _, h := range []string{"", "bad header", "Authorization", "X-Api-Key", "Host", "Content-Length"} {
		if _, err := (Options{SessionHeaderMode: Custom}).Normalize(h); err == nil {
			t.Fatalf("accepted custom header %q", h)
		}
	}
	if _, err := Resolve("https://example.org", "anthropic", "", Options{PromptCacheKeyMode: Session}); err == nil {
		t.Fatal("cache key forced on unsupported protocol")
	}
}
