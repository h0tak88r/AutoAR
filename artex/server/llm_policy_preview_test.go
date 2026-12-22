package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/llmpolicy"
)

func TestPreviewLLMPolicy(t *testing.T) {
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv("ANTHROPIC_BASE_URL", "")
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer upstream.Close()
	tests := []struct {
		name, body, platform, header string
		key, recovery                bool
		status                       int
	}{
		{"tokenhub", `{"provider":"openai","base_url":" https://tokenhub.tencentmaas.com/v1/chat/completions/ ","session_header_mode":"auto","session_recovery_mode":"auto","prompt_cache_key_mode":"auto"}`, "tokenhub", "X-Session-ID", true, true, 200},
		{"header disabled", `{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","session_header_mode":"off","prompt_cache_key_mode":"auto"}`, "tokenhub", "", true, false, 200},
		{"cache off only", `{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","prompt_cache_key_mode":"off"}`, "tokenhub", "", false, false, 200},
		{"cache auto only", `{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","prompt_cache_key_mode":"auto"}`, "tokenhub", "", true, false, 200},
		{"header auto only", `{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1","session_header_mode":"auto"}`, "tokenhub", "X-Session-ID", false, false, 200},
		{"omitted modes", `{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1"}`, "tokenhub", "", false, false, 200},
		{"custom override", `{"provider":"openai","base_url":"https://private.example/v1","session_header_key":"X-Custom","session_header_mode":"custom","prompt_cache_key_mode":"session"}`, "unknown", "X-Custom", true, false, 200},
		{"no automatic hints", `{"provider":"openai","base_url":"` + upstream.URL + `/v1"}`, "unknown", "", false, false, 200},
		{"default openai", `{"provider":"openai"}`, "openai", "", false, false, 200},
		{"responses", `{"provider":"openai-responses","base_url":"https://ark.cn-beijing.volces.com/api/v3/responses","prompt_cache_key_mode":"auto"}`, "ark", "", true, false, 200},
		{"bedrock wire format", `{"provider":"bedrock-gateway","base_url":"https://openrouter.ai/api","session_header_mode":"auto"}`, "openrouter", "x-session-id", false, false, 200},
		{"unsupported protocol", `{"provider":"anthropic","base_url":"https://tokenhub.tencentmaas.com/v1"}`, "unknown", "", false, false, 200},
		{"invalid header", `{"provider":"openai","session_header_mode":"custom","session_header_key":"Authorization"}`, "", "", false, false, 400},
		{"unsupported key", `{"provider":"anthropic","prompt_cache_key_mode":"session"}`, "", "", false, false, 400},
		{"invalid JSON", `{`, "", "", false, false, 400},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			// Deliberately no manager/DB: previews must not require saved profiles or keys.
			(&Server{}).previewLLMPolicy(w, httptest.NewRequest(http.MethodPost, "/api/llm/policy", strings.NewReader(tc.body)))
			if w.Code != tc.status {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if tc.status != http.StatusOK {
				return
			}
			var p llmpolicy.Policy
			if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
				t.Fatal(err)
			}
			if p.Platform != tc.platform || p.SessionHeader != tc.header || p.PromptCacheKey != tc.key || p.RecoverSession != tc.recovery {
				t.Fatalf("policy=%+v", p)
			}
			if strings.Contains(w.Body.String(), "base_url") || strings.Contains(w.Body.String(), "api_key") {
				t.Fatal("preview exposed endpoint or credential fields")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatalf("preview contacted provider %d times", calls.Load())
	}
}

func TestPreviewLLMPolicyUsesSDKDefault(t *testing.T) {
	t.Setenv("OPENAI_BASE_URL", "https://tokenhub.tencentmaas.com/v1")
	w := httptest.NewRecorder()
	(&Server{}).previewLLMPolicy(w, httptest.NewRequest(http.MethodPost, "/api/llm/policy", strings.NewReader(`{"provider":"openai","session_header_mode":"auto"}`)))
	var p llmpolicy.Policy
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || p.Platform != "tokenhub" || p.SessionHeader != "X-Session-ID" {
		t.Fatalf("status=%d policy=%+v", w.Code, p)
	}
}

func TestPreviewLLMPolicyRequiresAuthenticatedRoute(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	for _, tc := range []struct {
		name, token string
		status      int
	}{
		{"no session", "", http.StatusUnauthorized},
		{"valid session", token, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/llm/policy", strings.NewReader(`{"provider":"openai","base_url":"https://tokenhub.tencentmaas.com/v1"}`))
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status=%d body=%s", w.Code, w.Body)
			}
		})
	}
}
