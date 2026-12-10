package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// TestSettingsSaveAIProviderAndDeepSeekKey covers the Settings ▸ AI Providers
// contract: the DeepSeek key is persisted to the settings DB, the provider
// choice is validated before anything is saved, the provider listing reports
// set-state but never the key, and a line break can't be smuggled into .env.
func TestSettingsSaveAIProviderAndDeepSeekKey(t *testing.T) {
	setupUsersTestDB(t)  // no users → auth not enforced
	t.Chdir(t.TempDir()) // saveEnvSetting also writes ./.env
	for _, k := range []string{"AI_PROVIDER", "DEEPSEEK_API_KEY", "DEEPSEEK_MODEL", "OPENCODE_API_KEY"} {
		t.Setenv(k, "") // restore whatever the handler os.Setenv's
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/settings", apiUpdateSettingsHandler)
	r.GET("/api/ai/providers", apiAIProviders)
	post := func(body string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w.Code
	}

	// Unknown provider: rejected, and the key in the same request is NOT saved.
	if code := post(`{"ai_provider":"bogus","deepseek_key":"sk-should-not-save"}`); code != http.StatusBadRequest {
		t.Fatalf("bogus provider: status %d, want 400", code)
	}
	if v, _ := db.GetSetting("DEEPSEEK_API_KEY"); v != "" {
		t.Fatalf("key saved despite rejected request: %q", v)
	}

	if code := post(`{"ai_provider":"deepseek","deepseek_key":"sk-unit-test","deepseek_model":"deepseek-reasoner"}`); code != http.StatusOK {
		t.Fatalf("save: status %d", code)
	}
	for k, want := range map[string]string{"DEEPSEEK_API_KEY": "sk-unit-test", "DEEPSEEK_MODEL": "deepseek-reasoner", "AI_PROVIDER": "deepseek"} {
		if v, err := db.GetSetting(k); err != nil || v != want {
			t.Fatalf("DB %s = %q (%v), want %q", k, v, err, want)
		}
	}

	// .env line injection is refused; the stored key is unchanged.
	post(`{"deepseek_key":"sk-evil\nAUTOAR_API_AUTH_DISABLED=true"}`)
	if v, _ := db.GetSetting("DEEPSEEK_API_KEY"); v != "sk-unit-test" {
		t.Fatalf("multi-line value was persisted: %q", v)
	}

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/ai/providers", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("providers: status %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "sk-unit-test") {
		t.Fatal("provider listing leaks the API key")
	}
	var got struct {
		Active    string           `json:"active"`
		Available bool             `json:"available"`
		Providers []aiProviderView `json:"providers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Active != "deepseek" || !got.Available {
		t.Fatalf("active=%q available=%v, want deepseek/true", got.Active, got.Available)
	}
	if len(got.Providers) == 0 || got.Providers[0].ID != "deepseek" || !got.Providers[0].KeySet || got.Providers[0].Model != "deepseek-reasoner" {
		t.Fatalf("deepseek row = %+v", got.Providers[0])
	}

	// "default" clears a model override back to the provider default.
	post(`{"deepseek_model":"default"}`)
	if v, _ := db.GetSetting("DEEPSEEK_MODEL"); v != "" {
		t.Fatalf("model override not cleared: %q", v)
	}
}

// TestSettingsSaveFreeProvidersAndFallback covers the OpenCode Go / Command
// Code keys and the AI_FALLBACK list: an unknown fallback ID rejects the whole
// request, a valid list is stored canonically and reported by the listing.
func TestSettingsSaveFreeProvidersAndFallback(t *testing.T) {
	setupUsersTestDB(t)
	t.Chdir(t.TempDir())
	for _, k := range []string{"AI_PROVIDER", "AI_FALLBACK", "OPENCODE_GO_API_KEY", "OPENCODE_GO_MODEL", "COMMANDCODE_API_KEY", "COMMANDCODE_MODEL"} {
		t.Setenv(k, "")
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/settings", apiUpdateSettingsHandler)
	r.GET("/api/ai/providers", apiAIProviders)
	post := func(body string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w.Code
	}

	if code := post(`{"ai_fallback":"commandcode,nope","commandcode_key":"cc-should-not-save"}`); code != http.StatusBadRequest {
		t.Fatalf("unknown fallback id: status %d, want 400", code)
	}
	if v, _ := db.GetSetting("COMMANDCODE_API_KEY"); v != "" {
		t.Fatalf("key saved despite rejected request: %q", v)
	}

	body := `{"ai_fallback":" CommandCode, opencode-go ","commandcode_key":"cc-unit","opencode_go_key":"go-unit","commandcode_model":"meta/muse-ember-1.1:free"}`
	if code := post(body); code != http.StatusOK {
		t.Fatalf("save: status %d", code)
	}
	for k, want := range map[string]string{"AI_FALLBACK": "commandcode,opencode-go", "COMMANDCODE_API_KEY": "cc-unit", "OPENCODE_GO_API_KEY": "go-unit", "COMMANDCODE_MODEL": "meta/muse-ember-1.1:free"} {
		if v, err := db.GetSetting(k); err != nil || v != want {
			t.Fatalf("DB %s = %q (%v), want %q", k, v, err, want)
		}
	}

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/ai/providers", nil))
	if strings.Contains(w.Body.String(), "cc-unit") || strings.Contains(w.Body.String(), "go-unit") {
		t.Fatal("provider listing leaks a key")
	}
	var got struct {
		Fallback       string           `json:"fallback"`
		ChainAvailable bool             `json:"chain_available"`
		Providers      []aiProviderView `json:"providers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Fallback != "commandcode,opencode-go" || !got.ChainAvailable {
		t.Fatalf("fallback=%q chain_available=%v", got.Fallback, got.ChainAvailable)
	}
	marked := map[string]bool{}
	for _, p := range got.Providers {
		if p.Fallback {
			marked[p.ID] = true
		}
	}
	if !marked["commandcode"] || !marked["opencode-go"] || len(marked) != 2 {
		t.Fatalf("fallback flags = %v", marked)
	}

	if code := post(`{"ai_fallback":""}`); code != http.StatusOK {
		t.Fatalf("clear: status %d", code)
	}
	if v, _ := db.GetSetting("AI_FALLBACK"); v != "" {
		t.Fatalf("AI_FALLBACK not cleared: %q", v)
	}
}
