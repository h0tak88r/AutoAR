package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// The Anthropic API key pays with the admin's own credits: only a signed-in
// admin saves it, reads it back and has requests served with it.
func TestAnthropicKeyIsAdminOnly(t *testing.T) {
	setupUsersTestDB(t)
	t.Chdir(t.TempDir())
	for _, k := range []string{brain.ProviderEnv, brain.FallbackEnv, brain.AnthropicKeyEnv, brain.AnthropicModelEnv} {
		t.Setenv(k, "")
	}
	mustCreateUser(t, "alice", "alice-pass-1", roleAdmin)
	mustCreateUser(t, "bob", "bob-pass-12", roleViewer)
	past := time.Now().Add(-10 * time.Second)
	admin := issueTestToken(t, "alice", roleAdmin, tokenModeDB, past)
	member := issueTestToken(t, "bob", roleViewer, tokenModeDB, past)

	gin.SetMode(gin.TestMode)
	r := gin.New()
	auth := supabaseJWTAuth()
	r.POST("/api/settings", auth, requireAdmin(), apiUpdateSettingsHandler)
	r.GET("/api/config/reveal", auth, requireAdmin(), apiRevealEnvSecret)
	r.GET("/api/ai/providers", auth, requireAdmin(), apiAIProviders)
	r.GET("/api/probe", auth, func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"marked": brain.IsAdminRequest(c.Request.Context())})
	})
	send := func(method, path, tok string, body any, want int) string {
		t.Helper()
		w := req(t, r, method, path, tok, body)
		if w.Code != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}

	save := map[string]string{"anthropic_key": " ant-fixture-key ", "anthropic_model": "claude-opus-5-6"}
	send(http.MethodPost, "/api/settings", member, save, http.StatusForbidden)
	send(http.MethodPost, "/api/settings", admin, map[string]string{"ai_provider": brain.AnthropicID, "anthropic_key": "ant-half-applied"}, http.StatusBadRequest)
	send(http.MethodPost, "/api/settings", admin, map[string]string{"ai_fallback": "openrouter,anthropic"}, http.StatusBadRequest)
	if v, _ := db.GetSetting(brain.AnthropicKeyEnv); v != "" {
		t.Fatalf("a refused request saved the key %q", v)
	}
	send(http.MethodPost, "/api/settings", admin, save, http.StatusOK)
	for k, want := range map[string]string{brain.AnthropicKeyEnv: "ant-fixture-key", brain.AnthropicModelEnv: "claude-opus-5-6"} {
		if v, _ := db.GetSetting(k); v != want {
			t.Errorf("DB %s = %q, want %q", k, v, want)
		}
	}
	send(http.MethodPost, "/api/settings", admin, map[string]string{"anthropic_key": ""}, http.StatusOK) // a blank field keeps the key

	list := send(http.MethodGet, "/api/ai/providers", admin, nil, http.StatusOK)
	if strings.Contains(list, "ant-fixture-key") {
		t.Error("the provider list shows the key")
	}
	var out struct {
		Active    string `json:"active"`
		Providers []struct {
			ID          string `json:"id"`
			KeySet      bool   `json:"key_set"`
			AdminOnly   bool   `json:"admin_only"`
			ListsModels bool   `json:"lists_models"`
			Model       string `json:"model"`
		} `json:"providers"`
	}
	_ = json.Unmarshal([]byte(list), &out)
	found := false
	for _, p := range out.Providers {
		if p.ID == brain.AnthropicID {
			found = p.KeySet && p.AdminOnly && p.ListsModels && p.Model == "claude-opus-5-6"
		}
	}
	if !found || out.Active == brain.AnthropicID {
		t.Errorf("provider list = %s", list)
	}

	if got := send(http.MethodGet, "/api/config/reveal?key=ANTHROPIC_API_KEY", admin, nil, http.StatusOK); !strings.Contains(got, `"ant-fixture-key"`) {
		t.Errorf("reveal for the admin = %s", got)
	}
	send(http.MethodGet, "/api/config/reveal?key=ANTHROPIC_API_KEY", member, nil, http.StatusForbidden)
	send(http.MethodGet, "/api/config/reveal?key=ANTHROPIC_MODEL", admin, nil, http.StatusNotFound) // not a secret
	if got := mcpMask(brain.AnthropicKeyEnv, "ant-fixture-key"); strings.Contains(got, "fixture") {
		t.Errorf("MCP settings list shows %q", got)
	}

	if got := send(http.MethodGet, "/api/probe", admin, nil, http.StatusOK); !strings.Contains(got, "true") {
		t.Error("an admin's request is not marked")
	}
	if got := send(http.MethodGet, "/api/probe", member, nil, http.StatusOK); strings.Contains(got, "true") {
		t.Error("a member's request is marked: it would spend the admin's credits")
	}
	t.Setenv("AUTOAR_API_AUTH_DISABLED", "true")
	if got := send(http.MethodGet, "/api/probe", "", nil, http.StatusOK); strings.Contains(got, "true") {
		t.Error("a request without sign-in is marked")
	}
}
