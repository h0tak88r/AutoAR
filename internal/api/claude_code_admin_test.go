package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// Only a signed-in admin's requests may reach the admin's own Claude Code
// plan: members never, and open no-auth mode never.
func TestOnlyAdminRequestsMayUseClaudeCode(t *testing.T) {
	setupUsersTestDB(t)
	mustCreateUser(t, "alice", "alice-pass-1", roleAdmin)
	mustCreateUser(t, "bob", "bob-pass-12", roleViewer)
	past := time.Now().Add(-10 * time.Second)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/probe", supabaseJWTAuth(), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"admin": brain.IsAdmin(c.Request.Context())})
	})
	marked := func(tok string) bool {
		t.Helper()
		w := req(t, r, http.MethodGet, "/api/probe", tok, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("probe = %d: %s", w.Code, w.Body.String())
		}
		var out struct{ Admin bool }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.Admin
	}
	if !marked(issueTestToken(t, "alice", roleAdmin, tokenModeDB, past)) {
		t.Error("admin request not marked")
	}
	if marked(issueTestToken(t, "bob", roleViewer, tokenModeDB, past)) {
		t.Error("member request marked: a member could spend the admin's plan")
	}
	t.Setenv("AUTOAR_API_AUTH_DISABLED", "true")
	if marked("") {
		t.Error("open no-auth request marked")
	}
}

// Claude Code is listed (token + model, admin_only) but can never be picked
// as the active provider or a fallback, so it can't serve everyone's calls.
func TestSettingsKeepClaudeCodeAdminOnly(t *testing.T) {
	setupUsersTestDB(t)
	t.Chdir(t.TempDir())
	for _, k := range []string{"AI_PROVIDER", "AI_FALLBACK", brain.ClaudeCodeTokenEnv, brain.ClaudeCodeModelEnv} {
		t.Setenv(k, "")
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/settings", apiUpdateSettingsHandler)
	r.GET("/api/ai/providers", apiAIProviders)
	post := func(body string) int {
		w := httptest.NewRecorder()
		rq := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewBufferString(body))
		rq.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, rq)
		return w.Code
	}
	if code := post(`{"ai_provider":"claudecode"}`); code != http.StatusBadRequest {
		t.Fatalf("ai_provider=claudecode: %d, want 400", code)
	}
	if code := post(`{"ai_fallback":"openrouter,claudecode"}`); code != http.StatusBadRequest {
		t.Fatalf("ai_fallback with claudecode: %d, want 400", code)
	}
	if code := post(`{"claude_code_token":"cc-fixture-unit","claude_code_model":"sonnet"}`); code != http.StatusOK {
		t.Fatalf("save token: %d", code)
	}
	for k, want := range map[string]string{brain.ClaudeCodeTokenEnv: "cc-fixture-unit", brain.ClaudeCodeModelEnv: "sonnet"} {
		if v, _ := db.GetSetting(k); v != want {
			t.Fatalf("DB %s = %q, want %q", k, v, want)
		}
	}
	t.Setenv(brain.OnlyActiveEnv, "")
	if code := post(`{"ai_only_active":true}`); code != http.StatusOK || !brain.OnlyActive() {
		t.Fatalf("only the active provider: %d, %v", code, brain.OnlyActive())
	}
	if v, _ := db.GetSetting(brain.OnlyActiveEnv); v != "on" {
		t.Fatalf("DB %s = %q", brain.OnlyActiveEnv, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/ai/providers", nil))
	if !bytes.Contains(w.Body.Bytes(), []byte(`"only_active":true`)) {
		t.Errorf("the page does not see the switch: %s", w.Body.String())
	}
	if bytes.Contains(w.Body.Bytes(), []byte("cc-fixture-unit")) {
		t.Fatal("provider listing leaked the token")
	}
	var out struct {
		Active    string `json:"active"`
		Providers []struct {
			ID        string `json:"id"`
			KeySet    bool   `json:"key_set"`
			AdminOnly bool   `json:"admin_only"`
		} `json:"providers"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.Active == brain.ClaudeCodeID {
		t.Fatal("Claude Code is the active provider")
	}
	var found bool
	for _, p := range out.Providers {
		if p.ID == brain.ClaudeCodeID {
			found = p.KeySet && p.AdminOnly
		}
	}
	if !found {
		t.Fatalf("claudecode row missing or not admin_only/key_set: %s", w.Body.String())
	}
}
