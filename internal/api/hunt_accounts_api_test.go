package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// The Programs drawer's test-account routes, on the real auth chain wired as
// api.go does. Not SetupAPI(): route registration starts the process-wide
// triage worker, which would drain triageQ under TestTriagePollerWatermark.
// That the routes are registered admin-only on the production table is
// asserted by TestAdminOnlyRoutesRejectViewer.
func huntAccountsRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/api", supabaseJWTAuth())
	g.GET("/test-accounts", requireAdmin(), apiListHuntAccounts)
	g.POST("/test-accounts", requireAdmin(), apiSaveHuntAccount)
	g.GET("/test-accounts/:id/reveal", requireAdmin(), apiRevealHuntAccount)
	g.DELETE("/test-accounts/:id", requireAdmin(), apiDeleteHuntAccount)
	return r
}

func TestHuntAccountsAPI(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := huntAccountsRouter()
	pass := "fixture-" + strings.Repeat("q", 6) + "-07" // built at runtime: not a real credential

	// Members never reach the rows: they hold passwords.
	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/test-accounts"},
		{http.MethodPost, "/api/test-accounts"},
		{http.MethodGet, "/api/test-accounts/1/reveal"},
		{http.MethodDelete, "/api/test-accounts/1"},
	} {
		if w := req(t, r, rt.method, rt.path, env.member, map[string]string{}); w.Code != http.StatusForbidden {
			t.Errorf("member %s %s = %d, want 403", rt.method, rt.path, w.Code)
		}
	}

	w := req(t, r, http.MethodPost, "/api/test-accounts", env.admin, map[string]string{
		"host": "https://shop.example.com/login", "login": "victim@example.com", "secret": pass,
		"role": "victim", "note": "tenant 3", "program": "acme", "platform": "h1",
	})
	var saved struct {
		ID      int64          `json:"id"`
		Created bool           `json:"created"`
		Row     testAccountRow `json:"row"`
	}
	decodeJSON(t, w.Body.Bytes(), &saved)
	if w.Code != http.StatusOK || !saved.Created || saved.Row.Host != "shop.example.com" || !saved.Row.HasSecret {
		t.Fatalf("admin save = %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), pass) {
		t.Errorf("save echoed the password: %s", w.Body.String())
	}
	if w := req(t, r, http.MethodPost, "/api/test-accounts", env.admin, map[string]string{"host": "shop.example.com"}); w.Code != http.StatusBadRequest {
		t.Errorf("save without login = %d", w.Code)
	}

	w = req(t, r, http.MethodGet, "/api/test-accounts?program=acme", env.admin, nil)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), pass) || !strings.Contains(w.Body.String(), `"has_password":true`) {
		t.Fatalf("list = %d %s", w.Code, w.Body.String())
	}
	var list struct {
		Rows  []testAccountRow `json:"rows"`
		Total int              `json:"total"`
	}
	decodeJSON(t, w.Body.Bytes(), &list)
	if list.Total != 1 || list.Rows[0].Login != "victim@example.com" || list.Rows[0].Role != "victim" {
		t.Errorf("list rows = %+v", list)
	}
	if w := req(t, r, http.MethodGet, "/api/test-accounts?program=other", env.admin, nil); !strings.Contains(w.Body.String(), `"total":0`) {
		t.Errorf("other program = %s", w.Body.String())
	}

	id := jsonID(saved.ID)
	w = req(t, r, http.MethodGet, "/api/test-accounts/"+id+"/reveal", env.admin, nil)
	var full map[string]any
	decodeJSON(t, w.Body.Bytes(), &full)
	if w.Code != http.StatusOK || full["secret"] != pass || full["login"] != "victim@example.com" {
		t.Errorf("reveal = %d %s", w.Code, w.Body.String())
	}
	if w := req(t, r, http.MethodGet, "/api/test-accounts/abc/reveal", env.admin, nil); w.Code != http.StatusBadRequest {
		t.Errorf("reveal bad id = %d", w.Code)
	}
	if w := req(t, r, http.MethodGet, "/api/test-accounts/999/reveal", env.admin, nil); w.Code != http.StatusNotFound {
		t.Errorf("reveal unknown id = %d", w.Code)
	}

	if w := req(t, r, http.MethodDelete, "/api/test-accounts/"+id, env.admin, nil); w.Code != http.StatusOK {
		t.Errorf("delete = %d %s", w.Code, w.Body.String())
	}
	if _, err := db.GetTargetTestAccount(saved.ID); err != db.ErrTestAccountNotFound {
		t.Errorf("row survived delete: %v", err)
	}

	events, err := db.ListAuditEvents(50, "", "")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		if strings.Contains(e.Target+e.Detail, pass) {
			t.Errorf("audit event %s carries the password", e.Action)
		}
		seen[e.Action] = true
	}
	for _, want := range []string{"test_account.add", "test_account.reveal", "test_account.delete"} {
		if !seen[want] {
			t.Errorf("no %s audit event", want)
		}
	}
}

func jsonID(id int64) string {
	b, _ := json.Marshal(id)
	return string(b)
}
