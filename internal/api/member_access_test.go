package api

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// Members do not have four pages: Users, MCP Servers, Keys and Money Management. Every other
// route of the real table is open to them, and a new one is too.
func TestMemberClosedPath(t *testing.T) {
	closed := map[string]bool{}
	for _, route := range SetupAPI().Routes() {
		if memberClosedPath(route.Path) {
			closed[route.Path] = true
		}
	}
	for _, p := range memberClosedPaths {
		if !slices.ContainsFunc(slices.Collect(maps.Keys(closed)), func(route string) bool { return strings.HasPrefix(route, p) }) {
			t.Errorf("no route starts with %s", p)
		}
	}
	for _, p := range []string{
		"/api/users", "/api/users/:id", "/api/audit", "/api/mcp/member-tokens", "/api/settings/pd-keys/test",
		"/api/settings/provider-health", "/api/money", "/api/money/transaction", "/api/accounts/:id/money-share",
		"/api/backup/run", "/api/system/heap",
	} {
		if !memberClosedPath(p) {
			t.Errorf("%s is one of the four pages and open to members", p)
		}
	}
	for _, p := range []string{
		"/api/settings", "/api/settings/discord", "/api/ai/keys", "/api/ai/providers", "/api/ai/usage", "/api/claude-plans",
		"/api/anthropic-keys", "/api/accounts", "/api/accounts/:id/reveal", "/api/credentials/reveal", "/api/test-accounts/:id/reveal",
		"/api/config/reveal", "/api/scan-nodes", "/api/health/detailed", "/api/scans/clear-all", "/api/auth/change-password",
	} {
		if memberClosedPath(p) {
			t.Errorf("%s is closed to members", p)
		}
	}
}

// requireAdmin and the list of the four pages say the same: a route with one lock only is
// either closed by mistake or half open.
func TestRequireAdminRoutesAreTheClosedPages(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	route := regexp.MustCompile(`\.(?:GET|POST|PUT|PATCH|DELETE)\("([^"]+)",\s*(?:auth,\s*)?requireAdmin\(\)`)
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range route.FindAllStringSubmatch(string(src), -1) {
			found++
			p := m[1]
			if !strings.HasPrefix(p, "/api") {
				p = "/api" + p
			}
			if !memberClosedPath(p) {
				t.Errorf("%s: %s is requireAdmin but on none of the four pages", f, p)
			}
		}
	}
	if found == 0 {
		t.Error("no route with requireAdmin found")
	}
}

// The settings of the four pages stay closed on the routes that every setting shares.
func TestMemberSettingsWithoutTheClosedPages(t *testing.T) {
	env := newMemberPagesEnv(t)
	t.Chdir(t.TempDir())
	for _, k := range []string{"SHODAN_API_KEYS", "THEME"} {
		t.Setenv(k, "")
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/api", supabaseJWTAuth())
	g.POST("/settings", apiUpdateSettingsHandler)
	key := "fixture-" + strings.Repeat("k", 9)
	if w := req(t, r, http.MethodPost, "/api/settings", env.member, map[string]any{"shodan_keys": key}); w.Code != http.StatusForbidden {
		t.Errorf("a member saved a key of the Keys page: %d %s", w.Code, w.Body)
	}
	if v, _ := db.GetSetting("SHODAN_API_KEYS"); v != "" {
		t.Error("the refused key is stored")
	}
	if w := req(t, r, http.MethodPost, "/api/settings", env.member, map[string]any{"ai_provider": "openrouter"}); w.Code != http.StatusOK {
		t.Errorf("a member could not choose the AI provider: %d %s", w.Code, w.Body)
	}
	if w := req(t, r, http.MethodPost, "/api/settings", env.admin, map[string]any{"shodan_keys": key}); w.Code != http.StatusOK {
		t.Errorf("the admin's key: %d %s", w.Code, w.Body)
	}
	for name, closed := range map[string]bool{"SHODAN_API_KEY": true, "BYBIT_API_SECRET": true, "R2_SECRET_KEY": true, "VIRUSTOTAL_API_KEY": true,
		"OPENROUTER_API_KEY": false, "DISCORD_BOT_TOKEN": false, "THEME": false} {
		if memberClosedSetting(name) != closed {
			t.Errorf("%s closed to members: %v", name, !closed)
		}
	}
	for _, name := range []string{"SHODAN_API_KEY", "AUTOAR_BACKUP_KEEP"} { // the same over MCP
		for _, tool := range []string{"get_setting", "set_setting"} {
			if got := mcpErrText(mcpSettingTool(mcpRoleMember, tool, name, "7")); !strings.Contains(got, "not available to this MCP token") {
				t.Errorf("%s of %s: %q", tool, name, got)
			}
		}
	}
}

// Opening bulk actions to members never reaches the admin's private scans: a
// member's bulk finding delete (by ids or filter) and scan bulk delete skip
// them.
func TestMemberBulkActionsSkipPrivateScans(t *testing.T) {
	env := newMemberPagesEnv(t)
	gin.SetMode(gin.TestMode)
	r := gin.New() // the real auth chain and handler, wired as api.go does
	r.Group("/api", supabaseJWTAuth()).POST("/findings/bulk-delete", apiFindingsBulkDelete)
	pub := &db.Finding{Title: "shared bug", Host: "a.example.com", ScanID: "scan-shared", Severity: "high"}
	priv := &db.Finding{Title: "private bug", Host: "b.example.com", ScanID: "scan-private", Severity: "high"}
	pub2 := &db.Finding{Title: "shared bug 2", Host: "c.example.com", ScanID: "scan-shared", Severity: "low"}
	priv2 := &db.Finding{Title: "private bug 2", Host: "d.example.com", ScanID: "scan-private", Severity: "low"}
	for _, f := range []*db.Finding{pub, priv, pub2, priv2} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-private", "adm", true); err != nil {
		t.Fatal(err)
	}

	w := req(t, r, http.MethodPost, "/api/findings/bulk-delete", env.member, map[string]any{"ids": []int64{pub.ID, priv.ID}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":1`) {
		t.Fatalf("member bulk delete by ids = %d %s", w.Code, w.Body.String())
	}
	w = req(t, r, http.MethodPost, "/api/findings/bulk-delete", env.member, map[string]any{"filter": map[string]string{"severity": "low"}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":1`) {
		t.Fatalf("member bulk delete by filter = %d %s", w.Code, w.Body.String())
	}
	for _, f := range []*db.Finding{priv, priv2} {
		if got, err := db.GetFinding(f.ID); err != nil || got == nil {
			t.Errorf("member bulk delete removed private finding %q", f.Title)
		}
	}
	for _, f := range []*db.Finding{pub, pub2} {
		if got, _ := db.GetFinding(f.ID); got != nil {
			t.Errorf("shared finding %q should be deleted", f.Title)
		}
	}

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Set("auth_role", roleMember)
	ids, ok := memberDropPrivateScans(c, []string{"scan-shared", "scan-private"})
	if !ok || len(ids) != 1 || ids[0] != "scan-shared" {
		t.Errorf("member scan bulk delete ids = %v, want only the shared scan", ids)
	}
	c.Set("auth_role", roleAdmin)
	if ids, _ := memberDropPrivateScans(c, []string{"scan-shared", "scan-private"}); len(ids) != 2 {
		t.Errorf("admin scan bulk delete ids = %v, want both", ids)
	}
}
