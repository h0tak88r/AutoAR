package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// Members use every AutoAR feature like the admin, except Settings, Money
// Management and the stored secrets. This pins both halves of that rule.
func TestMemberAdminOnlyPath(t *testing.T) {
	open := [][2]string{
		{"PATCH", "/api/cves/:id/run"},
		{"POST", "/api/cve-radar/rereview"},
		{"POST", "/api/cve-radar/blocklist"},
		{"DELETE", "/api/cve-radar/blocklist"},
		{"POST", "/api/pocday/:cve/run"},
		{"POST", "/api/pocday/:cve/approve"},
		{"PUT", "/api/pocday/settings"},
		{"POST", "/api/findings/:id/submit"},
		{"POST", "/api/findings/sync-reports"},
		{"POST", "/api/findings/agent-validate"},
		{"POST", "/api/findings/bulk-delete"},
		{"DELETE", "/api/findings/:id/comments/:cid"},
		{"POST", "/api/tasks/:id/delete"},
		{"POST", "/api/monitor/url-targets"},
		{"DELETE", "/api/monitor/subdomain-targets/:id"},
		{"POST", "/api/jsmonitor/targets"},
		{"POST", "/api/r2/delete"},
		{"POST", "/api/scans/bulk-delete"},
		{"POST", "/api/scans/clear-all"},
		{"POST", "/api/report-templates"},
		{"POST", "/api/bxss/payloads"},
		{"POST", "/api/scope-autopilot/config"},
		{"POST", "/api/triage/scans/:id"},
		{"POST", "/api/triage/config"},
		{"GET", "/api/notifications"},
		{"GET", "/api/programs/accounts"},
		{"POST", "/api/programs/intel"},
		{"POST", "/api/scope/program-summaries"},
		{"GET", "/api/settings"},
		{"POST", "/api/auth/change-password"},
		{"POST", "/api/ai/agent/chat"},
	}
	for _, r := range open {
		if memberAdminOnlyPath(r[0], r[1]) {
			t.Errorf("%s %s should be open to members", r[0], r[1])
		}
	}
	adminOnly := [][2]string{
		{"POST", "/api/settings"},
		{"GET", "/api/settings/provider-health"},
		{"GET", "/api/users"},
		{"GET", "/api/audit"},
		{"POST", "/api/backup/run"},
		{"POST", "/api/mcp/member-tokens"},
		{"GET", "/api/ai/usage"},
		{"POST", "/api/ai/test"},
		{"GET", "/api/money"},
		{"POST", "/api/money/transaction"},
		{"GET", "/api/credentials"},
		{"GET", "/api/credentials/reveal"},
		{"GET", "/api/test-accounts"},
		{"GET", "/api/test-accounts/:id/reveal"},
		{"DELETE", "/api/test-accounts/:id"},
		{"GET", "/api/found-secrets"},
		{"GET", "/api/found-secrets/:id/reveal"},
		{"PATCH", "/api/found-secrets/:id"},
		{"GET", "/api/accounts/:id/reveal"},
		{"GET", "/api/accounts/:id/totp"},
		{"GET", "/api/config/reveal"},
		{"GET", "/api/health/detailed"},
		{"GET", "/api/system/heap"},
		{"POST", "/api/notifications/test"},
	}
	for _, r := range adminOnly {
		if !memberAdminOnlyPath(r[0], r[1]) {
			t.Errorf("%s %s must stay admin-only", r[0], r[1])
		}
	}
}

// Every route that still carries requireAdmin must be on the member
// admin-only list: a feature route gated by requireAdmin alone is exactly the
// "members can't click it" bug this list replaced.
func TestRequireAdminRoutesAreSettingsMoneyOrSecrets(t *testing.T) {
	route := regexp.MustCompile(`\.(GET|POST|PUT|PATCH|DELETE)\("([^"]+)",\s*(?:auth,\s*)?requireAdmin\(\)`)
	for _, f := range []string{"api.go", "triage_api.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range route.FindAllStringSubmatch(string(src), -1) {
			p := m[2]
			if !strings.HasPrefix(p, "/api") {
				p = "/api" + p
			}
			if !memberAdminOnlyPath(m[1], p) {
				t.Errorf("%s: %s %s is requireAdmin but not Settings, Money or a secret — open it to members", f, m[1], p)
			}
		}
	}
}

// Opening bulk actions to members never reaches the admin's private scans: a
// member's bulk finding delete (by ids or filter) and scan bulk delete skip
// them.
func TestMemberBulkActionsSkipPrivateScans(t *testing.T) {
	env := newMemberPagesEnv(t)
	// The real auth chain and handler, wired as api.go does. Not SetupAPI():
	// route registration starts the process-wide triage worker, which would
	// drain triageQ under TestTriagePollerWatermark.
	gin.SetMode(gin.TestMode)
	r := gin.New()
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
