package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Admins and members mark a CVE ran or not run from the CVE Radar or over MCP,
// and the mark changes the run state everything else reads.
func TestCVERunMark(t *testing.T) {
	withTestSQLite(t)
	if err := db.UpsertCVE(db.CVERecord{CVEID: "CVE-2026-8101", CVSSScore: 9, AttackVector: "Network"}); err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", c.GetHeader("X-Test-Role")); c.Next() })
	r.PATCH("/api/cves/:id/run", apiSetCVERunMark) // as in api.go: open to members
	patch := func(role, body string) (int, string) {
		req := httptest.NewRequest(http.MethodPatch, "/api/cves/cve-2026-8101/run", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test-Role", role)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	if code, body := patch(roleAdmin, `{"mark":"ran"}`); code != http.StatusOK || !strings.Contains(body, `"run_state":"ran"`) {
		t.Fatalf("admin mark ran: %d %s", code, body)
	}
	if code, body := patch(roleMember, `{"mark":"never"}`); code != http.StatusOK || !strings.Contains(body, `"run_state":"never"`) {
		t.Fatalf("member mark: %d %s", code, body)
	}
	if code, _ := patch(roleAdmin, `{"mark":"maybe"}`); code != http.StatusBadRequest {
		t.Fatalf("bad mark: %d", code)
	}
	if code, body := patch(roleAdmin, `{"mark":"auto"}`); code != http.StatusOK || !strings.Contains(body, `"run_state":"never"`) {
		t.Fatalf("admin clear: %d %s", code, body)
	}

	if text := resText(mcpCallToolRole(mcpRoleMember, "cves", map[string]any{"action": "mark", "cve": "CVE-2026-8101", "mark": "never"})); !strings.Contains(text, "run state: never") {
		t.Fatalf("member MCP mark: %s", text)
	}
	if text := resText(mcpCallToolRole(mcpRoleAdmin, "cves", map[string]any{"action": "mark", "cve": "CVE-2026-8101", "mark": "ran"})); !strings.Contains(text, "run state: ran") {
		t.Fatalf("admin MCP mark: %s", text)
	}
	if rec, _ := db.GetCVE("CVE-2026-8101"); rec == nil || rec.RunMark != db.CVEMarkRan || db.CVERunState(rec, nil) != db.CVERunRan {
		t.Fatalf("stored mark: %+v", rec)
	}
	if text := resText(mcpCallToolRole(mcpRoleAdmin, "cves", map[string]any{"action": "list", "run": "ran"})); !strings.Contains(text, "CVE-2026-8101") {
		t.Fatalf("list run=ran misses the marked CVE: %s", text)
	}
}
