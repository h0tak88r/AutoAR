package api

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func collabRouter(role string) *gin.Engine {
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_sub", "alice"); c.Set("auth_role", role); c.Next() })
	r.GET("/api/findings", apiListFindings)
	r.GET("/api/findings/collabs", apiListCollabFindings)
	r.GET("/api/findings/:id", apiGetFinding)
	r.POST("/api/findings/:id/collab", apiSetFindingCollab)
	return r
}

// Collab findings over the API: set status, bounty and split; read them back
// on the finding, the list and the Collabs view; a member cannot see or edit
// a private scan's finding.
func TestFindingCollabAPI(t *testing.T) {
	withTestSQLite(t)
	pub := &db.Finding{Title: "IDOR in /api/invoices", Host: "app.example.com"}
	priv := &db.Finding{Title: "Private one", Host: "app.example.com", ScanID: "scan-private"}
	for _, f := range []*db.Finding{pub, priv} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-private", "admin", true); err != nil {
		t.Fatal(err)
	}
	admin, member := collabRouter("admin"), collabRouter("member")
	path := "/api/findings/" + strconv.FormatInt(pub.ID, 10)

	code, out := coverageDo(t, member, http.MethodPost, path+"/collab", map[string]any{
		"platform_status": "triaged", "bounty": 500, "currency": "usd",
		"collaborators": []map[string]any{{"name": "bob", "split": 40}}})
	if code != http.StatusOK {
		t.Fatalf("member set: %d %v", code, out)
	}
	fc, _ := out["collab"].(map[string]any)
	if fc["platform_status"] != "triaged" || fc["bounty"] != float64(500) || fc["currency"] != "USD" || fc["updated_by"] != "alice" {
		t.Fatalf("collab: %v", fc)
	}
	if code, out := coverageDo(t, member, http.MethodPost, path+"/collab", map[string]any{
		"collaborators": []map[string]any{{"name": "bob", "split": 70}, {"name": "eve", "split": 40}}}); code != http.StatusBadRequest {
		t.Fatalf("over 100%%: %d %v", code, out)
	}

	_, out = coverageDo(t, admin, http.MethodGet, path, nil)
	if f, _ := out["finding"].(map[string]any); f == nil || f["collab"] == nil {
		t.Fatalf("finding has no collab: %v", out)
	}
	_, out = coverageDo(t, admin, http.MethodGet, "/api/findings?facets=1", nil)
	if out["collabs"] != float64(1) {
		t.Fatalf("list collab count: %v", out["collabs"])
	}
	listed := false
	for _, it := range out["findings"].([]any) {
		if m := it.(map[string]any); m["id"] == float64(pub.ID) && m["collab"] != nil {
			listed = true
		}
	}
	if !listed {
		t.Fatal("the list does not carry the collab row")
	}

	// The private finding: the admin shares it; a member never sees it.
	privPath := "/api/findings/" + strconv.FormatInt(priv.ID, 10) + "/collab"
	if code, _ := coverageDo(t, admin, http.MethodPost, privPath, map[string]any{"collaborators": []map[string]any{{"name": "carol", "split": 50}}}); code != http.StatusOK {
		t.Fatalf("admin private set: %d", code)
	}
	if code, _ := coverageDo(t, member, http.MethodPost, privPath, map[string]any{"platform_status": "paid"}); code != http.StatusNotFound {
		t.Fatalf("member private set = %d, want 404", code)
	}
	_, out = coverageDo(t, admin, http.MethodGet, "/api/findings/collabs", nil)
	if out["total"] != float64(2) {
		t.Fatalf("admin Collabs: %v", out["total"])
	}
	_, out = coverageDo(t, member, http.MethodGet, "/api/findings/collabs", nil)
	if out["total"] != float64(1) {
		t.Fatalf("member Collabs: %v", out)
	}
	for _, p := range out["people"].([]any) {
		if p.(map[string]any)["name"] == "carol" {
			t.Fatal("a member sees who shares a private finding")
		}
	}
}

// Report sync copies the platform's state and bounty onto the collab row and
// never moves a paid finding back or touches the collaborators.
func TestReportSyncFillsCollab(t *testing.T) {
	withTestSQLite(t)
	r := platformReport{Platform: "h1", ReportID: "123", Title: "SSRF", State: "triaged", Status: "submitted", Program: "acme", ReportURL: "https://hackerone.com/reports/123"}
	if _, err := upsertPlatformReport(r); err != nil {
		t.Fatal(err)
	}
	f, err := db.GetFindingByFKey(r.fkey())
	if err != nil || f == nil {
		t.Fatalf("synced finding: %v", err)
	}
	people := []db.Collaborator{{Name: "bob", Split: 25}}
	if _, err := db.SetFindingCollab(f.ID, db.FindingCollabPatch{Collaborators: &people}, "sallam"); err != nil {
		t.Fatal(err)
	}
	get := func() *db.FindingCollab {
		m, _ := db.FindingCollabs([]int64{f.ID})
		return m[f.ID]
	}
	if fc := get(); fc.PlatformStatus != "triaged" {
		t.Fatalf("after first sync: %+v", fc)
	}
	r.State, r.Status, r.BountyTotal, r.Currency = "resolved", "resolved", 750, "usd"
	if _, err := upsertPlatformReport(r); err != nil {
		t.Fatal(err)
	}
	if fc := get(); fc.PlatformStatus != "paid" || fc.Bounty != 750 || fc.Currency != "USD" || len(fc.Collaborators) != 1 {
		t.Fatalf("after the bounty: %+v", fc)
	}
	r.BountyTotal = 0 // a later read without the bounty
	if _, err := upsertPlatformReport(r); err != nil {
		t.Fatal(err)
	}
	if fc := get(); fc.PlatformStatus != "paid" || fc.Bounty != 750 {
		t.Fatalf("a sync moved a paid finding back: %+v", fc)
	}
}

// The MCP update_finding tool sets the collab fields too, alone or with others.
func TestMCPUpdateFindingCollab(t *testing.T) {
	withTestSQLite(t)
	f := &db.Finding{Title: "IDOR", Host: "app.example.com"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	mcpOK(t, mcpCallTool("update_finding", map[string]any{"id": float64(f.ID), "platform_status": "needs-info", "bounty": float64(300),
		"collaborators": []any{map[string]any{"name": "bob", "split": float64(50)}}}))
	m, _ := db.FindingCollabs([]int64{f.ID})
	if fc := m[f.ID]; fc == nil || fc.PlatformStatus != "needs_info" || fc.Bounty != 300 || len(fc.Collaborators) != 1 || fc.UpdatedBy != "agent" {
		t.Fatalf("collab via MCP: %+v", fc)
	}
	if res := mcpCallTool("update_finding", map[string]any{"id": float64(f.ID), "collaborators": []any{map[string]any{"name": "a", "split": float64(101)}}}); res["isError"] != true {
		t.Fatal("a share over 100% was accepted")
	}
	mcpOK(t, mcpCallTool("update_finding", map[string]any{"id": float64(f.ID), "notes": "retested", "collaborators": []any{}}))
	m, _ = db.FindingCollabs([]int64{f.ID})
	got, _ := db.GetFinding(f.ID)
	if len(m[f.ID].Collaborators) != 0 || got.Notes != "retested" {
		t.Fatalf("clear + edit: %+v %q", m[f.ID], got.Notes)
	}
}
