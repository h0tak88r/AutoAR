package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// A private H1 program's scope lives in the synced inventory; the drawer and
// the MCP must show all of it, not the few assets the public catalog lists.
func TestProgramScopeAssetsFromInventory(t *testing.T) {
	withTestSQLite(t)
	h := "Acme_Private_Program"
	asset := func(a, typ string, in bool) db.ProgramScopeAsset {
		return db.ProgramScopeAsset{Platform: "h1", Handle: h, Asset: a, AssetType: typ, InScope: in}
	}
	if err := db.ReplaceProgramScopeInventory("h1", []db.ProgramScopeAsset{
		asset("*.acme.example", "WILDCARD", true),
		asset("acme.example", "URL", true),
		asset("*.acme-cloud.systems", "WILDCARD", true),
		asset("acme-subsidiary.example", "URL", true),
		asset("careers.acme.example", "URL", false), // out of scope
		asset("https://apps.apple.com/us/app/acme/id1000000001", "APPLE_STORE_APP_ID", true),
		asset("com.acme.mobile", "GOOGLE_PLAY_APP_ID", true),
		{Platform: "h1", Handle: "other_program", Asset: "*.other.com", AssetType: "WILDCARD", InScope: true},
	}); err != nil {
		t.Fatal(err)
	}

	all, web := programScopeAssets("h1", "acme_private_program")
	wantWeb := []string{"*.acme-cloud.systems", "*.acme.example", "acme-subsidiary.example", "acme.example"}
	gotWeb := append([]string(nil), web...)
	sort.Strings(gotWeb)
	if !reflect.DeepEqual(gotWeb, wantWeb) {
		t.Errorf("web = %v, want %v", gotWeb, wantWeb)
	}
	if len(all) != 6 {
		t.Errorf("all = %v (%d), want 4 web + 2 apps", all, len(all))
	}
	for _, a := range all {
		if a == "careers.acme.example" || a == "*.other.com" {
			t.Errorf("unexpected asset %q", a)
		}
	}
	// Web assets come first, then apps.
	for i, a := range all[:4] {
		if a == "com.acme.mobile" || a[:5] == "https" {
			t.Errorf("all[%d] = %q: web assets should come first", i, a)
		}
	}
	// App-store URLs never become subdomain roots.
	for _, r := range programScopeRoots(web) {
		if r == "apps.apple.com" || r == "apple.com" {
			t.Errorf("app store host used as a root: %v", r)
		}
	}

	// The MCP program info reports the same list.
	text := mcpJSON(mcpProgramInfo("h1", "acme_private_program"))
	if !strings.Contains(text, `\"scope_targets\": 6`) || !strings.Contains(text, "acme-cloud.systems") {
		t.Errorf("mcp program info missing the inventory: %.400s", text)
	}

	// A program the inventory never saw falls back without error.
	if all, _ := programScopeAssets("h1", "unknown_program"); len(all) != 0 {
		t.Errorf("unknown program = %v", all)
	}
}

// Members can open the program drawer but not /api/findings: the drawer must
// not hand them finding titles (and a "View all in Findings" button the
// router then refuses). Admins still get the block.
func TestProgramDetailFindingsAdminOnly(t *testing.T) {
	withTestSQLite(t)
	if err := db.CreateFinding(&db.Finding{Title: "Stored XSS in profile", Program: "Acme Program", Platform: "ywh", Severity: "high", Status: "discovered"}); err != nil {
		t.Fatal(err)
	}
	get := func(role string) map[string]any {
		r := gin.New()
		r.GET("/d", func(c *gin.Context) { c.Set("auth_role", role); apiProgramDetail(c) })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/d?platform=ywh&handle=acme-program&name=Acme%20Program", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("role %q: status %d body=%s", role, w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if f, ok := get(roleMember)["findings"]; ok {
		t.Errorf("member got findings block: %v", f)
	}
	f, ok := get(roleAdmin)["findings"].(map[string]any)
	if !ok || f["count"] != float64(1) {
		t.Errorf("admin findings = %v, want count 1", f)
	}
}
