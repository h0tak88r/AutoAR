package api

import (
	"fmt"
	"net/http"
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
	withTestDB(t)
	h := "Acme_Private_Program"
	asset := func(a, typ string, in bool) db.ProgramScopeAsset {
		return db.ProgramScopeAsset{Platform: "h1", Handle: h, Asset: a, AssetType: typ, InScope: in}
	}
	if err := replaceProgramScopes("h1", []db.ProgramScopeAsset{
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

// The drawer gets the whole scope, also of a program with thousands of entries, and what is
// out of it: its Copy all hands both on.
func TestProgramDetailHasTheWholeScope(t *testing.T) {
	withTestDB(t)
	const many = 2100
	list := []db.ProgramScopeAsset{{Platform: "it", Handle: "acme-big", Asset: "blog.acme.example", AssetType: "URL"}}
	for i := range many {
		list = append(list, db.ProgramScopeAsset{Platform: "it", Handle: "acme-big", Asset: fmt.Sprintf("com.acme.app%d", i), AssetType: "GOOGLE_PLAY_APP_ID", InScope: true})
	}
	if err := replaceProgramScopes("it", list); err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	r.GET("/d", apiProgramDetail)
	code, out := coverageDo(t, r, http.MethodGet, "/d?platform=it&handle=acme-big", nil)
	in, _ := out["assets"].([]any)
	if code != http.StatusOK || len(in) != many || out["scope_targets"] != float64(many) {
		t.Errorf("%d: %d in scope, said to be %v, want %d", code, len(in), out["scope_targets"], many)
	}
	if !reflect.DeepEqual(out["out_of_scope"], []any{"blog.acme.example"}) {
		t.Errorf("out of scope = %v", out["out_of_scope"])
	}
	if _, out = coverageDo(t, r, http.MethodGet, "/d?platform=it&handle=nobody", nil); !reflect.DeepEqual(out["out_of_scope"], []any{}) {
		t.Errorf("a program without exclusions: %v", out["out_of_scope"])
	}
}

// The drawer lists the program's findings with the label Findings gives them. A
// member gets it too, without what an admin's private scan found.
func TestProgramDetailFindings(t *testing.T) {
	withTestDB(t)
	pub := &db.Finding{Title: "Stored XSS in profile", Program: "Acme Program", Platform: "ywh", Severity: "high"}
	priv := &db.Finding{Title: "SSRF in import", Program: "Acme Program", Platform: "ywh", Severity: "high", ScanID: "scan-private"}
	for _, f := range []*db.Finding{pub, priv} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-private", "admin", true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := applyFindingStage(pub.ID, "not_reportable"); err != nil {
		t.Fatal(err)
	}
	for role, want := range map[string]map[string]any{
		roleAdmin:  {pub.Title: "not_reportable", priv.Title: "not_reviewed"},
		roleMember: {pub.Title: "not_reportable"},
	} {
		r := gin.New()
		r.GET("/d", func(c *gin.Context) { c.Set("auth_role", role); apiProgramDetail(c) })
		code, out := coverageDo(t, r, http.MethodGet, "/d?platform=ywh&handle=acme-program&name=Acme%20Program", nil)
		f, _ := out["findings"].(map[string]any)
		if code != http.StatusOK || f["count"] != float64(len(want)) {
			t.Fatalf("%s: %d, findings %v, want %d", role, code, f, len(want))
		}
		got := map[string]any{}
		for _, it := range f["recent"].([]any) {
			got[it.(map[string]any)["title"].(string)] = it.(map[string]any)["stage"]
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", role, got, want)
		}
	}
}
