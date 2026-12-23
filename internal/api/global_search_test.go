package api

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// The search finds what the Findings list shows: a finding of an admin's private
// scan is there for an admin only.
func TestGlobalSearchHidesPrivateScans(t *testing.T) {
	withTestDB(t)
	pub := &db.Finding{Title: "Quokka IDOR in /api/invoices", Host: "app.example.com"}
	priv := &db.Finding{Title: "Quokka SSRF in /api/import", Host: "app.example.com", ScanID: "scan-private"}
	for _, f := range []*db.Finding{pub, priv} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-private", "admin", true); err != nil {
		t.Fatal(err)
	}
	link := func(f *db.Finding) string { return "/findings/" + strconv.FormatInt(f.ID, 10) }
	for role, want := range map[string]map[string]bool{
		"admin":  {link(pub): true, link(priv): true},
		"member": {link(pub): true},
	} {
		r := gin.New()
		r.Use(func(c *gin.Context) { c.Set("auth_sub", "alice"); c.Set("auth_role", role); c.Next() })
		r.GET("/api/search", apiGlobalSearch)
		code, out := coverageDo(t, r, http.MethodGet, "/api/search?q=quokka", nil)
		got := map[string]bool{}
		for _, it := range out["results"].([]any) {
			got[it.(map[string]any)["link"].(string)] = true
		}
		if code != http.StatusOK || len(got) != len(want) {
			t.Errorf("%s: %d %v, want %v", role, code, got, want)
		}
		for l := range want {
			if !got[l] {
				t.Errorf("%s does not find %s: %v", role, l, got)
			}
		}
	}
}

// A root domain opens its subdomains on the Assets page, dead ones too.
func TestGlobalSearchOpensADomainOnTheAssetsPage(t *testing.T) {
	setupUsersTestDB(t)
	if _, err := db.InsertOrGetDomain("quokka.example.com"); err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	r.GET("/api/search", apiGlobalSearch)
	_, out := coverageDo(t, r, http.MethodGet, "/api/search?q=quokka", nil)
	got := out["results"].([]any)[0].(map[string]any)
	if want := "/assets?tab=subdomains&live=0&q=root_domain%3D%3Dquokka.example.com"; got["kind"] != "domain" || got["link"] != want {
		t.Errorf("search result = %v, want the link %s", got, want)
	}
}
