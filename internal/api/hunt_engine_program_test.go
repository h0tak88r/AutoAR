package api

import (
	"slices"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// A program that has its site in scope and one page of it out of scope keeps the
// site: only that page is excluded, however the scope got into AutoAR.
func TestHuntExcludedPageKeepsItsHost(t *testing.T) {
	huntTestDB(t)
	no := false
	if res, err := importPrograms([]importProgramInput{{Name: "Pages", Handle: "pages", Platform: "HackerOne", Scope: []importScopeInput{
		{Asset: "https://www.pages.example/", Type: "URL"}, {Asset: "https://www.pages.example/contact", Type: "URL", InScope: &no},
		{Asset: "*.pages.example", Type: "WILDCARD"}, {Asset: "blog.pages.example", Type: "URL", InScope: &no},
		{Asset: "https://blog.pages.example/news", Type: "URL", InScope: &no}}}}, "test"); err != nil || res[0].Error != "" {
		t.Fatal(res, err)
	}
	if err := db.ReplaceProgramScopeFor("ywh", "pages", []db.ProgramScopeAsset{
		{Platform: "ywh", Handle: "pages", Asset: "https://www.pages.example/", AssetType: "web-application", InScope: true},
		{Platform: "ywh", Handle: "pages", Asset: "https://www.pages.example/contact", AssetType: "web-application"},
		{Platform: "ywh", Handle: "pages", Asset: "blog.pages.example", AssetType: "web-application"}}); err != nil {
		t.Fatal(err)
	}
	// What the sync and every start of AutoAR do: the catalog knows hosts only, not pages.
	if err := db.ReplaceCatalogSource("ywh", []db.CatalogSourceProgram{{Program: db.CatalogProgram{Source: "ywh", Handle: "pages", Company: "Pages"},
		Domains: []db.CatalogDomain{{Domain: "www.pages.example"}, {Domain: "blog.pages.example"}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BackfillProgramScopeAssets(); err != nil {
		t.Fatal(err)
	}
	for _, platform := range []string{"h1", "ywh"} {
		p, err := loadHuntProgram(platform, "pages")
		if err != nil {
			t.Fatal(err)
		}
		for target, want := range map[string]string{"https://www.pages.example/": "in", "www.pages.example": "in", "https://www.pages.example/pricing": "in",
			"https://www.pages.example/contact": "out", "https://www.pages.example/contact/form": "out", "blog.pages.example": "out"} {
			if got := p.verdict(target); got != want {
				t.Errorf("%s: verdict(%s) = %s, want %s", platform, target, got, want)
			}
		}
		if got := p.allowed(); !slices.Contains(got, "https://www.pages.example/") {
			t.Errorf("%s: everything in scope = %v", platform, got)
		}
		rules, _, _ := p.engineScope()
		blocks := func(kind, pattern string) bool {
			return slices.ContainsFunc(rules, func(r huntRule) bool { return r.Action == "block" && r.Kind == kind && r.Pattern == pattern })
		}
		if !blocks("fuzzy_url", "www.pages.example/contact") || blocks("exact_domain", "www.pages.example") || !blocks("exact_domain", "blog.pages.example") {
			t.Errorf("%s: rules = %+v", platform, rules)
		}
	}
	// Who asks by host only gets the careful answer, as before.
	if got := triageScopeFor("www.pages.example"); got.Status != "out" {
		t.Errorf("scope_check = %+v", got)
	}
}
