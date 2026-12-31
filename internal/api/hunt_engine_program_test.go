package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog/fakeplatform"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/yeswehack"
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
	// Copies of the catalog from before it was told about pages are still there.
	if err := db.MergeProgramScopeInventory([]db.ProgramScopeAsset{{Platform: "manual:h1", Handle: "pages", Asset: "www.pages.example", AssetType: "URL"}}); err != nil {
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

// What the policy demands of every request goes to the engine, filled with the
// hunter's own name on the platform. Without that name no hunt starts.
func TestHuntCarriesWhatThePolicyDemands(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	if res, err := importPrograms([]importProgramInput{{Name: "Ident", Handle: "ident", Platform: "HackerOne", Policy: huntTestPolicy, Scope: []importScopeInput{
		{Asset: "https://www.ident.example/", Type: "URL"}, {Asset: "*.api.ident.example", Type: "WILDCARD"}, {Asset: "192.0.2.0/28", Type: "CIDR"},
		{Asset: "com.ident.shop", Type: "GOOGLE_PLAY_APP_ID"}, {Asset: "https://git.example.com/ident/tools", Type: "SOURCE_CODE"}, {Asset: "Ident Desktop for macOS", Type: "DOWNLOADABLE_EXECUTABLES"},
		{Asset: "https://eu.api.ident.example/v2/", Type: "API"}, {Asset: "https://pay.ident.example/v1/", Type: "API"}, {Asset: "https://*.api.ident.example/*", Type: "OTHER"},
		{Asset: "The API gateway (docs: https://eu.api.ident.example/docs)", Type: "OTHER"}}}}, "test"); err != nil || res[0].Error != "" {
		t.Fatal(res, err)
	}
	start := func(instructions string) (int, string) {
		t.Helper()
		code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "ident", "instructions": instructions})
		return code, raw
	}
	notes := func() string {
		t.Helper()
		_, out, _ := huntReq(t, "member", "GET", "/api/hunt/engine/programs/h1/ident", nil)
		return fmt.Sprint(out["policy_notes"])
	}
	if code, raw := start(""); code != 409 || len(e.created) != 0 || !strings.Contains(raw, "X-Bug-Bounty") || !strings.Contains(raw, "instructions") {
		t.Fatalf("without a name: %d %s, %d hunts", code, raw, len(e.created))
	}
	if n := notes(); !strings.Contains(n, "AutoAR does not know what to fill in") {
		t.Errorf("notes = %s", n)
	}
	identity := func() string { return fmt.Sprint(e.created[len(e.created)-1]["identity"]) }
	if code, raw := start("Look at orders first.\nX-Bug-Bounty: hunter-9"); code != 201 {
		t.Fatalf("with the finished line: %d %s", code, raw)
	}
	if got := identity(); got != "map[headers:[map[name:X-Bug-Bounty value:hunter-9]] per_second:3 user_agent:acme-bounty/1.0]" {
		t.Errorf("identity = %s", got)
	}

	if _, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "h1", Label: "main", Username: "hunter-7", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if code, raw := start(""); code != 201 || !strings.Contains(identity(), "value:hunter-7") {
		t.Fatalf("with an account: %d %s, %s", code, raw, identity())
	}
	if n := notes(); !strings.Contains(n, "X-Bug-Bounty: hunter-7") || strings.Contains(n, "does not know") {
		t.Errorf("notes = %s", n)
	}
	task := e.created[len(e.created)-1]
	rules := fmt.Sprint(huntSent(task, "constraints"))
	for _, want := range []string{"Every request already carries", "X-Bug-Bounty: hunter-7; a User-Agent that ends in acme-bounty/1.0; at most 3 requests a second in all", "Clickjacking on pages with no sensitive actions",
		"every request has to carry this header: X-Bug-Bounty: <your HackerOne username>"} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules lack %q: %s", want, rules)
		}
	}
	// What no request can reach is no target.
	goal, list := task["goal"].(string), fmt.Sprint(huntSent(task, "constraints")[0]["text"])
	test, rest, ok := strings.Cut(goal, "\nThe program also lists these, which this hunt cannot test: ")
	for _, a := range []string{"com.ident.shop", "git.example.com", "Ident Desktop"} {
		if !ok || strings.Contains(test, a) || !strings.Contains(rest, a) || strings.Contains(list, a) || strings.Contains(task["description"].(string), a) {
			t.Errorf("%s: goal %q, targets %q", a, goal, list)
		}
	}
	for _, a := range []string{"https://www.ident.example/", "*.api.ident.example", "192.0.2.0/28"} {
		if !strings.Contains(test, a) || !strings.Contains(list, a) {
			t.Errorf("%s is missing: goal %q, targets %q", a, goal, list)
		}
	}
	// What the program says in words is no reason to leave anything out, and one address of a
	// host does not narrow a wildcard that covers all of it.
	if strings.Contains(rest, "eu.api.ident.example") || strings.Contains(rest, "*.api.ident.example") || !strings.Contains(test, "in its own words: The API gateway (docs: https://eu.api.ident.example/docs).") {
		t.Errorf("goal = %q", goal)
	}
	if strings.Contains(rules, "On eu.api.ident.example only") || !strings.Contains(rules, "On pay.ident.example only this address") || !strings.Contains(rules, "All of eu.api.ident.example is in scope, not only https://eu.api.ident.example/v2/") {
		t.Errorf("rules = %s", rules)
	}
	// A program without such demands sends nothing of the kind.
	if code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "acme"}); code != 201 || e.created[len(e.created)-1]["identity"] != nil {
		t.Errorf("acme: %d %s", code, raw)
	}
	if _, out, _ := huntReq(t, "member", "GET", "/api/hunt/engine/programs/manual/beta", nil); !strings.Contains(fmt.Sprint(out["policy_notes"]), "no policy text") {
		t.Errorf("a program without a policy: %v", out["policy_notes"])
	}
}

// Platforms file some of their exclusions under "other" or "api". One that names a host
// or a page is as good as any; one that only says something is told in words.
func TestHuntExclusionsOfAnyType(t *testing.T) {
	fakeplatform.OpenDB(t)
	f, e := freshHuntSetup(t)
	for _, code := range []string{"h1", "bc", "it", "ywh"} {
		f.Set(code+"|acme", []fakeplatform.Asset{{Name: "*.acme.example", Type: "wildcard"}, {Name: "www.acme.example", Type: "url"},
			{Name: "blog.acme.example", Type: "other", Out: true}, {Name: "https://shop.acme.example/", Type: "OTHER", Out: true},
			{Name: "https://pay.acme.example", Type: "api", Out: true}, {Name: "https://www.acme.example/contact", Type: "other", Out: true},
			{Name: "ir.acme.example, jobs.acme.example", Type: "other", Out: true}, {Name: "Any third party", Type: "other", Out: true}}, f.Account(t, code, "main"))
		if err := bbcatalog.RefreshProgram(code, "acme"); err != nil {
			t.Fatal(err)
		}
		invalidateHostProgramCache()
		for target, want := range map[string]int{"blog.acme.example": 400, "shop.acme.example": 400, "pay.acme.example": 400, "jobs.acme.example": 400,
			"https://www.acme.example/contact": 400, "www.acme.example": 201, "eu.acme.example": 201} {
			if status, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": code, "handle": "acme", "targets": []string{target}}); status != want {
				t.Errorf("%s, a hunt on %s: %d %s", code, target, status, raw)
			}
		}
		for host, want := range map[string]string{"blog.acme.example": "out", "shop.acme.example": "out", "pay.acme.example": "out", "ir.acme.example": "out", "eu.acme.example": "in"} {
			if sc := triageScopeFor(host); sc.Status != want {
				t.Errorf("%s: scope check of %s = %+v", code, host, sc)
			}
		}
		status, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": code, "handle": "acme"})
		if status != 201 {
			t.Fatalf("%s: %d %s", code, status, raw)
		}
		task := e.created[len(e.created)-1]
		want := []string{"allow domain_suffix acme.example", "allow exact_domain www.acme.example", "block exact_domain blog.acme.example", "block exact_domain ir.acme.example",
			"block exact_domain jobs.acme.example", "block exact_domain pay.acme.example", "block exact_domain shop.acme.example", "block fuzzy_url ://acme.example", "block fuzzy_url www.acme.example/contact"}
		if got := huntRules(task); got != strings.Join(want, "\n")+"\n" || !strings.Contains(fmt.Sprint(task), "Any third party") {
			t.Errorf("%s: the hunt is %v\nrules %q", code, task, got)
		}
		if err := db.ReplaceProgramScopeFor(code, "acme", nil); err != nil { // the next one's scope check
			t.Fatal(err)
		}
	}
}

// The rules of a YesWeHack program come with its scope, and a hunt gets them.
func TestHuntReadsTheRulesOfYesWeHack(t *testing.T) {
	huntTestDB(t)
	body := `{"scopes":[{"scope":"https://www.pages.example","scope_type":"web-application"}],"user_agent":"-BugBounty-pages-31337","rules":"## Rules\n\nDo not test the contact form."}`
	ywh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) }))
	defer ywh.Close()
	old := yeswehack.APIBase
	yeswehack.APIBase = ywh.URL
	t.Cleanup(func() { yeswehack.APIBase = old })
	fetchYWHProgramScope("t", "pages")
	if err := db.ReplaceProgramScopeFor("ywh", "pages", []db.ProgramScopeAsset{{Platform: "ywh", Handle: "pages", Asset: "https://www.pages.example", AssetType: "web-application", InScope: true}}); err != nil {
		t.Fatal(err)
	}
	p, err := loadHuntProgram("ywh", "pages")
	if err != nil {
		t.Fatal(err)
	}
	if id, missing := p.identity(""); id.UserAgent != "-BugBounty-pages-31337" || len(missing) > 0 || !strings.Contains(strings.Join(p.Notes, "\n"), "Do not test the contact form.") {
		t.Errorf("identity %+v, missing %q, notes %q", id, missing, p.Notes)
	}
}

// "api-*.acme.example" excludes the names of that form, not all of acme.example, which is
// how the catalog has it: a program with such an exclusion had nothing left to hunt.
func TestHuntExcludedWildcardInsideAName(t *testing.T) {
	fakeplatform.OpenDB(t)
	f, e := freshHuntSetup(t)
	main := f.Account(t, "h1", "main")
	scope := []fakeplatform.Asset{{Name: "*.acme.example", Type: "WILDCARD"}, {Name: "api-*.acme.example", Type: "WILDCARD", Out: true},
		{Name: "*-dev.acme.example", Type: "OTHER", Out: true}, {Name: "*.vpn-*.acme.example", Type: "WILDCARD", Out: true}}
	hunt := func(targets ...string) (int, string) {
		t.Helper()
		code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "acme", "targets": targets})
		return code, raw
	}
	read := func() {
		t.Helper()
		f.Set("h1|acme", scope, main)
		if err := bbcatalog.RefreshProgram("h1", "acme"); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if code, raw := hunt(); code != 201 {
		t.Fatalf("%d %s", code, raw)
	}
	want := "allow domain_suffix acme.example\nblock fuzzy_domain -dev.acme.example\nblock fuzzy_domain .vpn-\nblock fuzzy_domain api-\nblock fuzzy_url ://acme.example\n"
	if got := huntRules(e.created[0]); got != want {
		t.Errorf("the hunt's rules are\n%s", got)
	}
	for target, status := range map[string]int{"eu.acme.example": 201, "api-1.acme.example": 400, "shop-dev.acme.example": 400, "a.vpn-2.acme.example": 400} {
		if code, raw := hunt(target); code != status {
			t.Errorf("a hunt on %s: %d %s", target, code, raw)
		}
		if got := triageScopeFor(target).Status; (got == "in") != (status == 201) {
			t.Errorf("the scope check says %q of %s", got, target)
		}
	}
	// No rule can tell api-5.acme.example from a listed api-1.other.example.
	scope = append(scope, fakeplatform.Asset{Name: "api-1.other.example", Type: "URL"})
	read()
	if code, raw := hunt(); code != 201 {
		t.Fatalf("%d %s", code, raw)
	}
	if got := huntRules(e.created[len(e.created)-1]); !strings.Contains(got, "block domain_suffix acme.example\n") || !strings.Contains(got, "allow exact_domain api-1.other.example\n") {
		t.Errorf("the rules leave api-5.acme.example open\n%s", got)
	}
	if code, raw := hunt("eu.acme.example"); code != 400 {
		t.Errorf("a hunt below the closed domain: %d %s", code, raw)
	}
	// The whole domain excluded beside such a name is excluded.
	scope = append(scope[:4:4], fakeplatform.Asset{Name: "*.acme.example", Type: "WILDCARD", Out: true})
	read()
	if code, raw := hunt(); code != 400 {
		t.Errorf("all of it excluded: %d %s", code, raw)
	}
}

// "api-*.acme.example" is a name below acme.example, never the domain api-acme.example.
func TestHuntWildcardInsideAName(t *testing.T) {
	huntTestDB(t)
	if res, err := importPrograms([]importProgramInput{{Name: "Mid", Handle: "mid", Platform: "HackerOne", Scope: []importScopeInput{
		{Asset: "api-*.mid.example", Type: "WILDCARD"}, {Asset: "www.mid.example", Type: "URL"}}}}, "test"); err != nil || res[0].Error != "" {
		t.Fatal(res, err)
	}
	// As earlier imports left it.
	if _, _, err := db.AddManualCatalogProgram("h1", db.CatalogProgram{Handle: "mid"}, []db.CatalogDomain{{Domain: "*.api-mid.example", InScope: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BackfillProgramScopeAssets(); err != nil {
		t.Fatal(err)
	}
	p, err := loadHuntProgram("h1", "mid")
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]string{"api-eu.mid.example": "in", "www.mid.example": "in", "shop.api-mid.example": "unknown", "api-mid.example": "unknown", "blog.mid.example": "unknown"} {
		if got := p.verdict(target); got != want {
			t.Errorf("verdict(%s) = %s, want %s", target, got, want)
		}
	}
	rules, grants, _ := p.engineScope()
	if s := fmt.Sprint(rules, grants); strings.Contains(s, "api-mid.example") {
		t.Errorf("the engine may reach another domain: %s", s)
	}
	// With "mid.example" listed too, an allow rule for all below it would open all of that.
	p.In = append(p.In, db.ProgramScopeAsset{Asset: "mid.example", InScope: true})
	rules, _, _ = p.engineScope()
	if s := fmt.Sprint(rules); strings.Contains(s, "domain_suffix") || !strings.Contains(s, "fuzzy_domain .mid.example") {
		t.Errorf("the engine may reach all below mid.example: %s", s)
	}
	// One rule stands for several patterns. Its note names each, for who approves a host by hand,
	// and none when the program lists all below the domain.
	for want, assets := range map[string][]string{
		"covers api-*.mid.example, *.web-*.mid.example (AutoAR)": {"api-*.mid.example", "*.web-*.mid.example"},
		"in scope (AutoAR)": {"api-*.mid.example", "*.mid.example", "web-*.mid.example"},
	} {
		p.In = nil
		for _, a := range assets {
			p.In = append(p.In, db.ProgramScopeAsset{Asset: a, InScope: true})
		}
		rules, _, _ = p.engineScope()
		if i := slices.IndexFunc(rules, func(r huntRule) bool { return r.Action == "allow" && r.Pattern == "mid.example" }); i < 0 || rules[i].Note != want {
			t.Errorf("%v: %+v, want the note %q", assets, rules, want)
		}
	}
}

// The engine's built-in rules leave alone what an allow rule names, and that of a pattern next to
// its domain names no host. The hosts AutoAR knows get rules of their own, which open nothing.
func TestHuntNamesTheGovernmentHostsOfAPattern(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	no := false
	if res, err := importPrograms([]importProgramInput{{Name: "Agency", Handle: "agency", Platform: "HackerOne", Scope: []importScopeInput{
		{Asset: "agency.gov"}, {Asset: "api-*.agency.gov"}, {Asset: "*.dev.agency.gov"}, {Asset: "acme.example"}, {Asset: "api-*.acme.example"}, {Asset: "api-old.agency.gov", InScope: &no}}}}, "test"); err != nil || res[0].Error != "" {
		t.Fatal(res, err)
	}
	for host, live := range map[string]bool{"agency.gov": true, "api-1.agency.gov": true, "api-2.agency.gov": false, "api-old.agency.gov": true, "www.agency.gov": true, "x.api-1.agency.gov": true, "api-3.dev.agency.gov": true} {
		must(t, db.InsertSubdomain("agency.gov", host, live, "", "https://"+host, 0, map[bool]int{true: 200}[live]))
	}
	must(t, db.InsertSubdomain("acme.example", "api-1.acme.example", true, "", "https://api-1.acme.example", 0, 200))
	start := func(targets ...string) (named []string) {
		t.Helper()
		if code, _, raw := huntReq(t, "admin", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "agency", "targets": targets}); code != 201 {
			t.Fatal(code, raw)
		}
		task := e.created[len(e.created)-1]
		for _, r := range huntSent(task, "intercept_rules") {
			if r["action"] == "allow" && r["kind"] == "exact_domain" && r["enabled"] == true {
				named = append(named, r["pattern"].(string))
			}
		}
		for _, g := range huntSent(task, "scope") {
			if strings.HasPrefix(g["value"].(string), "api-") && g["use"] != huntCount {
				t.Errorf("%v is open without an approval", g["value"])
			}
		}
		slices.Sort(named)
		return named
	}
	want := []string{"acme.example", "agency.gov", "api-1.agency.gov", "api-2.agency.gov"}
	if got := start(); !slices.Equal(got, want) {
		t.Errorf("rules for %v, want %v", got, want)
	}
	// Of the targets one is new to AutoAR. The hunt may still ask for the others.
	if got := start("https://api-9.agency.gov/login", "agency.gov"); !slices.Equal(got, append(want, "api-9.agency.gov")) {
		t.Errorf("with a target of its own: rules for %v", got)
	}

	// Hosts that answer come first when there are too many.
	var many []string
	for i := range huntPatternHostsMax {
		many = append(many, fmt.Sprintf("api-a%04d.agency.gov", i))
	}
	must(t, db.BatchInsertSubdomains("agency.gov", many, false))
	must(t, db.InsertSubdomain("agency.gov", "api-z.agency.gov", true, "", "https://api-z.agency.gov", 0, 200))
	if got := start(); len(got) != huntPatternHostsMax+2 || !slices.Contains(got, "api-1.agency.gov") || !slices.Contains(got, "api-z.agency.gov") {
		t.Errorf("%d rules", len(got))
	}
}

// A repository, an app or a page on a site of many does not open that site to a hunt.
// The catalog's copy, which knows hosts only, makes "github.com" of a repository.
func TestHuntPageDoesNotOpenASharedSite(t *testing.T) {
	huntTestDB(t)
	rows := func(platform, handle string, assets ...string) (out []db.ProgramScopeAsset) {
		for _, a := range assets {
			out = append(out, db.ProgramScopeAsset{Platform: platform, Handle: handle, Asset: a, AssetType: "URL", InScope: true})
		}
		return out
	}
	repo, app := "https://github.com/tenant/*", "https://play.google.com/store/apps/details?id=example.tenant"
	for _, list := range [][]db.ProgramScopeAsset{
		rows("h1", "tenant", "app.tenant.example", "https://app.tenant.example/pay", "tenant.zendesk.com", repo, app, "https://marketplace.atlassian.com/apps/1/tenant"),
		rows("h1", "forge", "github.com", "https://github.com/forge/app"), // its own site
	} {
		if err := db.ReplaceProgramScopeFor("h1", list[0].Handle, list); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.MergeProgramScopeInventory(rows("manual:h1", "tenant", "github.com", "zendesk.com", "www.tenant.example")); err != nil {
		t.Fatal(err)
	}
	for handle, want := range map[string][]string{"tenant": {"app.tenant.example", "tenant.zendesk.com", "www.tenant.example"}, "forge": {"github.com"}} {
		p, err := loadHuntProgram("h1", handle)
		if err != nil {
			t.Fatal(err)
		}
		rules, grants, _ := p.engineScope()
		var got []string
		for _, g := range grants {
			got = append(got, g.Value)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) || len(rules) != len(want) {
			t.Errorf("%s: a hunt may reach %v, want %v; rules %+v", handle, got, want, rules)
		}
	}
	p, err := loadHuntProgram("h1", "tenant")
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]string{"github.com": "unknown", "https://github.com/login": "unknown", repo: "in", app: "in", "tenant.zendesk.com": "in", "zendesk.com": "unknown"} {
		if got := p.verdict(target); got != want {
			t.Errorf("verdict(%s) = %s, want %s", target, got, want)
		}
	}
	if p.opens("github.com") {
		t.Error("a scope entry for github.com is taken as part of the program")
	}
	reach, _, rest := p.reachable(p.allowed())
	if slices.Contains(reach, repo) || slices.Contains(reach, app) || !slices.Contains(rest, repo) || !slices.Contains(rest, app) || slices.Contains(append(reach, rest...), "github.com") {
		t.Errorf("to test: %v; named only: %v", reach, rest)
	}
}

// A hunt that has only its targets to cover reaches what it reached before, and no more.
func TestHuntFocusGrants(t *testing.T) {
	var p huntProgram
	for _, a := range []string{"*.acme.example", "shop.example", "https://docs.example/api", "api-*.many.example", "198.51.100.0/24", "*.new.example"} {
		p.In = append(p.In, db.ProgramScopeAsset{Asset: a, InScope: true})
	}
	_, grants, _ := p.engineScope()
	opened := func(list []huntGrant) (out []string) {
		for _, g := range list {
			if g.Use != huntCount {
				out = append(out, g.Kind+" "+g.Value)
			}
		}
		return out
	}
	for target, want := range map[string]huntGrant{
		"*.new.example":             {Kind: "subdomain", Value: "new.example"},
		"*.eu.acme.example":         {Kind: "subdomain", Value: "eu.acme.example"},
		"https://pay.acme.example/": {Kind: "exact_host", Value: "pay.acme.example"},
		"shop.example":              {Kind: "exact_host", Value: "shop.example"},
		"https://docs.example/api":  {Kind: "exact_host", Value: "docs.example"},
		"198.51.100.7":              {Kind: "ip", Value: "198.51.100.7"},
		"198.51.100.0/24":           {Kind: "cidr", Value: "198.51.100.0/24"},
		"api-1.many.example":        {Kind: "exact_host", Value: "api-1.many.example", Use: huntCount}, // the operator approves it
	} {
		got := p.focusGrants(grants, []string{target})
		if got[0].Kind != want.Kind || got[0].Value != want.Value || got[0].Use != want.Use {
			t.Errorf("%s: covers %+v, want %+v", target, got[0], want)
		}
		for _, g := range got[1:] {
			if g.Use != huntReach {
				t.Errorf("%s: %+v has to be covered too", target, g)
			}
		}
		for _, g := range opened(grants) {
			if !slices.Contains(opened(got), g) {
				t.Errorf("%s: %s is closed now", target, g)
			}
		}
		if more := len(opened(got)) - len(opened(grants)); more > 1 {
			t.Errorf("%s: opens %d more", target, more)
		}
	}
	if got := p.focusGrants(grants, []string{"api-*.many.example"}); !slices.Equal(got, grants) {
		t.Errorf("a pattern: %+v", got)
	}
}
