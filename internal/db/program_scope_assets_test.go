package db

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func setupProgramScopeAssetTestDB(t *testing.T) {
	t.Helper()
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	SetDB(nil)
	programAssetsReadyOn = nil
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	t.Setenv("AUTOAR_SILENT", "true")
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	if err := InitSchema(); err != nil {
		t.Fatal(err)
	}
	c, err := programScopeAssetsDB()
	if err != nil {
		t.Fatal(err)
	}
	// Snapshots have their own lazy schema in production. Create that source
	// explicitly so this setup also works on a brand-new scratch database.
	if _, err := autopilotDB(); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`TRUNCATE program_scope_assets`,
		`DELETE FROM bbp_catalog_domains`,
		`DELETE FROM bbp_catalog_programs`,
		`DELETE FROM program_asset_snapshots`,
		`DELETE FROM settings WHERE key = 'bbp_program_accounts'`,
	} {
		if err := c.exec(q); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		SetDB(nil)
		programAssetsReadyOn = nil
	})
}

// replaceScopes stores the complete scope of every program of a platform; a
// program that is not in assets loses its rows.
func replaceScopes(platform string, assets []ProgramScopeAsset) error {
	reads, err := ProgramScopeReads(platform)
	if err != nil {
		return err
	}
	of := map[string][]ProgramScopeAsset{}
	for handle := range reads {
		of[handle] = nil
	}
	for _, a := range assets {
		handle := strings.ToLower(a.Handle)
		of[handle] = append(of[handle], a)
	}
	for handle, list := range of {
		if err := ReplaceProgramScopeFor(platform, handle, list); err != nil {
			return err
		}
	}
	return nil
}

func listProgramScopeAssetsForTest(t *testing.T, f ProgramScopeAssetFilter) ProgramScopeAssetPage {
	t.Helper()
	page, err := ListProgramScopeInventory(f)
	if err != nil {
		t.Fatalf("ListProgramScopeInventory(%+v): %v", f, err)
	}
	return page
}

func TestProgramScopeAssetKeyCanonicalizesOnlyWebAssets(t *testing.T) {
	cases := []struct {
		name  string
		asset ProgramScopeAsset
		want  string
	}{
		{
			name:  "URL with scheme port and path uses catalog host key",
			asset: ProgramScopeAsset{Asset: "HTTPS://API.Acme.com:8443/v1/status", AssetType: "URL", InScope: true},
			want:  "api.acme.com",
		},
		{
			name:  "excluded page keeps its path",
			asset: ProgramScopeAsset{Asset: "HTTPS://API.Acme.com:8443/v1/status/*", AssetType: "URL"},
			want:  "api.acme.com/v1/status",
		},
		{
			name:  "excluded host with a slash is the host",
			asset: ProgramScopeAsset{Asset: "https://api.acme.com/*", AssetType: "URL"},
			want:  "api.acme.com",
		},
		{
			name:  "wildcard uses catalog wildcard key",
			asset: ProgramScopeAsset{Asset: "*.API.Acme.com", AssetType: "WILDCARD"},
			want:  "*.api.acme.com",
		},
		{
			name:  "source repository remains a raw source key",
			asset: ProgramScopeAsset{Asset: "HTTPS://GitHub.com/Acme/Repo", AssetType: "SOURCE_CODE"},
			want:  "https://github.com/acme/repo",
		},
		{
			name:  "mobile package remains a raw package key",
			asset: ProgramScopeAsset{Asset: "Com.Acme.App", AssetType: "ANDROID"},
			want:  "com.acme.app",
		},
		{
			name:  "API class is not treated as a web URL",
			asset: ProgramScopeAsset{Asset: "HTTPS://API.Acme.com/v1", AssetType: "API", InScope: true},
			want:  "https://api.acme.com/v1",
		},
		{
			name:  "an excluded API is the address it names",
			asset: ProgramScopeAsset{Asset: "HTTPS://API.Acme.com/v1", AssetType: "API"},
			want:  "api.acme.com/v1",
		},
		{
			name:  "an exclusion filed under other is the host it names",
			asset: ProgramScopeAsset{Asset: "https://Blog.Acme.com/", AssetType: "OTHER"},
			want:  "blog.acme.com",
		},
		{
			name:  "and one that names none keeps its words",
			asset: ProgramScopeAsset{Asset: "Any third party, such as Example.com", AssetType: "OTHER"},
			want:  "any third party, such as example.com",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ProgramScopeAssetKey(tc.asset); got != tc.want {
				t.Fatalf("ProgramScopeAssetKey(%+v) = %q, want %q", tc.asset, got, tc.want)
			}
		})
	}
}

func TestNormalizeProgramAssetType(t *testing.T) {
	cases := map[string]string{
		"APPLE_STORE_APP_ID":         ProgramAssetIOS,
		"other_ipa":                  ProgramAssetIOS,
		"TestFlight":                 ProgramAssetIOS,
		"mobile-application-ios":     ProgramAssetIOS,
		"iOS":                        ProgramAssetIOS,
		"GOOGLE_PLAY_APP_ID":         ProgramAssetAndroid,
		"OTHER_APK":                  ProgramAssetAndroid,
		"mobile-application-android": ProgramAssetAndroid,
		"Android":                    ProgramAssetAndroid,
		"DOWNLOADABLE_EXECUTABLES":   ProgramAssetDesktop,
		"WINDOWS_APP_STORE_APP_ID":   ProgramAssetDesktop,
		"desktop":                    ProgramAssetDesktop,
		"Executable":                 ProgramAssetDesktop,
		"URL":                        ProgramAssetWeb,
		"WILDCARD":                   ProgramAssetWeb,
		"web-application":            ProgramAssetWeb,
		"Domain":                     ProgramAssetWeb,
		"API":                        ProgramAssetAPI,
		"SOURCE_CODE":                ProgramAssetSourceCode,
		"SourceCode":                 ProgramAssetSourceCode,
		"CIDR":                       ProgramAssetIPRange,
		"IP_ADDRESS":                 ProgramAssetIPRange,
		"IpRange":                    ProgramAssetIPRange,
		"ip-address":                 ProgramAssetIPRange,
		"HARDWARE":                   ProgramAssetHardware,
		"SMART_CONTRACT":             ProgramAssetSmartContract,
		"AI_MODEL":                   ProgramAssetAIModel,
		"AIModel":                    ProgramAssetAIModel,
		"ai-model":                   ProgramAssetAIModel,
		"Device":                     ProgramAssetOther,
		"not-a-real-platform-type":   ProgramAssetOther,
		"":                           ProgramAssetOther,
	}
	for raw, want := range cases {
		if got := NormalizeProgramAssetType(raw); got != want {
			t.Errorf("NormalizeProgramAssetType(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestProgramScopeInventoryUpsertScopeFlipAndRemoval(t *testing.T) {
	setupProgramScopeAssetTestDB(t)
	initial := []ProgramScopeAsset{
		{Platform: "H1", Handle: "Acme", ProgramName: "Acme", Asset: "API.Example.com", AssetType: "URL", InScope: true, Accounts: []string{"ops"}},
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "old.example.com", AssetType: "URL", InScope: true},
	}
	if err := replaceScopes("h1", initial); err != nil {
		t.Fatal(err)
	}
	first := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Query: "api.example"})
	if len(first.Assets) != 1 || first.Assets[0].Handle != "acme" || first.Assets[0].Asset != "API.Example.com" {
		t.Fatalf("initial asset = %+v", first.Assets)
	}
	id, firstSeen := first.Assets[0].ID, first.Assets[0].FirstSeenAt
	if id == 0 || firstSeen == 0 {
		t.Fatalf("id/first_seen not populated: %+v", first.Assets[0])
	}

	// Case-only asset changes and scope flips update the same logical row.
	if err := replaceScopes("h1", []ProgramScopeAsset{
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "api.example.com", AssetType: "URL", InScope: false, Accounts: []string{"new-ops"}},
	}); err != nil {
		t.Fatal(err)
	}
	flipped := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Query: "api.example"})
	if len(flipped.Assets) != 1 || flipped.Assets[0].ID != id || flipped.Assets[0].InScope || !flipped.Assets[0].Present {
		t.Fatalf("scope flip did not preserve row: %+v", flipped.Assets)
	}
	if flipped.Assets[0].FirstSeenAt != firstSeen || !reflect.DeepEqual(flipped.Assets[0].Accounts, []string{"new-ops"}) {
		t.Fatalf("history/accounts not preserved: %+v", flipped.Assets[0])
	}
	if got := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{}).Total; got != 1 {
		t.Fatalf("default current total = %d, want 1", got)
	}
	removed := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Present: "removed"})
	if removed.Total != 1 || removed.Assets[0].Asset != "old.example.com" || removed.Assets[0].Present {
		t.Fatalf("removed inventory = %+v", removed)
	}
	all := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Present: "all"})
	if all.Total != 2 {
		t.Fatalf("present=all total = %d, want 2", all.Total)
	}

	// A stale non-authoritative backfill cannot resurrect or change the scope
	// of a row whose removal was recorded by an authoritative sync.
	if err := MergeProgramScopeInventory([]ProgramScopeAsset{
		{Platform: "h1", Handle: "acme", Asset: "old.example.com", AssetType: "URL", InScope: true},
	}); err != nil {
		t.Fatal(err)
	}
	stillRemoved := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Present: "removed", Query: "old.example"})
	if stillRemoved.Total != 1 || stillRemoved.Assets[0].Present {
		t.Fatalf("backfill resurrected removed row: %+v", stillRemoved)
	}
}

func TestProgramScopeInventoryMergesAccountLabels(t *testing.T) {
	setupProgramScopeAssetTestDB(t)
	err := replaceScopes("h1", []ProgramScopeAsset{
		{Platform: "h1", Handle: "acme", Asset: "com.acme.app", AssetType: "ANDROID", InScope: true, Accounts: []string{"Ops", "alice"}},
		{Platform: "h1", Handle: "acme", Asset: "COM.ACME.APP", AssetType: "ANDROID", InScope: true, Accounts: []string{"ops", "Bob"}},
		{Platform: "h1", Handle: "acme", Asset: "com.acme.app", AssetType: "ANDROID", InScope: false, Accounts: []string{"carol"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Present: "all"})
	if page.Total != 1 {
		t.Fatalf("duplicate logical assets produced %d rows", page.Total)
	}
	a := page.Assets[0]
	if a.InScope || a.TypeClass != ProgramAssetAndroid {
		t.Fatalf("OOS/type merge = %+v", a)
	}
	want := []string{"alice", "Bob", "carol", "Ops"}
	if !reflect.DeepEqual(a.Accounts, want) {
		t.Fatalf("accounts = %v, want %v", a.Accounts, want)
	}
}

func TestProgramScopeInventoryBackfill(t *testing.T) {
	setupProgramScopeAssetTestDB(t)
	if err := SaveAssetSnapshot("h1|acme", "digest", []ScopeAsset{
		{Asset: "com.acme.ios", Type: "APPLE_STORE_APP_ID"},
		{Asset: "blocked.acme.com", Type: "URL"},
		{Asset: "mystery-device", Type: "Device"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceCatalogSource("h1", []CatalogSourceProgram{{
		Program: CatalogProgram{Handle: "acme", Company: "Acme Corporation", URL: "https://hackerone.com/acme"},
		Domains: []CatalogDomain{{Domain: "app.acme.com", InScope: true}, {Domain: "blocked.acme.com", InScope: false}},
	}}); err != nil {
		t.Fatal(err)
	}
	visibility, _ := json.Marshal(map[string][]string{"h1|Acme": {"label-a", "label-b"}}) // as the platform spells it
	if err := SetSetting("bbp_program_accounts", string(visibility)); err != nil {
		t.Fatal(err)
	}
	n, err := BackfillProgramScopeAssets()
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Fatalf("backfill merged %d unique assets, want 4", n)
	}
	page := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "h1", Scope: "all"})
	if page.Total != 4 {
		t.Fatalf("backfilled rows = %d, want 4", page.Total)
	}
	byAsset := map[string]ProgramScopeAsset{}
	for _, a := range page.Assets {
		byAsset[programAssetKey(a.Asset)] = a
		if a.ProgramName != "Acme Corporation" || a.ProgramURL != "https://hackerone.com/acme" {
			t.Errorf("program metadata not applied to %s: %+v", a.Asset, a)
		}
		if !reflect.DeepEqual(a.Accounts, []string{"label-a", "label-b"}) {
			t.Errorf("account visibility not applied to %s: %v", a.Asset, a.Accounts)
		}
	}
	if a := byAsset["com.acme.ios"]; a.TypeClass != ProgramAssetIOS || !a.InScope {
		t.Errorf("typed snapshot missing: %+v", a)
	}
	if a := byAsset["mystery-device"]; a.TypeClass != ProgramAssetOther || a.AssetType != "Device" {
		t.Errorf("unknown raw type was not retained: %+v", a)
	}
	if a := byAsset["blocked.acme.com"]; a.InScope {
		t.Errorf("catalog OOS must win over snapshot in-scope: %+v", a)
	}
	before := map[string]int64{}
	for key, a := range byAsset {
		before[key] = a.ID
	}
	if _, err := BackfillProgramScopeAssets(); err != nil {
		t.Fatal(err)
	}
	again := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "h1", Scope: "all"})
	if again.Total != 4 {
		t.Fatalf("idempotent backfill changed count to %d", again.Total)
	}
	for _, a := range again.Assets {
		if before[programAssetKey(a.Asset)] != a.ID {
			t.Errorf("idempotent backfill changed %s id", a.Asset)
		}
	}
	// Source stores remain intact.
	if got, _ := CountAssetSnapshots(); got != 1 {
		t.Errorf("snapshot source count = %d", got)
	}
	if got, _ := CatalogSourceCount("h1"); got != 1 {
		t.Errorf("catalog source count = %d", got)
	}
}

func TestProgramScopeInventoryCanonicalWebIdentitySurvivesAuthoritativeSyncPostgres(t *testing.T) {
	setupProgramScopeAssetTestDB(t)
	if err := SaveAssetSnapshot("h1|acme", "digest", []ScopeAsset{
		{Asset: "https://API.Acme.com:8443/v1/status", Type: "URL"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceCatalogSource("h1", []CatalogSourceProgram{{
		Program: CatalogProgram{Handle: "acme", Company: "Acme Corporation", URL: "https://hackerone.com/acme"},
		Domains: []CatalogDomain{{Domain: "api.acme.com", InScope: true}},
	}}); err != nil {
		t.Fatal(err)
	}
	if n, err := BackfillProgramScopeAssets(); err != nil || n != 1 {
		t.Fatalf("backfill created %d assets, %v; raw URL and catalog host must share one identity", n, err)
	}
	before := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "h1", Present: "all"})
	if before.Total != 1 || len(before.Assets) != 1 {
		t.Fatalf("backfilled page = %+v", before)
	}
	id := before.Assets[0].ID

	// A complete live fetch may display the newest raw URL, but it must update
	// the backfilled host row rather than insert a twin and mark that twin removed.
	liveAsset := "https://API.Acme.com:8443/v2/raw"
	if err := replaceScopes("h1", []ProgramScopeAsset{{
		Platform: "h1", Handle: "acme", ProgramName: "Acme Corporation",
		Asset: liveAsset, AssetType: "URL", InScope: true,
	}}); err != nil {
		t.Fatal(err)
	}
	current := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "h1"})
	if current.Total != 1 || len(current.Assets) != 1 || current.Assets[0].ID != id || !current.Assets[0].Present {
		t.Fatalf("authoritative replacement did not preserve canonical row: %+v", current)
	}
	if got := current.Assets[0]; got.Asset != liveAsset || got.AssetType != "URL" {
		t.Fatalf("raw display asset/type were not preserved: %+v", got)
	}
	if removed := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "h1", Present: "removed"}); removed.Total != 0 {
		t.Fatalf("host-form twin was marked removed: %+v", removed)
	}
}

func TestProgramScopeInventoryBackfillKeepsManualNamespacePostgres(t *testing.T) {
	setupProgramScopeAssetTestDB(t)
	if err := ReplaceCatalogSource("manual:h1", []CatalogSourceProgram{{
		Program: CatalogProgram{Handle: "acme", Company: "Manual Acme"},
		Domains: []CatalogDomain{{Domain: "manual.acme.com", InScope: true}},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := BackfillProgramScopeAssets(); err != nil {
		t.Fatal(err)
	}
	manual := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "manual:h1"})
	if manual.Total != 1 || len(manual.Assets) != 1 || manual.Assets[0].Asset != "manual.acme.com" {
		t.Fatalf("manual namespace was not retained during backfill: %+v", manual)
	}
	if err := replaceScopes("h1", []ProgramScopeAsset{{
		Platform: "h1", Handle: "acme", ProgramName: "Live Acme",
		Asset: "live.acme.com", AssetType: "URL", InScope: true,
	}}); err != nil {
		t.Fatal(err)
	}
	manual = listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "manual:h1"})
	if manual.Total != 1 || !manual.Assets[0].Present {
		t.Fatalf("HackerOne sync removed a manual:h1 asset: %+v", manual)
	}
}

func TestProgramScopeInventoryAuthoritativeUpsertPreservesCatalogNamePostgres(t *testing.T) {
	setupProgramScopeAssetTestDB(t)
	if err := ReplaceCatalogSource("h1", []CatalogSourceProgram{{
		Program: CatalogProgram{Handle: "acme", Company: "Acme Corporation"},
		Domains: []CatalogDomain{{Domain: "app.acme.com", InScope: true}},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := BackfillProgramScopeAssets(); err != nil {
		t.Fatal(err)
	}
	if err := replaceScopes("h1", []ProgramScopeAsset{{
		Platform: "h1", Handle: "acme", ProgramName: "Acme", // titleize(handle), not a real name
		Asset: "https://app.acme.com/login", AssetType: "URL", InScope: true,
	}}); err != nil {
		t.Fatal(err)
	}
	page := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "h1"})
	if page.Total != 1 || page.Assets[0].ProgramName != "Acme Corporation" {
		t.Fatalf("titleize(handle) overwrote the catalog program name: %+v", page)
	}

	// Empty and handle-placeholder names are still filled by an authoritative
	// observation that carries a useful program name.
	if err := replaceScopes("bc", []ProgramScopeAsset{{
		Platform: "bc", Handle: "beta", ProgramName: "beta",
		Asset: "app.beta.com", AssetType: "URL", InScope: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := replaceScopes("bc", []ProgramScopeAsset{{
		Platform: "bc", Handle: "beta", ProgramName: "Beta Security",
		Asset: "app.beta.com", AssetType: "URL", InScope: true,
	}}); err != nil {
		t.Fatal(err)
	}
	page = listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "bc"})
	if page.Total != 1 || page.Assets[0].ProgramName != "Beta Security" {
		t.Fatalf("handle-placeholder name was not filled: %+v", page)
	}
}

func TestProgramScopeInventoryBackfillRepairsMissingTypeClassPostgres(t *testing.T) {
	setupProgramScopeAssetTestDB(t)
	asset := ProgramScopeAsset{
		Platform: "h1", Handle: "acme", Asset: "app.acme.com", AssetType: "URL", InScope: true,
	}
	if err := MergeProgramScopeInventory([]ProgramScopeAsset{asset}); err != nil {
		t.Fatal(err)
	}
	c, err := programScopeAssetsDB()
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a legacy row whose raw type survived but whose normalized class
	// is absent. A non-authoritative merge must repair the class itself.
	if err := c.exec(`UPDATE program_scope_assets SET type_class = ''`); err != nil {
		t.Fatal(err)
	}
	if err := MergeProgramScopeInventory([]ProgramScopeAsset{asset}); err != nil {
		t.Fatal(err)
	}
	page := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "h1", Present: "all"})
	if page.Total != 1 || page.Assets[0].TypeClass != ProgramAssetWeb {
		t.Fatalf("backfill did not repair empty type_class: %+v", page)
	}
}

func TestProgramScopeInventoryFiltersAndFacets(t *testing.T) {
	setupProgramScopeAssetTestDB(t)
	h1 := []ProgramScopeAsset{
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "app.acme.com", AssetType: "URL", InScope: true, Accounts: []string{"Ops", "second"}},
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "com.acme.android", AssetType: "ANDROID", InScope: false, Accounts: []string{"mobile"}},
		{Platform: "h1", Handle: "old", ProgramName: "Old", Asset: "old.example.com", AssetType: "URL", InScope: true},
	}
	if err := replaceScopes("h1", h1); err != nil {
		t.Fatal(err)
	}
	if err := replaceScopes("h1", h1[:2]); err != nil {
		t.Fatal(err)
	}
	if err := replaceScopes("bc", []ProgramScopeAsset{
		{Platform: "bc", Handle: "beta", ProgramName: "Beta", Asset: "beta.example.com", AssetType: "URL", InScope: true, Accounts: []string{"Ops"}},
	}); err != nil {
		t.Fatal(err)
	}
	filtered := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{
		Platform: "H1", Scope: "in", Type: "web", Query: "acme", Account: "ops",
	})
	if filtered.Total != 1 || filtered.Assets[0].Asset != "app.acme.com" {
		t.Fatalf("combined filters = %+v", filtered)
	}
	if got := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Query: "second"}).Total; got != 1 {
		t.Fatalf("q must match account labels, got %d", got)
	}
	if got := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Account: "op"}).Total; got != 0 {
		t.Fatalf("substring account filter leaked %d rows", got)
	}
	if got := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Present: "removed", Platform: "h1"}).Total; got != 1 {
		t.Fatalf("removed filter = %d, want 1", got)
	}
	page := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Present: "all", Limit: 1})
	if len(page.Assets) != 1 || page.Total != 4 {
		t.Fatalf("pagination = %d rows/%d total, want 1/4", len(page.Assets), page.Total)
	}
	facetCount := func(facets []ProgramScopeAssetFacet, value string) int {
		for _, f := range facets {
			if f.Value == value {
				return f.Count
			}
		}
		return 0
	}
	if got := facetCount(page.Facets.Platforms, "h1"); got != 3 {
		t.Errorf("h1 facet = %d, want 3 (facets must ignore pagination)", got)
	}
	if got := facetCount(page.Facets.Platforms, "bc"); got != 1 {
		t.Errorf("bc facet = %d, want 1", got)
	}
	if got := facetCount(page.Facets.Scopes, "in"); got != 3 {
		t.Errorf("in-scope facet = %d, want 3", got)
	}
	if got := facetCount(page.Facets.Types, "web"); got != 3 {
		t.Errorf("web facet = %d, want 3", got)
	}
	if got := facetCount(page.Facets.Accounts, "Ops"); got != 2 {
		t.Errorf("Ops account facet = %d, want 2", got)
	}
}

func TestProgramScopeInventoryAccountFacetsIgnoreSelectedAccountPostgres(t *testing.T) {
	setupProgramScopeAssetTestDB(t)
	if err := replaceScopes("h1", []ProgramScopeAsset{
		{Platform: "h1", Handle: "acme", Asset: "app.acme.com", AssetType: "URL", InScope: true, Accounts: []string{"Ops"}},
		{Platform: "h1", Handle: "acme", Asset: "admin.acme.com", AssetType: "URL", InScope: true, Accounts: []string{"Mobile"}},
	}); err != nil {
		t.Fatal(err)
	}
	page := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "h1", Account: "ops"})
	if page.Total != 1 || len(page.Assets) != 1 || page.Assets[0].Asset != "app.acme.com" {
		t.Fatalf("page no longer honors the selected account: %+v", page)
	}
	if len(page.Facets.Accounts) != 2 {
		t.Fatalf("selected account hid account switch options: %+v", page.Facets.Accounts)
	}
	counts := map[string]int{}
	for _, facet := range page.Facets.Accounts {
		counts[facet.Value] = facet.Count
	}
	if counts["Ops"] != 1 || counts["Mobile"] != 1 {
		t.Fatalf("account facets = %v, want both Ops and Mobile", page.Facets.Accounts)
	}
}

func TestProgramScopeInventoryPlatformFacetsIgnoreSelectedPlatformPostgres(t *testing.T) {
	setupProgramScopeAssetTestDB(t)
	if err := replaceScopes("h1", []ProgramScopeAsset{{
		Platform: "h1", Handle: "acme", Asset: "app.acme.com", AssetType: "URL", InScope: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := replaceScopes("ywh", []ProgramScopeAsset{{
		Platform: "ywh", Handle: "beta", Asset: "app.beta.example", AssetType: "URL", InScope: true,
	}}); err != nil {
		t.Fatal(err)
	}
	page := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "h1"})
	if page.Total != 1 || len(page.Assets) != 1 || page.Assets[0].Platform != "h1" {
		t.Fatalf("page no longer honors selected platform: %+v", page)
	}
	counts := map[string]int{}
	for _, facet := range page.Facets.Platforms {
		counts[facet.Value] = facet.Count
	}
	if counts["h1"] != 1 || counts["ywh"] != 1 {
		t.Fatalf("selected platform hid platform switch options: %+v", page.Facets.Platforms)
	}
}

func TestProgramScopeInventoryRejectsUnknownPresentPostgres(t *testing.T) {
	setupProgramScopeAssetTestDB(t)
	if err := replaceScopes("h1", []ProgramScopeAsset{{
		Platform: "h1", Handle: "acme", Asset: "app.acme.com", AssetType: "URL", InScope: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ListProgramScopeInventory(ProgramScopeAssetFilter{Present: "sometimes"}); err == nil {
		t.Fatal("unknown present value must fail closed instead of returning unfiltered history")
	}
}

// Production uses PostgreSQL. Exercise the real upsert, scope/removal history,
// backfill joins, JSON account facets and paginated filters against the scratch
// server supplied by the isolated VPS gate; skip everywhere else.
func TestProgramScopeInventoryPostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	t.Setenv("AUTOAR_SILENT", "true")
	SetDB(nil)
	programAssetsReadyOn = nil
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	if err := InitSchema(); err != nil {
		t.Fatal(err)
	}
	c, err := programScopeAssetsDB()
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		_ = c.exec(`DROP TABLE IF EXISTS program_scope_assets`)
		_ = c.exec(`DELETE FROM bbp_catalog_domains`)
		_ = c.exec(`DELETE FROM bbp_catalog_programs`)
		_ = c.exec(`DELETE FROM program_asset_snapshots`)
		programAssetsReadyOn = nil
		SetDB(nil)
	}
	t.Cleanup(cleanup)
	cleanup()
	SetDB(nil)
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	c, err = programScopeAssetsDB()
	if err != nil {
		t.Fatal(err)
	}

	if err := SaveAssetSnapshot("pgtest|acme", "digest", []ScopeAsset{
		{Asset: "com.acme.ios", Type: "APPLE_STORE_APP_ID"},
		{Asset: "blocked.acme.com", Type: "URL"},
		{Asset: "acme-setup.exe", Type: "DOWNLOADABLE_EXECUTABLES"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceCatalogSource("pgtest", []CatalogSourceProgram{{
		Program: CatalogProgram{Handle: "acme", Company: "Acme PG", URL: "https://example.com/acme"},
		Domains: []CatalogDomain{{Domain: "app.acme.com", InScope: true}, {Domain: "blocked.acme.com", InScope: false}},
	}}); err != nil {
		t.Fatal(err)
	}
	visibility, _ := json.Marshal(map[string][]string{"pgtest|acme": {"label-a", "label-b"}})
	if err := SetSetting("bbp_program_accounts", string(visibility)); err != nil {
		t.Fatal(err)
	}
	if n, err := BackfillProgramScopeAssets(); err != nil || n != 4 {
		t.Fatalf("PostgreSQL backfill = %d, %v; want 4", n, err)
	}
	backfilled := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "pgtest", Present: "all", Scope: "all"})
	if backfilled.Total != 4 || len(backfilled.Facets.Accounts) != 2 {
		t.Fatalf("PostgreSQL backfill page = %+v", backfilled)
	}
	if reads, err := ProgramScopeReads("pgtest"); err != nil || reads["acme"].Assets != 4 {
		t.Fatalf("PostgreSQL current count after backfill = %+v, %v", reads, err)
	}
	blocked := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "pgtest", Query: "blocked.acme.com"})
	if blocked.Total != 1 || blocked.Assets[0].InScope || blocked.Assets[0].ProgramName != "Acme PG" {
		t.Fatalf("PostgreSQL OOS backfill = %+v", blocked)
	}

	if err := replaceScopes("pgtest", []ProgramScopeAsset{{
		Platform: "pgtest", Handle: "acme", ProgramName: "Acme PG", ProgramURL: "https://example.com/acme",
		Asset: "com.acme.ios", AssetType: "APPLE_STORE_APP_ID", InScope: false, Accounts: []string{"ops"},
	}}); err != nil {
		t.Fatal(err)
	}
	current := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "pgtest", Type: "ios", Scope: "out", Account: "OPS"})
	if current.Total != 1 || len(current.Assets) != 1 || current.Assets[0].InScope || !current.Assets[0].Present {
		t.Fatalf("PostgreSQL current/filter page = %+v", current)
	}
	removed := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "pgtest", Present: "removed"})
	if removed.Total != 3 {
		t.Fatalf("PostgreSQL removed total = %d, want 3", removed.Total)
	}
	page := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "pgtest", Present: "all", Limit: 2, Offset: 2})
	if page.Total != 4 || len(page.Assets) != 2 || page.Limit != 2 || page.Offset != 2 {
		t.Fatalf("PostgreSQL pagination = %+v", page)
	}
}
