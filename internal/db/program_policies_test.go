package db

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func TestProgramPoliciesAndTypeCountsSQLite(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "policies.db"))
	programPoliciesContract(t)
}

func TestProgramPoliciesAndTypeCountsPostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	programPoliciesContract(t)
}

func programPoliciesContract(t *testing.T) {
	t.Helper()
	t.Setenv("AUTOAR_SILENT", "true")
	SetDB(nil)
	programPoliciesReadyOn, programAssetsReadyOn = nil, nil
	t.Cleanup(func() { closeTestDB(); programPoliciesReadyOn, programAssetsReadyOn = nil, nil })
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	pc, err := programPoliciesDB()
	if err != nil {
		t.Fatal(err)
	}
	ac, err := programScopeAssetsDB()
	if err != nil {
		t.Fatal(err)
	}
	_ = pc.exec(`DELETE FROM program_policies`)
	_ = ac.exec(`DELETE FROM program_scope_assets`)

	n, err := SaveProgramPolicies([]ProgramPolicy{
		{Platform: "h1", Handle: "Acme", Policy: "Mobile apps in scope. 100% of iOS reports welcome."},
		{Platform: "h1", Handle: "beta", Policy: "Web only. No automated scanners."},
		{Platform: "h1", Handle: "empty", Policy: "   "},
	})
	if err != nil || n != 2 {
		t.Fatalf("save: n=%d err=%v", n, err)
	}
	got, ok, err := GetProgramPolicy("H1", "acme")
	if err != nil || !ok || got.Policy == "" || got.UpdatedAt == 0 {
		t.Fatalf("get: %+v ok=%v err=%v", got, ok, err)
	}
	if _, ok, _ := GetProgramPolicy("h1", "empty"); ok {
		t.Fatal("blank policy must not be stored")
	}

	for q, want := range map[string][]string{
		"ios":          {"h1|acme"},
		"MOBILE ios":   {"h1|acme"},
		"scanners":     {"h1|beta"},
		"in scope":     {"h1|acme"},
		"100%":         {"h1|acme"},
		"%":            {"h1|acme"}, // literal percent, not a wildcard
		"nothing-here": {},
		"   ":          {},
	} {
		keys, err := SearchProgramPolicies(q)
		if err != nil {
			t.Fatalf("search %q: %v", q, err)
		}
		sort.Strings(keys)
		if len(keys) != len(want) || (len(want) > 0 && keys[0] != want[0]) {
			t.Fatalf("search %q = %v, want %v", q, keys, want)
		}
	}

	// Updating the text replaces it; saving the same text keeps updated_at.
	if _, err := SaveProgramPolicies([]ProgramPolicy{{Platform: "h1", Handle: "beta", Policy: "Now Android too."}}); err != nil {
		t.Fatal(err)
	}
	if keys, _ := SearchProgramPolicies("android"); len(keys) != 1 || keys[0] != "h1|beta" {
		t.Fatalf("updated policy not searchable: %v", keys)
	}

	if err := MergeProgramScopeInventory([]ProgramScopeAsset{
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "*.acme.com", AssetType: "WILDCARD", InScope: true},
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "com.acme.app", AssetType: "GOOGLE_PLAY_APP_ID", InScope: true},
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "123456", AssetType: "APPLE_STORE_APP_ID", InScope: true},
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "987654", AssetType: "APPLE_STORE_APP_ID", InScope: true},
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "legacy.acme.com", AssetType: "URL", InScope: false},
		{Platform: "bizone", Handle: "vk-play", ProgramName: "VK Play", Asset: "vkplay.ru", AssetType: "domain", InScope: true},
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := ListProgramTypeCounts()
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]ProgramTypeCounts{}
	for _, r := range rows {
		byKey[r.Platform+"|"+r.Handle] = r
	}
	acme := byKey["h1|acme"]
	if acme.Counts["web"] != 1 || acme.Counts["android"] != 1 || acme.Counts["ios"] != 2 || len(acme.Counts) != 3 {
		t.Fatalf("acme counts = %v (out-of-scope asset must not count)", acme.Counts)
	}
	if vk := byKey["bizone|vk-play"]; vk.ProgramName != "VK Play" || vk.Counts["web"] != 1 {
		t.Fatalf("bizone row = %+v", vk)
	}
}

func TestProgramMetricsAndAssetTermsSQLite(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "metrics.db"))
	programMetricsContract(t)
}

func TestProgramMetricsAndAssetTermsPostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	programMetricsContract(t)
}

func programMetricsContract(t *testing.T) {
	t.Helper()
	t.Setenv("AUTOAR_SILENT", "true")
	SetDB(nil)
	programMetricsReadyOn, programAssetsReadyOn = nil, nil
	t.Cleanup(func() { closeTestDB(); programMetricsReadyOn, programAssetsReadyOn = nil, nil })
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	mc, err := programMetricsDB()
	if err != nil {
		t.Fatal(err)
	}
	ac, err := programScopeAssetsDB()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DELETE FROM program_metrics`, `DELETE FROM program_asset_terms`, `DELETE FROM program_scope_assets`} {
		if err := mc.exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = ac

	eff, first := 99.0, 2.0
	resolved := 1050
	if err := SaveProgramMetrics(ProgramMetrics{Platform: "H1", Handle: "Acme", Source: "h1-graphql", Currency: "USD",
		BountyMin: 100, BountyMax: 15000, BountyTable: &BountyTable{Low: 200, Medium: 1500, High: 7000, Critical: 15000},
		ResponseEfficiency: &eff, FirstResponseHours: &first, ResolvedReports: &resolved}); err != nil {
		t.Fatal(err)
	}
	m, ok, err := GetProgramMetrics("h1", "acme")
	if err != nil || !ok || m.BountyMax != 15000 || m.BountyTable.Critical != 15000 || *m.ResponseEfficiency != 99 || *m.ResolvedReports != 1050 || m.FetchedAt == 0 {
		t.Fatalf("get metrics: %+v ok=%v err=%v", m, ok, err)
	}
	if m.TriageHours != nil {
		t.Fatal("unpublished value must stay nil")
	}
	all, _ := ListProgramMetrics()
	if _, ok := all["h1|acme"]; !ok || len(all) != 1 {
		t.Fatalf("list metrics: %v", all)
	}
	ages, _ := ProgramMetricsAge()
	if ages["h1|acme"] == 0 {
		t.Fatalf("ages: %v", ages)
	}

	if err := MergeProgramScopeInventory([]ProgramScopeAsset{
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "*.acme.com", AssetType: "WILDCARD", InScope: true},
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "com.acme.app", AssetType: "GOOGLE_PLAY_APP_ID", InScope: true},
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "123456", AssetType: "APPLE_STORE_APP_ID", InScope: true},
		{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "987654", AssetType: "APPLE_STORE_APP_ID", InScope: true},
		{Platform: "ywh", Handle: "shop", ProgramName: "Shop", Asset: "shop.example", AssetType: "web-application", InScope: true},
		{Platform: "bc", Handle: "noterms", ProgramName: "NoTerms", Asset: "x.example", AssetType: "website", InScope: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceProgramAssetTerms("h1", "ACME", []ProgramAssetTerm{
		{Asset: "*.acme.com", AssetType: "WILDCARD", Eligible: 1, MaxSeverity: "critical"},
		{Asset: "com.acme.app", AssetType: "GOOGLE_PLAY_APP_ID", Eligible: 0, MaxSeverity: "none"},
		{Asset: "123456", AssetType: "APPLE_STORE_APP_ID", Eligible: 1, MaxSeverity: "medium"},
		{Asset: "987654", AssetType: "APPLE_STORE_APP_ID", Eligible: 1, MaxSeverity: "high"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceProgramAssetTerms("ywh", "shop", []ProgramAssetTerm{{Asset: "shop.example", AssetType: "web-application", Eligible: 1, MaxBounty: 7000}}); err != nil {
		t.Fatal(err)
	}
	// Replacing drops the old set.
	if err := ReplaceProgramAssetTerms("ywh", "shop", []ProgramAssetTerm{{Asset: "shop.example", AssetType: "web-application", Eligible: 1, MaxBounty: 3500}}); err != nil {
		t.Fatal(err)
	}
	rows, err := ListProgramTypeCounts()
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]ProgramTypeCounts{}
	for _, r := range rows {
		by[r.Platform+"|"+r.Handle] = r
	}
	acme := by["h1|acme"]
	if !acme.TermsKnown || acme.Paid["web"] != 1 || acme.Paid["android"] != 0 || acme.Paid["ios"] != 2 {
		t.Fatalf("acme paid = %+v", acme)
	}
	if acme.MaxSeverity["ios"] != "high" || acme.MaxSeverity["web"] != "critical" || acme.MaxSeverity["android"] != "none" {
		t.Fatalf("acme severity = %v", acme.MaxSeverity)
	}
	if shop := by["ywh|shop"]; !shop.TermsKnown || shop.MaxBounty["web"] != 3500 || shop.Paid["web"] != 1 {
		t.Fatalf("shop = %+v", shop)
	}
	if nt := by["bc|noterms"]; nt.TermsKnown || len(nt.Paid) != 0 || nt.Counts["web"] != 1 {
		t.Fatalf("program without terms = %+v", nt)
	}
}
