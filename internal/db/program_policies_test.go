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
	t.Cleanup(func() { SetDB(nil); programPoliciesReadyOn, programAssetsReadyOn = nil, nil })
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
