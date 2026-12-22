package bbcatalog

import (
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	bbscope "github.com/sw33tLie/bbscope/pkg/scope"
)

func TestPlatformProgramScopeAssetsKeepsRawTypesAndMergesAccounts(t *testing.T) {
	programs := []bbscope.ProgramData{
		{Url: "https://hackerone.com/acme", InScope: []bbscope.ScopeElement{
			{Target: "com.acme.ios", Category: "APPLE_STORE_APP_ID"},
			{Target: "App.Acme.com", Category: "URL"},
			{Target: "installer.exe", Category: "DOWNLOADABLE_EXECUTABLES"},
		}},
		{Url: "https://hackerone.com/acme", InScope: []bbscope.ScopeElement{
			{Target: "app.acme.com", Category: "URL"},
		}, OutOfScope: []bbscope.ScopeElement{
			{Target: "APP.ACME.COM", Category: "URL"},
		}},
	}
	vis := map[string]map[string]bool{"acme": {"label-b": true, "label-a": true}}
	assets := platformProgramScopeAssets("h1", programs, vis)
	if len(assets) != 3 {
		t.Fatalf("raw inventory has %d assets, want 3: %+v", len(assets), assets)
	}
	byType := map[string]db.ProgramScopeAsset{}
	for _, a := range assets {
		byType[a.TypeClass] = a
		if !reflect.DeepEqual(a.Accounts, []string{"label-a", "label-b"}) {
			t.Errorf("accounts for %s = %v", a.Asset, a.Accounts)
		}
	}
	if a := byType[db.ProgramAssetIOS]; a.AssetType != "APPLE_STORE_APP_ID" || a.Asset != "com.acme.ios" {
		t.Errorf("iOS raw asset was dropped or lost its type: %+v", a)
	}
	if a := byType[db.ProgramAssetDesktop]; a.Asset != "installer.exe" {
		t.Errorf("desktop raw asset was dropped: %+v", a)
	}
	if a := byType[db.ProgramAssetWeb]; a.InScope {
		t.Errorf("explicit OOS duplicate must win: %+v", a)
	}
}

func TestPlatformProgramScopeAssetsCanonicalizesWebKeysOnly(t *testing.T) {
	programs := []bbscope.ProgramData{{Url: "https://hackerone.com/acme", InScope: []bbscope.ScopeElement{
		{Target: "https://API.Acme.com:8443/v1", Category: "URL"},
		{Target: "api.acme.com", Category: "URL"},
		{Target: "https://github.com/acme/repo", Category: "SOURCE_CODE"},
		{Target: "github.com", Category: "SOURCE_CODE"},
	}}}
	assets := platformProgramScopeAssets("h1", programs, nil)
	if len(assets) != 3 {
		t.Fatalf("canonical web/source inventory has %d assets, want 3: %+v", len(assets), assets)
	}
	var web int
	for _, asset := range assets {
		if asset.TypeClass == db.ProgramAssetWeb {
			web++
			if asset.Asset != "https://API.Acme.com:8443/v1" || asset.AssetType != "URL" {
				t.Fatalf("web canonicalization changed raw display fields: %+v", asset)
			}
		}
	}
	if web != 1 {
		t.Fatalf("raw URL and host-form web assets produced %d rows, want 1", web)
	}
}

func TestReplaceProgramScopeSourceShrinkGuardPostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	db.SetDB(nil)
	t.Cleanup(func() { db.Close(); db.SetDB(nil) })
	t.Setenv("AUTOAR_SILENT", "true")
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	t.Setenv("CATALOG_SYNC_FORCE", "")
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	platform := fmt.Sprintf("pg-guard-%d", time.Now().UnixNano())
	assets := []db.ProgramScopeAsset{{Asset: "a.test"}, {Asset: "b.test"}, {Asset: "c.test"}, {Asset: "d.test"}}
	for i := range assets {
		assets[i].Platform, assets[i].Handle, assets[i].AssetType = platform, "acme", "URL"
		assets[i].InScope = true
	}
	if err := db.ReplaceProgramScopeInventory(platform, assets); err != nil {
		t.Fatal(err)
	}

	res := SyncResult{Sources: map[string]int{}}
	replaceProgramScopeSource(platform, assets[:1], &res)
	if len(res.Errors) == 0 {
		t.Fatal("a 75% asset loss must be reported and rejected")
	}
	if n, err := db.CountProgramScopeInventory(platform); err != nil || n != 4 {
		t.Fatalf("rejected shrink changed current count to %d, %v", n, err)
	}

	res = SyncResult{Sources: map[string]int{}}
	replaceProgramScopeSource(platform, assets[:2], &res)
	if len(res.Errors) != 0 {
		t.Fatalf("50%% replacement is allowed: %v", res.Errors)
	}
	if n, err := db.CountProgramScopeInventory(platform); err != nil || n != 2 {
		t.Fatalf("accepted replacement current count = %d, %v", n, err)
	}

	t.Setenv("CATALOG_SYNC_FORCE", "true")
	res = SyncResult{Sources: map[string]int{}}
	replaceProgramScopeSource(platform, nil, &res)
	if len(res.Errors) == 0 {
		t.Fatal("force must never authorize an empty inventory wipe")
	}
	if n, _ := db.CountProgramScopeInventory(platform); n != 2 {
		t.Fatalf("empty forced fetch changed current count to %d", n)
	}
	res = SyncResult{Sources: map[string]int{}}
	replaceProgramScopeSource(platform, assets[:1], &res)
	if len(res.Errors) != 0 {
		t.Fatalf("forced non-empty replacement failed: %v", res.Errors)
	}
	if n, _ := db.CountProgramScopeInventory(platform); n != 1 {
		t.Fatalf("forced replacement current count = %d, want 1", n)
	}
}
