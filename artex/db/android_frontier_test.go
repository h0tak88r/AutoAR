package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestNormalizeAndroidPackage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ raw, want string }{
		{"com.example.lab", "com.example.lab"},
		{" Com.Example.Lab ", "com.example.lab"},
		{"com.example.my_app2", "com.example.my_app2"},
	} {
		got, err := NormalizeAndroidPackage(tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("NormalizeAndroidPackage(%q) = %q, %v; want %q", tc.raw, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "single", "com..example", ".com.example", "com.example.", "com.1example.app", "com.ex-ample.app", "com.example.app/../x"} {
		if _, err := NormalizeAndroidPackage(bad); err == nil {
			t.Errorf("NormalizeAndroidPackage(%q) = nil error", bad)
		}
	}
}

func TestAppScopeAndHostScopePG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("app scope", "android scope probe", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()

	ts, err := as.AddOperatorScope(task.ID, "app", " Com.Example.Lab ", "authorized APK package")
	if err != nil {
		t.Fatal(err)
	}
	if ts.Kind != "app" || ts.Value != "com.example.lab" {
		t.Fatalf("app scope row = %+v", ts)
	}
	if ok, err := as.AppInDeclaredScope(task.ID, "com.example.lab"); err != nil || !ok {
		t.Fatalf("AppInDeclaredScope declared = %v, %v", ok, err)
	}
	if ok, err := as.AppInDeclaredScope(task.ID, "com.example.other"); err != nil || ok {
		t.Fatalf("AppInDeclaredScope other = %v, %v", ok, err)
	}
	if _, err := as.AddOperatorScope(task.ID, "app", "not-a-package", "bad"); err == nil {
		t.Fatal("invalid package accepted as app scope")
	}

	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.test", "declared root"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(task.ID, "ip", "10.20.0.0/24", "declared net"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"example.test", true},
		{"API.Example.Test.", true},
		{"a.b.example.test", true},
		{"evil-example.test", false},
		{"outside.example.org", false},
		{"10.20.0.7", true},
		{"10.20.1.7", false},
	} {
		got, err := as.HostInDeclaredScope(task.ID, tc.host)
		if err != nil || got != tc.want {
			t.Errorf("HostInDeclaredScope(%q) = %v, %v; want %v", tc.host, got, err, tc.want)
		}
	}

	// Auto scope rows never declare a root.
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "declared.test", "declared root"); err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTaskWithOptions("auto only", "auto scope probe", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	if err := d.Assets().AddAutoScope(other.ID, "subdomain", "auto.only.test", "", ""); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.Assets().HostInDeclaredScope(other.ID, "auto.only.test"); err != nil || ok {
		t.Fatalf("auto-only host in declared scope = %v, %v; want false", ok, err)
	}
}

func TestSeedAndroidFrontierCellsPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("android cells", "seed vectors", TaskCreateOptions{
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()

	cells := []AndroidFrontierCell{
		{Surface: "android:com.example.lab/.MainActivity", Vector: "activity", RiskArea: AndroidRiskExportedComponent, Actor: "app:external"},
		{Surface: "android:com.example.lab/.MainActivity", Vector: "deeplink", RiskArea: AndroidRiskDeeplink, Actor: "app:external", RequiresDevice: true},
		{Surface: "content://com.example.lab.data", Vector: "provider", RiskArea: AndroidRiskProviderAccess, Actor: "app:external", RequiresDevice: true},
		{Surface: "android:com.example.lab", Vector: "manifest", RiskArea: AndroidRiskInsecureConfig},
	}
	if _, _, _, err := as.IngestAndroidSurfaceCells(task.ID, "com.example.lab", cells, "surface sha256=abc", false); !errors.Is(err, ErrAndroidAppNotInDeclaredScope) {
		t.Fatalf("undeclared app seed err = %v, want ErrAndroidAppNotInDeclaredScope", err)
	}
	if _, err := as.AddOperatorScope(task.ID, "app", "com.example.lab", "authorized APK package"); err != nil {
		t.Fatal(err)
	}
	added, ledgerAdded, capped, err := as.IngestAndroidSurfaceCells(task.ID, "com.example.lab", cells, "surface sha256=abc", false)
	if err != nil || added != 4 || ledgerAdded != 4 || capped {
		t.Fatalf("ingest added=%d ledger=%d capped=%v err=%v", added, ledgerAdded, capped, err)
	}
	if n, err := as.CoverageEntryCount(task.ID); err != nil || n != 4 {
		t.Fatalf("ledger observations = %d, %v; want 4", n, err)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalCount != 4 || rep.OpenCount != 4 || rep.StaticOpenCount != 2 || rep.DeviceOpenCount != 2 || rep.BlockingOpenCount() != 2 {
		t.Fatalf("android frontier summary = %+v", rep)
	}
	added, ledgerAdded, capped, err = as.IngestAndroidSurfaceCells(task.ID, "com.example.lab", cells, "surface sha256=abc", false)
	if err != nil || added != 0 || ledgerAdded != 0 || capped {
		t.Fatalf("re-ingest added=%d ledger=%d capped=%v err=%v", added, ledgerAdded, capped, err)
	}

	// Goal-mode tasks do not receive frontier cells, even with a declared app.
	goalTask, err := d.CreateTaskWithOptions("goal android", "goal mode", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(goalTask.ID)
	if _, err := as.AddOperatorScope(goalTask.ID, "app", "com.example.lab", "authorized APK package"); err != nil {
		t.Fatal(err)
	}
	added, ledgerAdded, capped, err = as.IngestAndroidSurfaceCells(goalTask.ID, "com.example.lab", cells, "surface sha256=abc", false)
	if err != nil || added != 0 || ledgerAdded != 0 || capped {
		t.Fatalf("goal-mode ingest added=%d ledger=%d capped=%v err=%v", added, ledgerAdded, capped, err)
	}
}

func TestParseScopeInputRejectsAppForCompanyScopes(t *testing.T) {
	t.Parallel()
	if _, err := ParseScopeInput(ScopeInput{Kind: "app", Value: "com.example.lab"}); err == nil {
		t.Fatal("ParseScopeInput accepted app; company scope APIs expect a 400 rejection")
	}
}

func TestClampCoverageField(t *testing.T) {
	t.Parallel()
	if got := ClampCoverageField("short", 10); got != "short" {
		t.Fatalf("short field changed: %q", got)
	}
	long := strings.Repeat("a", 300)
	got := ClampCoverageField(long, 200)
	if n := len([]rune(got)); n != 200 {
		t.Fatalf("clamped length = %d, want 200: %q", n, got)
	}
	if !strings.Contains(got, "~") {
		t.Fatalf("clamped field has no hash suffix: %q", got)
	}
	if other := ClampCoverageField(long+"b", 200); other == got {
		t.Fatalf("distinct long values collapsed to %q", got)
	}
	if small := ClampCoverageField(long, 8); len(small) != 8 {
		t.Fatalf("small clamp = %q", small)
	}
}

func TestHostSubdomainScopeIsExactPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("subdomain exact", "host scope", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Assets().AddOperatorScope(task.ID, "subdomain", "app.example.test", "declared exact subdomain"); err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"app.example.test", true},
		{"x.app.example.test", false},
		{"example.test", false},
	} {
		got, err := as.HostInDeclaredScope(task.ID, tc.host)
		if err != nil || got != tc.want {
			t.Errorf("HostInDeclaredScope(%q) = %v, %v; want %v", tc.host, got, err, tc.want)
		}
	}
}

func TestAndroidProfileSeedsApiCellsNotApkCellsOnNetworkAssetsPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("android profile hosts", "backend API risk on network assets", TaskCreateOptions{
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()
	rootDomain := fmt.Sprintf("android-api-%d.test", task.ID)
	endpointURL := "https://api." + rootDomain + "/in"
	if _, err := as.AddOperatorScope(task.ID, "root_domain", rootDomain, "declared root"); err != nil {
		t.Fatal(err)
	}
	assetID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: endpointURL, Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1`, rootDomain) })
	if added, _, err := as.SeedFrontierAssetsInDeclaredScope(task.ID, []int64{assetID}); err != nil || added != 7 {
		t.Fatalf("SeedFrontierAssetsInDeclaredScope added=%d err=%v; want 7 backend API cells on endpoint", added, err)
	}
	// UpsertEndpoint also links the parent root_domain and subdomain host assets,
	// so RefreshFrontierFromTaskAssets seeds 7 API cells on each of those 2 hosts.
	if added, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil || added != 14 {
		t.Fatalf("RefreshFrontierFromTaskAssets added=%d err=%v; want 14 backend API cells on linked host assets", added, err)
	}
	if added, _, err := as.SeedFrontierAssetsInDeclaredScope(task.ID, []int64{assetID}); err != nil || added != 0 {
		t.Fatalf("SeedFrontierAssetsInDeclaredScope repeat added=%d err=%v; want no duplicate cells", added, err)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 30)
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalCount != 21 {
		t.Fatalf("network asset frontier total=%d (%+v), want 21 API cells across root_domain, subdomain and endpoint", rep.TotalCount, rep.TopUncovered)
	}
	wantSurfaces := map[string]bool{
		rootDomain:          true,
		"api." + rootDomain: true,
		endpointURL:         true,
	}
	seenBySurface := map[string]map[string]bool{}
	for _, c := range rep.TopUncovered {
		if !wantSurfaces[c.Surface] {
			t.Fatalf("unexpected API cell surface: %+v", c)
		}
		if seenBySurface[c.Surface] == nil {
			seenBySurface[c.Surface] = map[string]bool{}
		}
		seenBySurface[c.Surface][c.RiskArea] = true
	}
	for surf := range wantSurfaces {
		seen := seenBySurface[surf]
		for _, want := range []string{"route_discovery", "authn_authz", "idor_bola", "injection", "ssrf", "business_logic", "misconfig"} {
			if !seen[want] {
				t.Fatalf("network asset %q missing API risk area %q: %+v", surf, want, rep.TopUncovered)
			}
		}
		for _, apkOnly := range []string{AndroidRiskExportedComponent, AndroidRiskDeeplink, AndroidRiskProviderAccess, AndroidRiskInsecureConfig, AndroidRiskHardcodedSecret, AndroidRiskInsecureLogging, AndroidRiskInsecureStorage, AndroidRiskWeakCrypto, AndroidRiskWebview, AndroidRiskNativeCode} {
			if seen[apkOnly] {
				t.Fatalf("network asset %q got APK-only risk area %q: %+v", surf, apkOnly, rep.TopUncovered)
			}
		}
	}
}

func TestCustomRiskClassPreservedOnNonAndroidTaskPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("custom web crypto", "custom class must not be dropped", TaskCreateOptions{
		TaskMode:            TaskModeCoverage,
		CoverageRiskClasses: []string{AndroidRiskWeakCrypto},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.test", "declared root"); err != nil {
		t.Fatal(err)
	}
	assetID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://api.example.test/tls", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if added, _, err := as.SeedFrontierAssetsInDeclaredScope(task.ID, []int64{assetID}); err != nil || added != 1 {
		t.Fatalf("SeedFrontierAssetsInDeclaredScope added=%d err=%v, want 1", added, err)
	}
	assetID2, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://api.example.test/jwt", Method: "GET", TaskID: task.ID})
	if err != nil || assetID2 <= 0 {
		t.Fatalf("UpsertEndpoint 2: id=%d err=%v", assetID2, err)
	}
	if added, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil || added < 1 {
		t.Fatalf("RefreshFrontierFromTaskAssets added=%d err=%v, want >= 1", added, err)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	seenTLS, seenJWT := false, false
	for _, c := range rep.TopUncovered {
		if c.RiskArea != AndroidRiskWeakCrypto {
			t.Fatalf("unexpected risk_area %q on custom weak_crypto task: %+v", c.RiskArea, c)
		}
		if c.Surface == "https://api.example.test/tls" {
			seenTLS = true
		}
		if c.Surface == "https://api.example.test/jwt" {
			seenJWT = true
		}
	}
	if !seenTLS || !seenJWT {
		t.Fatalf("expected custom weak_crypto cells for both endpoints, got %+v", rep.TopUncovered)
	}
}

func TestAndroidFrontierCapDoesNotOrphanLedgerPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("android cap", "cap must not orphan ledger", TaskCreateOptions{
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "app", "com.example.lab", "authorized APK package"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, requires_device, state)
SELECT $1, 'android:com.example.lab/.Pad' || g, 'exported_component', 'app:external', 'activity', false, 'untested'
FROM generate_series(1, $2::int) g`, task.ID, MaxFrontierCellsPerTask); err != nil {
		t.Fatal(err)
	}
	added, ledgerAdded, capped, err := as.IngestAndroidSurfaceCells(task.ID, "com.example.lab", []AndroidFrontierCell{{
		Surface: "android:com.example.lab/.New", Vector: "activity", RiskArea: AndroidRiskExportedComponent, Actor: "app:external",
	}}, "evidence", false)
	if err != nil || added != 0 || ledgerAdded != 0 || !capped {
		t.Fatalf("capped ingest added=%d ledger=%d capped=%v err=%v", added, ledgerAdded, capped, err)
	}
	var ledger int
	if err := d.QueryRow(`SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1`, task.ID).Scan(&ledger); err != nil {
		t.Fatal(err)
	}
	if ledger != 0 {
		t.Fatalf("capped ingest left %d orphan ledger rows", ledger)
	}
}

// A capped candidate batch keeps its omission marker even when deduplication
// stores far fewer rows than the cap.
func TestAndroidFrontierCandidatesOmittedPersistsAcrossDedupPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("android omitted", "dedup must keep the omission marker", TaskCreateOptions{
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "app", "com.example.lab", "authorized APK package"); err != nil {
		t.Fatal(err)
	}
	cells := make([]AndroidFrontierCell, MaxFrontierCellsPerTask+1)
	for i := range cells {
		cells[i] = AndroidFrontierCell{
			Surface: "content://com.example.lab.data", Vector: "provider",
			RiskArea: AndroidRiskProviderAccess, Actor: "app:external", RequiresDevice: true,
		}
	}
	added, ledgerAdded, capped, err := as.IngestAndroidSurfaceCells(task.ID, "com.example.lab", cells, "evidence", true)
	if err != nil || added != 1 || ledgerAdded != 1 || !capped {
		t.Fatalf("omitted ingest added=%d ledger=%d capped=%v err=%v", added, ledgerAdded, capped, err)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalCount != 1 || !rep.CandidatesOmitted || !rep.Capped {
		t.Fatalf("summary lost the omission state: %+v", rep)
	}
}
