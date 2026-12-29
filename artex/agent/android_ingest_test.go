package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/android"
	"github.com/Autumn-27/artex/db"
)

func TestAndroidSurfaceCellsVectorsAndDeviceFlag(t *testing.T) {
	t.Parallel()
	yes := true
	surf := &android.Surface{
		App: android.AppInfo{Package: "com.example.lab", Debuggable: &yes},
		Components: []android.Component{
			{
				Type: "activity", Name: "com.example.lab.MainActivity", ExportedEffective: true,
				IntentFilters: []android.IntentFilter{{Data: []android.DataSpec{{Scheme: "lab", Host: "open"}}}},
			},
			{Type: "service", Name: "com.example.lab.InternalService", ExportedEffective: false},
			{Type: "provider", Name: "com.example.lab.DataProvider", ExportedEffective: true, Authorities: []string{"com.example.lab.data"}},
		},
		Secrets: []android.SecretRef{
			{Kind: "google_api_key"},
			{Kind: "google_api_key"},
			{Kind: "jwt"},
		},
	}
	cells, capped := androidSurfaceCells(surf, "com.example.lab", 42, "")
	if capped {
		t.Fatal("small surface hit the candidate cap")
	}
	type key struct{ surface, vector, risk, actor string }
	got := map[key]db.AndroidFrontierCell{}
	for _, c := range cells {
		k := key{c.Surface, c.Vector, c.RiskArea, c.Actor}
		if _, dup := got[k]; dup {
			t.Fatalf("duplicate cell %+v", c)
		}
		got[k] = c
	}
	want := []db.AndroidFrontierCell{
		{Surface: "android:com.example.lab/.MainActivity", Vector: "activity", RiskArea: db.AndroidRiskExportedComponent, Actor: "app:external", AssetID: 42},
		{Surface: "android:com.example.lab/.MainActivity", Vector: "deeplink", RiskArea: db.AndroidRiskDeeplink, Actor: "app:external", RequiresDevice: true, AssetID: 42},
		{Surface: "android:com.example.lab/.DataProvider", Vector: "provider", RiskArea: db.AndroidRiskExportedComponent, Actor: "app:external", AssetID: 42},
		{Surface: "content://com.example.lab.data", Vector: "provider", RiskArea: db.AndroidRiskProviderAccess, Actor: "app:external", RequiresDevice: true, AssetID: 42},
		{Surface: "android:com.example.lab", Vector: "manifest", RiskArea: db.AndroidRiskInsecureConfig, AssetID: 42},
		{Surface: "android:com.example.lab", Vector: "secret:google_api_key", RiskArea: db.AndroidRiskHardcodedSecret, AssetID: 42},
		{Surface: "android:com.example.lab", Vector: "secret:jwt", RiskArea: db.AndroidRiskHardcodedSecret, AssetID: 42},
		{Surface: "android:com.example.lab", Vector: "runtime:logging", RiskArea: db.AndroidRiskInsecureLogging, RequiresDevice: true, AssetID: 42},
		{Surface: "android:com.example.lab", Vector: "runtime:storage", RiskArea: db.AndroidRiskInsecureStorage, RequiresDevice: true, AssetID: 42},
		{Surface: "android:com.example.lab", Vector: "static:crypto", RiskArea: db.AndroidRiskWeakCrypto, AssetID: 42},
		{Surface: "android:com.example.lab", Vector: "runtime:webview", RiskArea: db.AndroidRiskWebview, RequiresDevice: true, AssetID: 42},
		{Surface: "android:com.example.lab", Vector: "static:secrets", RiskArea: db.AndroidRiskHardcodedSecret, AssetID: 42},
	}
	if len(got) != len(want) {
		t.Fatalf("cells = %d, want %d: %+v", len(got), len(want), cells)
	}
	for _, w := range want {
		k := key{w.Surface, w.Vector, w.RiskArea, w.Actor}
		c, ok := got[k]
		if !ok {
			t.Fatalf("missing cell %+v in %+v", w, cells)
		}
		if c.RequiresDevice != w.RequiresDevice || c.AssetID != w.AssetID {
			t.Fatalf("cell %+v = %+v, want %+v", k, c, w)
		}
	}

	// No risky flags and no secrets -> only the generic app-level review cells.
	clean, _ := androidSurfaceCells(&android.Surface{App: android.AppInfo{Package: "com.example.lab"}}, "com.example.lab", 1, "shell")
	if len(clean) != 5 {
		t.Fatalf("clean app produced %d cells, want 5 generic review cells: %+v", len(clean), clean)
	}
	wantClean := map[string]bool{
		db.AndroidRiskInsecureLogging + "|runtime:logging": true,
		db.AndroidRiskInsecureStorage + "|runtime:storage": true,
		db.AndroidRiskWeakCrypto + "|static:crypto":        true,
		db.AndroidRiskWebview + "|runtime:webview":         true,
		db.AndroidRiskHardcodedSecret + "|static:secrets":  true,
	}
	for _, c := range clean {
		if !wantClean[c.RiskArea+"|"+c.Vector] || c.Actor != "" || c.Surface != "android:com.example.lab" {
			t.Fatalf("unexpected generic review cell: %+v", c)
		}
	}

	// Native libraries add static:native (native_code), and TrustUserCerts triggers manifest (insecure_config).
	withNativeAndUserCA, _ := androidSurfaceCells(&android.Surface{
		App:             android.AppInfo{Package: "com.example.native"},
		NetworkSecurity: []android.NetworkSecurityConfig{{File: "res/xml/nsc.xml", TrustUserCerts: true}},
		NativeLibs:      []android.FileRef{{Path: "lib/arm64-v8a/libcrypto.so", Size: 1024}},
	}, "com.example.native", 7, "")
	foundNative, foundManifest := false, false
	for _, c := range withNativeAndUserCA {
		if c.RiskArea == db.AndroidRiskNativeCode && c.Vector == "static:native" && !c.RequiresDevice && c.Actor == "" {
			foundNative = true
		}
		if c.RiskArea == db.AndroidRiskInsecureConfig && c.Vector == "manifest" && !c.RequiresDevice {
			foundManifest = true
		}
	}
	if !foundNative || !foundManifest {
		t.Fatalf("expected static:native and manifest cells for native+userCA app, got %+v", withNativeAndUserCA)
	}
}

func TestAndroidEndpointURL(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw      string
		endpoint string
		host     string
		ok       bool
	}{
		{"https://user:pass@API.Example.test:443/v1/orders?token=secret#frag", "https://api.example.test/v1/orders", "api.example.test", true},
		{"http://api.example.test:80", "http://api.example.test/", "api.example.test", true},
		{"https://api.example.test:8443/v1/login?next=/x", "https://api.example.test:8443/v1/login", "api.example.test", true},
		{"https://[2001:db8::1]:8443/a/b", "https://[2001:db8::1]:8443/a/b", "2001:db8::1", true},
		{"ftp://api.example.test/x", "", "", false},
		{"not a url", "", "", false},
	}
	for _, tc := range cases {
		endpoint, host, ok := androidEndpointURL(tc.raw)
		if endpoint != tc.endpoint || host != tc.host || ok != tc.ok {
			t.Errorf("androidEndpointURL(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.raw, endpoint, host, ok, tc.endpoint, tc.host, tc.ok)
		}
	}
}

func TestAndroidFrontierHashForFact(t *testing.T) {
	t.Parallel()
	if got := androidFrontierHashForFact(true, false, "abc"); got != "abc" {
		t.Fatalf("seeded uncapped hash = %q, want abc", got)
	}
	for _, tc := range []struct {
		seeded, capped bool
	}{
		{false, false},
		{false, true},
		{true, true},
	} {
		if got := androidFrontierHashForFact(tc.seeded, tc.capped, "abc"); got != "" {
			t.Fatalf("seeded=%v capped=%v hash = %q, want empty", tc.seeded, tc.capped, got)
		}
	}
}

func TestAndroidNetworkConfigRiskyDebugOverrides(t *testing.T) {
	t.Parallel()
	if !androidNetworkConfigRisky([]android.NetworkSecurityConfig{{DebugTrustUserCerts: true}}, true) {
		t.Fatal("debuggable app with debug-overrides user CA must be risky")
	}
	if androidNetworkConfigRisky([]android.NetworkSecurityConfig{{DebugTrustUserCerts: true}}, false) {
		t.Fatal("non-debuggable app with only debug-overrides user CA must not be risky")
	}
	if !androidNetworkConfigRisky([]android.NetworkSecurityConfig{{TrustUserCerts: true}}, false) {
		t.Fatal("base/domain user CA trust must be risky even when not debuggable")
	}
}

func TestAndroidValidSHA256(t *testing.T) {
	t.Parallel()
	valid := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if !androidValidSHA256(valid) || !androidValidSHA256(strings.ToUpper(valid)) {
		t.Fatal("valid SHA-256 rejected")
	}
	for _, bad := range []string{"", "abc", strings.Repeat("z", 64), strings.Repeat("a", 63), strings.Repeat("a", 65)} {
		if androidValidSHA256(bad) {
			t.Errorf("invalid SHA-256 accepted: %q", bad)
		}
	}
}

func TestAndroidSurfaceCellsClampAndCap(t *testing.T) {
	t.Parallel()
	pkg := "com." + strings.Repeat("a", 190) + ".app"
	if len(pkg) > 200 {
		t.Fatalf("test package too long: %d", len(pkg))
	}
	longName := pkg + "." + strings.Repeat("Component", 60)
	surf := &android.Surface{
		App: android.AppInfo{Package: pkg},
		Components: []android.Component{
			{Type: "activity", Name: longName, ExportedEffective: true},
			{Type: "provider", Name: pkg + ".P", ExportedEffective: true, Authorities: []string{strings.Repeat("authority", 60)}},
		},
	}
	cells, _ := androidSurfaceCells(surf, pkg, 1, "app:"+strings.Repeat("x", 400))
	if len(cells) < 3 {
		t.Fatalf("cells = %d, want at least 3", len(cells))
	}
	for _, c := range cells {
		if n := len([]rune(c.Surface)); n > db.MaxCoverageSurface {
			t.Fatalf("surface length %d > %d: %q", n, db.MaxCoverageSurface, c.Surface)
		}
		if n := len([]rune(c.Vector)); n > db.MaxCoverageVector {
			t.Fatalf("vector length %d > %d: %q", n, db.MaxCoverageVector, c.Vector)
		}
		if n := len([]rune(c.Actor)); n > db.MaxCoverageActor {
			t.Fatalf("actor length %d > %d", n, db.MaxCoverageActor)
		}
	}

	yes := true
	many := &android.Surface{
		App:        android.AppInfo{Package: "com.example.many", Debuggable: &yes},
		NativeLibs: []android.FileRef{{Path: "lib/arm64-v8a/libcore.so", Size: 2048}},
	}
	for i := 0; i < db.MaxFrontierCellsPerTask+500; i++ {
		many.Components = append(many.Components, android.Component{
			Type: "activity", Name: fmt.Sprintf("com.example.many.C%d", i), ExportedEffective: true,
		})
	}
	cappedCells, hitCap := androidSurfaceCells(many, "com.example.many", 1, "")
	if len(cappedCells) != db.MaxFrontierCellsPerTask || !hitCap {
		t.Fatalf("cell cap = %d, hitCap = %v, want %d and true", len(cappedCells), hitCap, db.MaxFrontierCellsPerTask)
	}
	// App-level config, native and generic review cells must survive component capping.
	seenAppVectors := map[string]bool{}
	for _, c := range cappedCells {
		if c.Surface == "android:com.example.many" {
			seenAppVectors[c.RiskArea+"|"+c.Vector] = true
		}
	}
	for _, want := range []string{
		db.AndroidRiskInsecureConfig + "|manifest",
		db.AndroidRiskNativeCode + "|static:native",
		db.AndroidRiskInsecureLogging + "|runtime:logging",
		db.AndroidRiskInsecureStorage + "|runtime:storage",
		db.AndroidRiskWeakCrypto + "|static:crypto",
		db.AndroidRiskWebview + "|runtime:webview",
		db.AndroidRiskHardcodedSecret + "|static:secrets",
	} {
		if !seenAppVectors[want] {
			t.Fatalf("capped APK dropped app-level cell %q", want)
		}
	}
}

func makeAndroidIngestFactNode(t *testing.T, id int64, detail map[string]any) *db.Node {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"summary": androidSurfaceIngestSummaryPrefix + " 2 exported components, 6 frontier candidates, 3 hosts classified",
		"detail":  quotedJSON(detail),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &db.Node{ID: id, Kind: db.KindFact, Payload: payload}
}

func TestAndroidSurfaceIngestShortCircuitRules(t *testing.T) {
	t.Parallel()
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)
	hashV1 := strings.Repeat("1", 64)
	hashV2 := strings.Repeat("2", 64)
	epHashA := strings.Repeat("e", 64)
	epHashB := strings.Repeat("f", 64)

	seededNode := makeAndroidIngestFactNode(t, 10, map[string]any{
		"package": "com.example.lab", "apk_sha256": shaA, "actor": androidExternalActor,
		"app_asset_id": 42, "frontier_seeded": true, "frontier_hash": hashV2, "frontier_candidates": 11,
		"endpoints_synced": true, "endpoints_hash": epHashA,
		"hosts_in_scope": 1, "hosts_third_party_intel": 2, "hosts_out_of_scope_intel": 1,
	})
	unsyncedEndpointsNode := makeAndroidIngestFactNode(t, 13, map[string]any{
		"package": "com.example.lab", "apk_sha256": shaA, "actor": androidExternalActor,
		"app_asset_id": 42, "frontier_seeded": true, "frontier_hash": hashV2, "frontier_candidates": 11,
		"hosts_in_scope": 1, "hosts_third_party_intel": 2, "hosts_out_of_scope_intel": 1,
	})
	legacySeededNode := makeAndroidIngestFactNode(t, 9, map[string]any{
		"package": "com.example.lab", "apk_sha256": shaA, "actor": androidExternalActor,
		"app_asset_id": 42, "frontier_seeded": true, "frontier_candidates": 6,
		"hosts_in_scope": 1, "hosts_third_party_intel": 2, "hosts_out_of_scope_intel": 1,
	})
	olderHashNode := makeAndroidIngestFactNode(t, 12, map[string]any{
		"package": "com.example.lab", "apk_sha256": shaA, "actor": androidExternalActor,
		"app_asset_id": 42, "frontier_seeded": true, "frontier_hash": hashV1, "frontier_candidates": 11,
		"hosts_in_scope": 1, "hosts_third_party_intel": 2, "hosts_out_of_scope_intel": 1,
	})
	unseededNode := makeAndroidIngestFactNode(t, 11, map[string]any{
		"package": "com.example.lab", "apk_sha256": shaA, "actor": androidExternalActor,
		"app_asset_id": 42, "frontier_seeded": false,
		"hosts_in_scope": 1, "hosts_third_party_intel": 2, "hosts_out_of_scope_intel": 1,
	})

	// 1. Identical (package, apk_sha256, actor, frontier_hash, endpoints_hash) already seeded -> short-circuit.
	prior, ok := matchPriorAndroidSurfaceIngest([]*db.Node{seededNode}, "com.example.lab", shaA, androidExternalActor, hashV2, epHashA)
	if !ok || prior.AppAssetID != 42 || prior.HostsThirdPartyIntel != 2 {
		t.Fatalf("expected prior match, got ok=%v meta=%+v", ok, prior)
	}
	if !shouldShortCircuitAndroidIngest(prior, ok, true, true, 11, hashV2, false, epHashA) {
		t.Fatal("expected short-circuit for identical seeded APK with matching frontier_hash and endpoints_hash")
	}
	if shouldShortCircuitAndroidIngest(prior, ok, true, true, 11, hashV2, false, epHashB) {
		t.Fatal("changed eligible endpoint set (different endpoints_hash) must not short-circuit")
	}
	if shouldShortCircuitAndroidIngest(prior, ok, true, true, 11, hashV2, true, epHashA) {
		t.Fatal("capped candidate enumeration must not short-circuit")
	}
	// Pre-endpoint or failed-endpoint fact with matching frontier_hash must not
	// short-circuit when in-scope endpoints are present, but still short-circuits
	// when the APK has no in-scope endpoints.
	priorUnsynced, ok := matchPriorAndroidSurfaceIngest([]*db.Node{unsyncedEndpointsNode}, "com.example.lab", shaA, androidExternalActor, hashV2, epHashA)
	if !ok || shouldShortCircuitAndroidIngest(priorUnsynced, ok, true, true, 11, hashV2, false, epHashA) {
		t.Fatalf("unsynced endpoints must not short-circuit when in-scope URLs exist: ok=%v meta=%+v", ok, priorUnsynced)
	}
	if !shouldShortCircuitAndroidIngest(priorUnsynced, ok, true, true, 11, hashV2, false, "") {
		t.Fatal("fact with no in-scope URLs should still short-circuit")
	}

	// 2. Legacy pre-upgrade fact (no frontier_hash) or stale frontier_hash must NOT short-circuit
	// so newly introduced frontier cells are reconciled.
	priorLegacy, ok := matchPriorAndroidSurfaceIngest([]*db.Node{legacySeededNode}, "com.example.lab", shaA, androidExternalActor, hashV2, "")
	if !ok || shouldShortCircuitAndroidIngest(priorLegacy, ok, true, true, 11, hashV2, false, "") {
		t.Fatalf("legacy pre-upgrade ingest fact must trigger reconciliation, ok=%v meta=%+v", ok, priorLegacy)
	}
	priorOldHash, ok := matchPriorAndroidSurfaceIngest([]*db.Node{olderHashNode}, "com.example.lab", shaA, androidExternalActor, hashV2, "")
	if !ok || shouldShortCircuitAndroidIngest(priorOldHash, ok, true, true, 11, hashV2, false, "") {
		t.Fatalf("stale frontier_hash must trigger reconciliation, ok=%v meta=%+v", ok, priorOldHash)
	}

	// 3. Different APK SHA-256 -> must NOT short-circuit.
	if _, ok := matchPriorAndroidSurfaceIngest([]*db.Node{seededNode}, "com.example.lab", shaB, androidExternalActor, hashV2, epHashA); ok {
		t.Fatal("different APK SHA-256 must not match prior ingestion")
	}

	// 4. Different actor -> must NOT short-circuit.
	if _, ok := matchPriorAndroidSurfaceIngest([]*db.Node{seededNode}, "com.example.lab", shaA, "app:com.other", hashV2, epHashA); ok {
		t.Fatal("different actor must not match prior ingestion")
	}

	// 5. Prior run had frontier_skipped (frontier_seeded=false):
	//    - Still short-circuits while app scope is not declared or in goal mode.
	//    - Does NOT short-circuit once app scope is declared in coverage mode,
	//      allowing first-time frontier seeding!
	priorUnseeded, ok := matchPriorAndroidSurfaceIngest([]*db.Node{unseededNode}, "com.example.lab", shaA, androidExternalActor, hashV2, "")
	if !ok {
		t.Fatal("expected match on unseeded prior node")
	}
	if !shouldShortCircuitAndroidIngest(priorUnseeded, ok, true, false, 11, hashV2, false, "") {
		t.Fatal("expected short-circuit when app scope is still undeclared")
	}
	if !shouldShortCircuitAndroidIngest(priorUnseeded, ok, false, true, 11, hashV2, false, "") {
		t.Fatal("expected short-circuit in goal mode")
	}
	if shouldShortCircuitAndroidIngest(priorUnseeded, ok, true, true, 11, hashV2, false, "") {
		t.Fatal("must not short-circuit when app scope was just added after frontier_skipped")
	}

	// 6. When legacy, unseeded, unsynced and reconciled facts all exist, matchPrior prefers the reconciled synced one.
	priorAll, ok := matchPriorAndroidSurfaceIngest([]*db.Node{unseededNode, legacySeededNode, unsyncedEndpointsNode, seededNode}, "com.example.lab", shaA, androidExternalActor, hashV2, epHashA)
	if !ok || !shouldShortCircuitAndroidIngest(priorAll, ok, true, true, 11, hashV2, false, epHashA) {
		t.Fatalf("expected reconciled synced fact to win over earlier facts: ok=%v meta=%+v", ok, priorAll)
	}
}
