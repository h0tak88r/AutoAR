package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/android"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func manyAndroidSources() []string {
	out := make([]string, 0, 30)
	for i := 0; i < 30; i++ {
		out = append(out, fmt.Sprintf("res/source_%02d.xml", i))
	}
	return out
}

func androidTestSurface() android.Surface {
	yes, no := true, false
	return android.Surface{
		Schema: android.SchemaVersion,
		APK:    android.APKInfo{SHA256: "not-a-sha", Size: 1234},
		App: android.AppInfo{
			Package: "com.example.lab", Label: "Artex Lab", Debuggable: &yes, AllowBackup: &no,
		},
		Components: []android.Component{
			{
				Type: "activity", Name: "com.example.lab.MainActivity", ExportedEffective: true,
				IntentFilters: []android.IntentFilter{{Actions: []string{"android.intent.action.VIEW"}, Data: []android.DataSpec{{Scheme: "lab", Host: "open"}}}},
			},
			{Type: "provider", Name: "com.example.lab.DataProvider", ExportedEffective: true, Authorities: []string{"com.example.lab.data"}},
			{Type: "service", Name: "com.example.lab.InternalService", ExportedEffective: false},
		},
		Hosts: []android.HostRef{
			{Host: "API.example.test", Sources: []string{"classes.dex"}},
			{Host: "firebaseio.com", ThirdParty: true, Sources: append([]string{"classes.dex", "classes.dex"}, manyAndroidSources()...)},
			{Host: "outside.example.org", Sources: []string{"classes.dex"}},
		},
		URLs: []string{
			"https://api.example.test/v1/orders?token=secret#frag",
			"https://api.example.test/v1/login",
			"https://firebaseio.com/collect",
			"https://outside.example.org/api",
		},
		Secrets: []android.SecretRef{
			{Kind: "google_api_key", Preview: "AIza...abcd", SHA256: "aa", Sources: []string{"res/values.xml"}},
		},
	}
}

func TestIngestAndroidSurfacePG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("android ingest", "static APK surface", db.TaskCreateOptions{
		TaskMode:        db.TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE (type='subdomain' AND domain='api.example.test') OR (type='endpoint' AND url IN ('https://api.example.test/v1/orders','https://api.example.test/v1/login'))`)
	})
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "app", "com.example.lab", "authorized APK package"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.test", "declared root"); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "worker-1")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(as, d.Companies())

	dir := t.TempDir()
	surfacePath := filepath.Join(dir, "android_surface.json")
	surf := androidTestSurface()
	raw, _ := json.Marshal(surf)
	if err := os.WriteFile(surfacePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	call := func(ts *ToolSet, file string) (map[string]any, actool.Result) {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"path": file})
		res, err := ts.ingestAndroidSurface().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(res.Flatten()), &out)
		return out, res
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := d.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	first, res := call(tsx, "android_surface.json")
	if res.IsError {
		t.Fatalf("first ingestion failed: %s", res.Flatten())
	}
	if first["package"] != "com.example.lab" || first["app_in_declared_scope"] != true || first["coverage_mode"] != true || first["already_ingested"] != false {
		t.Fatalf("first result = %s", res.Flatten())
	}
	if first["app_asset_id"] == nil || first["app_asset_id"].(float64) <= 0 {
		t.Fatalf("missing app asset id: %s", res.Flatten())
	}
	if first["exported_components"] != 2.0 || first["frontier_candidates"] != 11.0 || first["frontier_cells_added"] != 11.0 || first["ledger_entries_added"] != 11.0 || first["frontier_capped"] != false {
		t.Fatalf("frontier counters = %s", res.Flatten())
	}
	if first["hosts_in_scope"] != 1.0 || first["endpoints_in_scope"] != 2.0 || first["hosts_third_party_intel"] != 1.0 || first["hosts_out_of_scope_intel"] != 1.0 || first["assets_written"] != 3.0 {
		t.Fatalf("host/endpoint counters = %s", res.Flatten())
	}
	if n := count(`SELECT count(*) FROM assets WHERE type='app' AND bundle_id='com.example.lab' AND $1 = ANY(task_ids)`, task.ID); n != 1 {
		t.Fatalf("app asset count = %d", n)
	}
	if n := count(`SELECT count(*) FROM assets WHERE type='subdomain' AND domain='api.example.test'`); n != 1 {
		t.Fatalf("in-scope host asset count = %d", n)
	}
	if n := count(`SELECT count(*) FROM assets WHERE type='endpoint' AND method='UNKNOWN' AND url IN ('https://api.example.test/v1/orders','https://api.example.test/v1/login')`); n != 2 {
		t.Fatalf("in-scope endpoint asset count = %d", n)
	}
	if n := count(`SELECT count(*) FROM assets WHERE type='endpoint' AND (url LIKE '%firebaseio%' OR url LIKE '%outside.example.org%')`); n != 0 {
		t.Fatalf("out-of-scope/third-party endpoints became assets: %d", n)
	}
	if n := count(`SELECT count(*) FROM assets WHERE domain IN ('firebaseio.com','outside.example.org')`); n != 0 {
		t.Fatalf("out-of-scope hosts became assets: %d", n)
	}
	if n := count(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND domain IN ('firebaseio.com','outside.example.org')`, task.ID); n != 0 {
		t.Fatalf("out-of-scope hosts reached task_scope: %d", n)
	}
	if n := count(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'summary' LIKE '%firebaseio.com%' AND payload->>'source'='third_party_intel'`, task.ExplorationID); n != 1 {
		t.Fatalf("third-party host intel fact count = %d", n)
	}
	var rawDetail string
	if err := d.QueryRow(`SELECT payload->>'detail' FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'summary' LIKE '%firebaseio.com%'`, task.ExplorationID).Scan(&rawDetail); err != nil {
		t.Fatal(err)
	}
	detailJSON, err := strconv.Unquote(rawDetail)
	if err != nil {
		t.Fatalf("fact detail is not a quoted string: %v", err)
	}
	var detail struct {
		Sources []string `json:"sources"`
	}
	if err := json.Unmarshal([]byte(detailJSON), &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.Sources) != androidIngestMaxHostSources {
		t.Fatalf("bound host sources = %d, want %d", len(detail.Sources), androidIngestMaxHostSources)
	}
	seenSources := map[string]bool{}
	for _, src := range detail.Sources {
		if seenSources[src] {
			t.Fatalf("duplicate host source %q in %v", src, detail.Sources)
		}
		seenSources[src] = true
	}
	if n := count(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'summary' LIKE '%outside.example.org%'`, task.ExplorationID); n != 1 {
		t.Fatalf("out-of-scope host intel fact count = %d", n)
	}

	rep, err := as.CoverageFrontierSummary(task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	// 11 APK cells plus 7 backend API risk areas on each of the 3 in-scope
	// network assets (host + 2 endpoints). APK-only risk classes must not be
	// seeded onto network assets.
	if rep.TotalCount != 32 || rep.StaticOpenCount != 27 || rep.DeviceOpenCount != 5 || rep.BlockingOpenCount() != 27 {
		t.Fatalf("android frontier summary = %+v", rep)
	}
	vectors := map[string]int{}
	hostRisks := map[string]bool{}
	endpointRisks := map[string]bool{}
	for _, c := range rep.TopUncovered {
		vectors[c.Vector]++
		if strings.Contains(c.Surface, "firebaseio") || strings.Contains(c.Surface, "outside.example.org") {
			t.Fatalf("out-of-scope host cell leaked into frontier: %+v", c)
		}
		if c.Surface == "api.example.test" {
			hostRisks[c.RiskArea] = true
		}
		if c.Surface == "https://api.example.test/v1/orders" || c.Surface == "https://api.example.test/v1/login" {
			if c.RequiresDevice {
				t.Fatalf("endpoint API cell must not require a device: %+v", c)
			}
			endpointRisks[c.RiskArea] = true
		}
		if c.Surface == "content://com.example.lab.data" && !c.RequiresDevice {
			t.Fatalf("provider authority cell must require a device: %+v", c)
		}
	}
	for _, v := range []string{"activity", "deeplink", "provider", "manifest", "secret:google_api_key", "runtime:logging", "runtime:storage", "static:crypto", "runtime:webview", "static:secrets"} {
		if vectors[v] == 0 {
			t.Fatalf("missing vector %q in %+v", v, vectors)
		}
	}
	for _, risk := range []string{"route_discovery", "authn_authz", "idor_bola", "injection", "ssrf", "business_logic", "misconfig"} {
		if !hostRisks[risk] || !endpointRisks[risk] {
			t.Fatalf("missing API risk %q on host/endpoints: host=%v endpoints=%v", risk, hostRisks, endpointRisks)
		}
	}
	for _, apkOnly := range []string{db.AndroidRiskExportedComponent, db.AndroidRiskDeeplink, db.AndroidRiskProviderAccess, db.AndroidRiskInsecureConfig, db.AndroidRiskHardcodedSecret, db.AndroidRiskInsecureLogging, db.AndroidRiskInsecureStorage, db.AndroidRiskWeakCrypto, db.AndroidRiskWebview, db.AndroidRiskNativeCode} {
		if hostRisks[apkOnly] || endpointRisks[apkOnly] {
			t.Fatalf("APK-only risk %q seeded on network assets: host=%v endpoints=%v", apkOnly, hostRisks, endpointRisks)
		}
	}

	// The static observations are in the coverage ledger but never overwrite the
	// frontier cell's requires_device flag.
	ledger, err := as.CoverageLedger(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.Entries) != 11 {
		t.Fatalf("ledger entries = %d, want 11", len(ledger.Entries))
	}
	for _, e := range ledger.Entries {
		if e.Outcome != db.OutcomeNeedsFollowUp || e.Vector == "" || e.Evidence != "android_surface.json sha256=unknown" {
			t.Fatalf("ledger observation = %+v", e)
		}
	}

	// Re-ingestion short-circuits cleanly without re-running insert_assets, adding frontier cells, or duplicating facts.
	writesBefore := tsx.Writes()
	again, res := call(tsx, "android_surface.json")
	if res.IsError || again["already_ingested"] != true || again["assets_written"] != 0.0 || again["frontier_cells_added"] != 0.0 || again["ledger_entries_added"] != 0.0 || again["intel_facts_written"] != 0.0 || again["intel_facts_existing"] != 3.0 {
		t.Fatalf("re-ingestion = %s", res.Flatten())
	}
	if tsx.Writes().Assets != writesBefore.Assets {
		t.Fatalf("re-ingestion should not increment asset writes: before=%+v after=%+v", writesBefore, tsx.Writes())
	}
	if n := count(`SELECT count(*) FROM coverage_frontier WHERE task_id=$1`, task.ID); n != 32 {
		t.Fatalf("frontier rows after re-ingestion = %d", n)
	}
	if n := count(`SELECT count(*) FROM coverage_ledger WHERE task_id=$1`, task.ID); n != 11 {
		t.Fatalf("ledger rows after re-ingestion = %d", n)
	}
	if n := count(`SELECT count(*) FROM coverage_ledger_history WHERE task_id=$1`, task.ID); n != 11 {
		t.Fatalf("ledger history rows after re-ingestion = %d", n)
	}

	// Without a declared app scope, an APK produces no blocking frontier cells;
	// adding the app scope later still allows first-time frontier seeding, and a
	// subsequent call then short-circuits.
	task2, err := d.CreateTaskWithOptions("android no app scope", "unscoped APK", db.TaskCreateOptions{
		TaskMode:        db.TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task2.ID) })
	ts2 := NewToolSet(d.Exploration(task2.ExplorationID), "worker-2")
	ts2.SetTaskID(task2.ID)
	ts2.SetAssetStore(d.Assets(), d.Companies())
	out2, res := call(ts2, "android_surface.json")
	if res.IsError {
		t.Fatalf("unscoped ingestion failed: %s", res.Flatten())
	}
	if out2["app_in_declared_scope"] != false || out2["frontier_cells_added"] != 0.0 || out2["frontier_skipped"] == nil {
		t.Fatalf("unscoped app result = %s", res.Flatten())
	}
	if n := count(`SELECT count(*) FROM coverage_frontier WHERE task_id=$1`, task2.ID); n != 0 {
		t.Fatalf("unscoped APK created %d frontier cells", n)
	}
	if _, err := d.Assets().AddOperatorScope(task2.ID, "app", "com.example.lab", "scope added after initial ingest"); err != nil {
		t.Fatal(err)
	}
	seededLater, res := call(ts2, "android_surface.json")
	if res.IsError || seededLater["already_ingested"] == true || seededLater["frontier_cells_added"] != 11.0 {
		t.Fatalf("post-scope ingestion should seed frontier: %s", res.Flatten())
	}
	shortLater, res := call(ts2, "android_surface.json")
	if res.IsError || shortLater["already_ingested"] != true || shortLater["frontier_cells_added"] != 0.0 {
		t.Fatalf("subsequent post-scope ingestion should short-circuit: %s", res.Flatten())
	}
}

func TestIngestAndroidSurfaceReconcilesLegacyPriorPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("android legacy reimport", "reconcile missing cells after upgrade", db.TaskCreateOptions{
		TaskMode:        db.TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "app", "com.example.lab", "authorized APK package"); err != nil {
		t.Fatal(err)
	}
	appAssetID, err := as.UpsertApp(db.UpsertAppReq{
		Name:     "Artex Lab",
		BundleID: "com.example.lab",
		TaskID:   task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed the 6 legacy cells that pre-upgrade main produced for androidTestSurface().
	legacyCells := []db.AndroidFrontierCell{
		{Surface: "android:com.example.lab/.MainActivity", Vector: "activity", RiskArea: db.AndroidRiskExportedComponent, Actor: androidExternalActor, AssetID: appAssetID},
		{Surface: "android:com.example.lab/.MainActivity", Vector: "deeplink", RiskArea: db.AndroidRiskDeeplink, Actor: androidExternalActor, RequiresDevice: true, AssetID: appAssetID},
		{Surface: "android:com.example.lab/.DataProvider", Vector: "provider", RiskArea: db.AndroidRiskExportedComponent, Actor: androidExternalActor, AssetID: appAssetID},
		{Surface: "content://com.example.lab.data", Vector: "provider", RiskArea: db.AndroidRiskProviderAccess, Actor: androidExternalActor, RequiresDevice: true, AssetID: appAssetID},
		{Surface: "android:com.example.lab", Vector: "manifest", RiskArea: db.AndroidRiskInsecureConfig, AssetID: appAssetID},
		{Surface: "android:com.example.lab", Vector: "secret:google_api_key", RiskArea: db.AndroidRiskHardcodedSecret, AssetID: appAssetID},
	}
	if added, ledgerAdded, _, err := as.IngestAndroidSurfaceCells(task.ID, "com.example.lab", legacyCells, "android_surface.json sha256=unknown", false); err != nil || added != 6 || ledgerAdded != 6 {
		t.Fatalf("seed legacy cells: added=%d ledger=%d err=%v", added, ledgerAdded, err)
	}
	// Mark one legacy cell verified_clean to ensure reconciliation never overwrites existing outcomes.
	if err := as.RecordCoverage(task.ID, db.CoverageEntry{
		Surface:  "android:com.example.lab",
		Vector:   "manifest",
		RiskArea: db.AndroidRiskInsecureConfig,
		Outcome:  db.OutcomeNoIssueFound,
		Evidence: "fact#77",
		Proven:   true,
	}); err != nil {
		t.Fatal(err)
	}

	store := d.Exploration(task.ExplorationID)
	if _, err := store.AddNode(db.KindFact, map[string]any{
		"summary": androidSurfaceIngestSummaryPrefix + " 2 exported components, 6 frontier candidates, 3 hosts classified",
		"detail": androidQuotedJSON(map[string]any{
			"package": "com.example.lab", "apk_sha256": "unknown", "actor": androidExternalActor,
			"app_asset_id": appAssetID, "frontier_seeded": true,
			"exported_components": 2, "frontier_candidates": 6,
			"hosts_in_scope": 1, "hosts_third_party_intel": 1, "hosts_out_of_scope_intel": 1,
		}),
		"source": factSourceToolOutput,
	}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	surf := androidTestSurface()
	raw, _ := json.Marshal(surf)
	if err := os.WriteFile(filepath.Join(dir, "android_surface.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(store, "worker-2")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(as, d.Companies())

	call := func() (map[string]any, actool.Result) {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"path": "android_surface.json"})
		res, err := tsx.ingestAndroidSurface().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(res.Flatten()), &out)
		return out, res
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := d.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Re-import after upgrade: reconciles only the 5 missing cells and preserves verified_clean.
	reconciled, res := call()
	if res.IsError || reconciled["already_ingested"] != false || reconciled["frontier_candidates"] != 11.0 ||
		reconciled["frontier_cells_added"] != 5.0 || reconciled["ledger_entries_added"] != 5.0 || reconciled["assets_written"] != 0.0 {
		t.Fatalf("legacy reconciliation = %s", res.Flatten())
	}
	if n := count(`SELECT count(*) FROM coverage_frontier WHERE task_id=$1`, task.ID); n != 11 {
		t.Fatalf("frontier rows after reconciliation = %d, want 11", n)
	}
	if n := count(`SELECT count(*) FROM coverage_ledger WHERE task_id=$1`, task.ID); n != 11 {
		t.Fatalf("ledger rows after reconciliation = %d, want 11", n)
	}
	var manifestState string
	if err := d.QueryRow(`SELECT state FROM coverage_frontier WHERE task_id=$1 AND surface='android:com.example.lab' AND vector='manifest'`, task.ID).Scan(&manifestState); err != nil {
		t.Fatal(err)
	}
	if manifestState != db.FrontierStateVerifiedClean {
		t.Fatalf("existing verified_clean state was overwritten: got %q", manifestState)
	}

	// Third import: short-circuits cleanly with zero duplicates.
	third, res := call()
	if res.IsError || third["already_ingested"] != true || third["frontier_cells_added"] != 0.0 || third["ledger_entries_added"] != 0.0 || third["intel_facts_written"] != 0.0 {
		t.Fatalf("third import should short-circuit: %s", res.Flatten())
	}
	if n := count(`SELECT count(*) FROM coverage_frontier WHERE task_id=$1`, task.ID); n != 11 {
		t.Fatalf("frontier rows after third import = %d, want 11", n)
	}
}

func TestIngestAndroidSurfaceCappedDoesNotRecordFrontierHashPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("android capped ingest", "capped frontier must not claim completeness", db.TaskCreateOptions{
		TaskMode:        db.TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "app", "com.example.lab", "authorized APK package"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, requires_device, state)
SELECT $1, 'prefill:' || g, 'prefill', '', 'v', false, 'untested' FROM generate_series(1, $2) g`, task.ID, db.MaxFrontierCellsPerTask); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "worker-1")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(as, d.Companies())
	dir := t.TempDir()
	raw, _ := json.Marshal(androidTestSurface())
	if err := os.WriteFile(filepath.Join(dir, "android_surface.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	call := func() (map[string]any, actool.Result) {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"path": "android_surface.json"})
		res, err := tsx.ingestAndroidSurface().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(res.Flatten()), &out)
		return out, res
	}
	first, res := call()
	if res.IsError || first["frontier_capped"] != true || first["frontier_cells_added"] != 0.0 || first["already_ingested"] != false {
		t.Fatalf("capped ingest = %s", res.Flatten())
	}
	var rawDetail string
	if err := d.QueryRow(`SELECT payload->>'detail' FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'summary' LIKE $2 ORDER BY id DESC LIMIT 1`, task.ExplorationID, androidSurfaceIngestSummaryPrefix+"%").Scan(&rawDetail); err != nil {
		t.Fatal(err)
	}
	detailJSON, err := strconv.Unquote(rawDetail)
	if err != nil {
		t.Fatalf("fact detail is not a quoted string: %v", err)
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(detailJSON), &detail); err != nil {
		t.Fatal(err)
	}
	if _, ok := detail["frontier_hash"]; ok {
		t.Fatalf("capped ingest recorded frontier_hash on an incomplete frontier: %v", detail)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.CandidatesOmitted || !rep.Capped {
		t.Fatalf("capped ingest did not persist candidate omission: %+v", rep)
	}
	second, res := call()
	if res.IsError || second["already_ingested"] == true || second["frontier_capped"] != true {
		t.Fatalf("second capped ingest must not short-circuit: %s", res.Flatten())
	}
}

func TestIngestAndroidSurfaceSkipsUnlistedThirdPartySDKURLPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("android sdk url", "third-party SDK URL absent from Hosts stays excluded", db.TaskCreateOptions{
		TaskMode:        db.TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "app", "com.example.sdkurl", "authorized APK package"); err != nil {
		t.Fatal(err)
	}
	// Even if an operator declares a broad root matching a known third-party SDK
	// domain and the URL's host was omitted from surf.Hosts (for example due to
	// host-list capping), URL ingestion still refuses to register it as an asset.
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "sentry.io", "broad scope edge case"); err != nil {
		t.Fatal(err)
	}
	surf := android.Surface{
		Schema: android.SchemaVersion,
		APK:    android.APKInfo{SHA256: "not-a-sha", Size: 100},
		App:    android.AppInfo{Package: "com.example.sdkurl"},
		URLs:   []string{"https://o1.ingest.sentry.io/api/1/envelope/"},
	}
	dir := t.TempDir()
	raw, _ := json.Marshal(surf)
	if err := os.WriteFile(filepath.Join(dir, "android_surface.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(as, d.Companies())
	in, _ := json.Marshal(map[string]string{"path": "android_surface.json"})
	res, err := tsx.ingestAndroidSurface().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("ingest failed: %s", res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out["endpoints_in_scope"] != 0.0 {
		t.Fatalf("third-party SDK URL counted in scope: %s", res.Flatten())
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type='endpoint' AND url LIKE '%sentry.io%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("third-party SDK URL became an endpoint asset: count=%d", n)
	}
}

func TestIngestAndroidSurfaceIPLiteralEndpointReceivesAPICellsPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("android ip endpoint", "IP-literal URL gets IP column and API cells", db.TaskCreateOptions{
		TaskMode:        db.TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE ip='10.20.0.7' OR url IN ('http://10.20.0.7:8080/v1/orders','http://10.20.0.7:8080/v1/traffic')`)
	})
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "app", "com.example.ipapi", "authorized APK package"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(task.ID, "ip", "10.20.0.0/24", "lab backend CIDR"); err != nil {
		t.Fatal(err)
	}
	surf := android.Surface{
		Schema: android.SchemaVersion,
		APK:    android.APKInfo{SHA256: "not-a-sha", Size: 100},
		App:    android.AppInfo{Package: "com.example.ipapi"},
		URLs:   []string{"http://10.20.0.7:8080/v1/orders?token=secret"},
	}
	dir := t.TempDir()
	raw, _ := json.Marshal(surf)
	if err := os.WriteFile(filepath.Join(dir, "android_surface.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(as, d.Companies())
	in, _ := json.Marshal(map[string]string{"path": "android_surface.json"})
	res, err := tsx.ingestAndroidSurface().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("ingest failed: %s", res.Flatten())
	}
	var ipCol string
	if err := d.QueryRow(`SELECT COALESCE(ip::text, '') FROM assets WHERE type='endpoint' AND url='http://10.20.0.7:8080/v1/orders'`).Scan(&ipCol); err != nil {
		t.Fatal(err)
	}
	if ipCol != "10.20.0.7" {
		t.Fatalf("IP-literal endpoint stored ip=%q, want 10.20.0.7", ipCol)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	epRisks := map[string]bool{}
	for _, c := range rep.TopUncovered {
		if c.Surface == "http://10.20.0.7:8080/v1/orders" {
			epRisks[c.RiskArea] = true
		}
	}
	for _, want := range []string{"route_discovery", "authn_authz", "idor_bola", "injection", "ssrf", "business_logic", "misconfig"} {
		if !epRisks[want] {
			t.Fatalf("IP-literal endpoint missing API risk %q: %+v", want, rep.TopUncovered)
		}
	}

	// Direct insert_assets for a traffic-observed IP-literal endpoint without
	// explicit service_ip must also populate assets.ip and seed API cells.
	rawTraffic, _ := json.Marshal(map[string]any{
		"assets": []map[string]any{
			{"type": "endpoint", "url": "http://10.20.0.7:8080/v1/traffic", "method": "POST"},
		},
	})
	trRes, err := tsx.insertAssets().Call(context.Background(), rawTraffic, nil)
	if err != nil || trRes.IsError {
		t.Fatalf("insert_assets traffic IP endpoint failed: err=%v res=%s", err, trRes.Flatten())
	}
	var trafficIP string
	if err := d.QueryRow(`SELECT COALESCE(ip::text, '') FROM assets WHERE type='endpoint' AND url='http://10.20.0.7:8080/v1/traffic'`).Scan(&trafficIP); err != nil {
		t.Fatal(err)
	}
	if trafficIP != "10.20.0.7" {
		t.Fatalf("traffic IP-literal endpoint stored ip=%q, want 10.20.0.7", trafficIP)
	}
	var trafficCells int
	if err := d.QueryRow(`SELECT count(*) FROM coverage_frontier WHERE task_id=$1 AND surface='http://10.20.0.7:8080/v1/traffic'`, task.ID).Scan(&trafficCells); err != nil {
		t.Fatal(err)
	}
	if trafficCells != 7 {
		t.Fatalf("traffic IP-literal endpoint cells = %d, want 7", trafficCells)
	}
}

func TestIngestAndroidSurfaceEndpointTruncationAndOversizedPersistOmissionPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("android endpoint omission", "truncated or oversized URLs persist coverage_candidates_omitted", db.TaskCreateOptions{
		TaskMode:        db.TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	rootDomain := fmt.Sprintf("omit-%d.test", task.ID)
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1`, rootDomain) })
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "app", "com.example.omit", "authorized APK package"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(task.ID, "root_domain", rootDomain, "declared root"); err != nil {
		t.Fatal(err)
	}
	urls := make([]string, 0, androidIngestMaxEndpoints+2)
	urls = append(urls, "https://api."+rootDomain+"/"+strings.Repeat("a", 210))
	for i := 0; i < androidIngestMaxEndpoints+1; i++ {
		urls = append(urls, fmt.Sprintf("https://api.%s/v1/ep%03d", rootDomain, i))
	}
	surf := android.Surface{
		Schema: android.SchemaVersion,
		APK:    android.APKInfo{SHA256: "not-a-sha", Size: 100},
		App:    android.AppInfo{Package: "com.example.omit"},
		URLs:   urls,
	}
	dir := t.TempDir()
	raw, _ := json.Marshal(surf)
	if err := os.WriteFile(filepath.Join(dir, "android_surface.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(as, d.Companies())
	call := func() (map[string]any, actool.Result) {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"path": "android_surface.json"})
		res, err := tsx.ingestAndroidSurface().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(res.Flatten()), &out)
		return out, res
	}
	first, res := call()
	if res.IsError || first["endpoints_truncated"] != true || first["endpoints_oversized"] != 1.0 {
		t.Fatalf("first ingest = %s", res.Flatten())
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.CandidatesOmitted || !rep.Capped {
		t.Fatalf("expected persisted CandidatesOmitted after endpoint truncation/oversize, got %+v", rep)
	}
	second, res := call()
	if res.IsError || second["already_ingested"] != true || second["endpoints_truncated"] != true || second["endpoints_oversized"] != 1.0 {
		t.Fatalf("re-ingest lost truncation/oversize signals: %s", res.Flatten())
	}
}

func TestIngestAndroidSurfaceReconcilesEndpointsOnPriorMatchingHashPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("android endpoint reconcile", "reconcile endpoints when prior fact matches frontier_hash without endpoints_synced", db.TaskCreateOptions{
		TaskMode:        db.TaskModeCoverage,
		CoverageProfile: "android_apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	rootDomain := fmt.Sprintf("reconcile-%d.test", task.ID)
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1`, rootDomain) })
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "app", "com.example.lab", "authorized APK package"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(task.ID, "root_domain", rootDomain, "declared root"); err != nil {
		t.Fatal(err)
	}
	appAssetID, err := as.UpsertApp(db.UpsertAppReq{Name: "Artex Lab", BundleID: "com.example.lab", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	surf := androidTestSurface()
	surf.Hosts = []android.HostRef{{Host: "api." + rootDomain, Sources: []string{"classes.dex"}}}
	surf.URLs = []string{"https://api." + rootDomain + "/v1/orders"}
	cells, _ := androidSurfaceCells(&surf, "com.example.lab", appAssetID, androidExternalActor)
	hash := androidFrontierCellsHash(cells)
	if _, _, _, err := as.IngestAndroidSurfaceCells(task.ID, "com.example.lab", cells, "android_surface.json sha256=unknown", false); err != nil {
		t.Fatal(err)
	}
	if err := as.RecordCoverage(task.ID, db.CoverageEntry{
		Surface:  "android:com.example.lab",
		Vector:   "manifest",
		RiskArea: db.AndroidRiskInsecureConfig,
		Outcome:  db.OutcomeNoIssueFound,
		Evidence: "fact#88",
		Proven:   true,
	}); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	if _, err := store.AddNode(db.KindFact, map[string]any{
		"summary": androidSurfaceIngestSummaryPrefix + " 2 exported components, 11 frontier candidates, 1 hosts classified",
		"detail": androidQuotedJSON(map[string]any{
			"package": "com.example.lab", "apk_sha256": "unknown", "actor": androidExternalActor,
			"app_asset_id": appAssetID, "frontier_seeded": true, "frontier_hash": hash,
			"exported_components": 2, "frontier_candidates": len(cells),
			"hosts_in_scope": 1, "hosts_third_party_intel": 0, "hosts_out_of_scope_intel": 0,
		}),
		"source": factSourceToolOutput,
	}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	raw, _ := json.Marshal(surf)
	if err := os.WriteFile(filepath.Join(dir, "android_surface.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(store, "worker-2")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(as, d.Companies())
	call := func() (map[string]any, actool.Result) {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"path": "android_surface.json"})
		res, err := tsx.ingestAndroidSurface().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(res.Flatten()), &out)
		return out, res
	}
	// First call must reconcile the missing static endpoint while preserving verified_clean.
	first, res := call()
	if res.IsError || first["already_ingested"] != false || first["assets_written"] != 1.0 || first["endpoints_in_scope"] != 1.0 {
		t.Fatalf("endpoint reconciliation = %s", res.Flatten())
	}
	var manifestState string
	if err := d.QueryRow(`SELECT state FROM coverage_frontier WHERE task_id=$1 AND surface='android:com.example.lab' AND vector='manifest'`, task.ID).Scan(&manifestState); err != nil {
		t.Fatal(err)
	}
	if manifestState != db.FrontierStateVerifiedClean {
		t.Fatalf("existing verified_clean state was overwritten: %q", manifestState)
	}
	var epCellCount int
	if err := d.QueryRow(`SELECT count(*) FROM coverage_frontier WHERE task_id=$1 AND surface=$2`, task.ID, "https://api."+rootDomain+"/v1/orders").Scan(&epCellCount); err != nil {
		t.Fatal(err)
	}
	if epCellCount != 7 {
		t.Fatalf("reconciled endpoint cells = %d, want 7", epCellCount)
	}
	// Second call now short-circuits cleanly.
	second, res := call()
	if res.IsError || second["already_ingested"] != true || second["assets_written"] != 0.0 {
		t.Fatalf("post-reconcile short-circuit = %s", res.Flatten())
	}

	// Adding a second backend domain later invalidates endpoints_hash and reconciles
	// the newly eligible endpoint without duplicating the first one.
	rootDomain2 := fmt.Sprintf("reconcile2-%d.test", task.ID)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1`, rootDomain2) })
	if _, err := as.AddOperatorScope(task.ID, "root_domain", rootDomain2, "second backend added later"); err != nil {
		t.Fatal(err)
	}
	surf.URLs = append(surf.URLs, "https://api."+rootDomain2+"/v2/profile")
	raw2, _ := json.Marshal(surf)
	if err := os.WriteFile(filepath.Join(dir, "android_surface.json"), raw2, 0o600); err != nil {
		t.Fatal(err)
	}
	third, res := call()
	if res.IsError || third["already_ingested"] != false || third["endpoints_in_scope"] != 2.0 {
		t.Fatalf("post-scope-addition reconcile = %s", res.Flatten())
	}
	var ep2Cells int
	if err := d.QueryRow(`SELECT count(*) FROM coverage_frontier WHERE task_id=$1 AND surface=$2`, task.ID, "https://api."+rootDomain2+"/v2/profile").Scan(&ep2Cells); err != nil {
		t.Fatal(err)
	}
	if ep2Cells != 7 {
		t.Fatalf("newly authorized endpoint cells = %d, want 7", ep2Cells)
	}
	fourth, res := call()
	if res.IsError || fourth["already_ingested"] != true || fourth["assets_written"] != 0.0 {
		t.Fatalf("post-second-reconcile short-circuit = %s", res.Flatten())
	}
}
