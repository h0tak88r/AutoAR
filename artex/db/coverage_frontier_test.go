package db

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeTaskModeAndCoverage(t *testing.T) {
	t.Parallel()
	mode, profile, classes, err := NormalizeTaskModeAndCoverage("", "", nil)
	if err != nil || mode != TaskModeGoal || profile != "" || len(classes) != 0 {
		t.Fatalf("default goal mode failed: mode=%q profile=%q classes=%v err=%v", mode, profile, classes, err)
	}

	// Coverage mode with no profile/classes defaults to web_api.
	mode, profile, classes, err = NormalizeTaskModeAndCoverage("coverage", "", nil)
	if err != nil || mode != TaskModeCoverage || profile != "web_api" || len(classes) == 0 {
		t.Fatalf("default coverage mode failed: mode=%q profile=%q classes=%v err=%v", mode, profile, classes, err)
	}

	// Built-in profile + custom class deduplicates and lowercases.
	mode, profile, classes, err = NormalizeTaskModeAndCoverage("COVERAGE", "auth_access", []string{"IDOR_BOLA", " Custom_Check "})
	if err != nil || mode != TaskModeCoverage || profile != "auth_access" {
		t.Fatalf("auth_access coverage failed: mode=%q profile=%q err=%v", mode, profile, err)
	}
	foundCustom := false
	idorCount := 0
	for _, c := range classes {
		if c == "custom_check" {
			foundCustom = true
		}
		if c == "idor_bola" {
			idorCount++
		}
	}
	if !foundCustom || idorCount != 1 {
		t.Fatalf("unexpected merged classes: %v", classes)
	}

	// Invalid mode and unknown profile fail cleanly.
	if _, _, _, err := NormalizeTaskModeAndCoverage("exhaustive", "", nil); !errors.Is(err, ErrTaskModeInvalid) {
		t.Fatalf("expected ErrTaskModeInvalid, got %v", err)
	}
	if _, _, _, err := NormalizeTaskModeAndCoverage("coverage", "nonexistent_profile", nil); !errors.Is(err, ErrCoverageProfileInvalid) {
		t.Fatalf("expected ErrCoverageProfileInvalid, got %v", err)
	}
}

func TestAndroidCoverageProfileClasses(t *testing.T) {
	t.Parallel()
	_, _, classes, err := NormalizeTaskModeAndCoverage("coverage", "android_apk", nil)
	if err != nil {
		t.Fatalf("android_apk profile failed: %v", err)
	}
	got := map[string]bool{}
	for _, c := range classes {
		got[c] = true
	}
	for _, want := range []string{
		AndroidRiskExportedComponent,
		AndroidRiskDeeplink,
		AndroidRiskProviderAccess,
		AndroidRiskInsecureConfig,
		AndroidRiskHardcodedSecret,
		AndroidRiskInsecureLogging,
		AndroidRiskInsecureStorage,
		AndroidRiskWeakCrypto,
		AndroidRiskWebview,
		AndroidRiskNativeCode,
		"route_discovery",
		"authn_authz",
		"idor_bola",
		"injection",
		"ssrf",
		"business_logic",
		"misconfig",
	} {
		if !got[want] {
			t.Errorf("android_apk profile missing %q: %v", want, classes)
		}
	}
}

func TestWithoutAndroidOnlyRiskAreasDropsAllAndroidClasses(t *testing.T) {
	t.Parallel()
	in := []string{
		AndroidRiskExportedComponent,
		AndroidRiskDeeplink,
		AndroidRiskProviderAccess,
		AndroidRiskInsecureConfig,
		AndroidRiskHardcodedSecret,
		AndroidRiskInsecureLogging,
		AndroidRiskInsecureStorage,
		AndroidRiskWeakCrypto,
		AndroidRiskWebview,
		AndroidRiskNativeCode,
		"route_discovery",
		"sqli",
	}
	got := withoutAndroidOnlyRiskAreas(in)
	if len(got) != 2 || got[0] != "route_discovery" || got[1] != "sqli" {
		t.Fatalf("withoutAndroidOnlyRiskAreas = %v, want [route_discovery sqli]", got)
	}
}

func TestFrontierStateForOutcome(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		entry CoverageEntry
		want  string
	}{
		{"reported", CoverageEntry{Outcome: OutcomeReported}, FrontierStateVulnerable},
		{"clean with evidence", CoverageEntry{Outcome: OutcomeNoIssueFound, Evidence: "fact#10"}, FrontierStateVerifiedClean},
		{"clean missing evidence stays untested", CoverageEntry{Outcome: OutcomeNoIssueFound}, FrontierStateUntested},
		{"ruled_out with reason", CoverageEntry{Outcome: OutcomeRuledOut, Reason: "static asset"}, FrontierStateOutOfScope},
		{"ruled_out missing reason stays untested", CoverageEntry{Outcome: OutcomeRuledOut}, FrontierStateUntested},
		{"not_applicable with reason", CoverageEntry{Outcome: OutcomeNotApplicable, Reason: "no SQL"}, FrontierStateOutOfScope},
		{"needs_follow_up stays untested", CoverageEntry{Outcome: OutcomeNeedsFollowUp}, FrontierStateUntested},
	}
	for _, tc := range cases {
		if got := FrontierStateForOutcome(tc.entry); got != tc.want {
			t.Errorf("%s: FrontierStateForOutcome = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestBuildFrontierSummaryDeterministicPriority(t *testing.T) {
	t.Parallel()
	cells := []FrontierCell{
		{Surface: "/b", RiskArea: "xss", State: FrontierStateRunning},
		{Surface: "/a", RiskArea: "sqli", State: FrontierStateVerifiedClean},
		{Surface: "/z", RiskArea: "idor", State: FrontierStateUntested, Actor: "user_a"},
		{Surface: "/a", RiskArea: "idor", State: FrontierStateUntested},
		{Surface: "/c", RiskArea: "ssrf", State: FrontierStateWaived},
	}
	rep := BuildFrontierSummary(TaskModeCoverage, "web_api", []string{"idor", "sqli", "xss"}, cells, 2)
	if rep.OpenCount != 3 || rep.TotalCount != 5 {
		t.Fatalf("counts mismatch: open=%d total=%d", rep.OpenCount, rep.TotalCount)
	}
	if len(rep.TopUncovered) != 2 {
		t.Fatalf("expected top 2 uncovered, got %d", len(rep.TopUncovered))
	}
	// Untested must rank ahead of running, ordered by stage -> risk_area -> surface -> actor.
	if rep.TopUncovered[0].Surface != "/a" || rep.TopUncovered[1].Surface != "/z" {
		t.Fatalf("unexpected priority order: %+v", rep.TopUncovered)
	}
	if !strings.Contains(rep.TopUncovered[1].String(), "[actor=user_a]") {
		t.Fatalf("expected actor tag in cell string, got %q", rep.TopUncovered[1].String())
	}
}

func TestBuildFrontierSummaryStagePriority(t *testing.T) {
	t.Parallel()
	cells := []FrontierCell{
		{Surface: "https://app.example.test", RiskArea: "ssrf", State: FrontierStateUntested},
		{Surface: "https://app.example.test", RiskArea: "authn_authz", State: FrontierStateUntested},
		{Surface: "https://app.example.test", RiskArea: "route_discovery", State: FrontierStateUntested},
		{Surface: "https://app.example.test", RiskArea: "business_logic", State: FrontierStateUntested},
		{Surface: "https://app.example.test", RiskArea: "custom_check", State: FrontierStateUntested},
	}
	rep := BuildFrontierSummary(TaskModeCoverage, "web_api", nil, cells, 10)
	want := []string{"route_discovery", "authn_authz", "business_logic", "ssrf", "custom_check"}
	if len(rep.TopUncovered) != len(want) {
		t.Fatalf("len(TopUncovered) = %d, want %d", len(rep.TopUncovered), len(want))
	}
	for i, w := range want {
		if rep.TopUncovered[i].RiskArea != w {
			t.Errorf("pos %d: got %q, want %q (all=%+v)", i, rep.TopUncovered[i].RiskArea, w, rep.TopUncovered)
		}
	}
}

func TestNormalizeFrontierSeedInputsDeduplicatesAndPrefersAssetAnchor(t *testing.T) {
	t.Parallel()
	surfaces, risks := normalizeFrontierSeedInputs(
		[]frontierSurface{
			{Surface: " https://api.example.test ", AssetID: 0},
			{Surface: "https://api.example.test", AssetID: 42},
			{Surface: ""},
		},
		[]string{" IDOR_BOLA ", "idor_bola", ""},
	)
	if len(surfaces) != 1 || surfaces[0].Surface != "https://api.example.test" || surfaces[0].AssetID != 42 {
		t.Fatalf("unexpected normalized surfaces: %+v", surfaces)
	}
	if len(risks) != 1 || risks[0] != "idor_bola" {
		t.Fatalf("unexpected normalized risks: %v", risks)
	}
}

func TestFrontierActorInvariantsAndRunningLifecyclePG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("frontier invariants", "verify actor and running invariants", TaskCreateOptions{
		TaskMode:            TaskModeCoverage,
		CoverageRiskClasses: []string{"route_discovery", "idor_bola", "injection"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()
	assetID, err := as.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://api.example.test/v1/orders",
		Method: "GET",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(task.ID, "subdomain", "api.example.test", "test scope"); err != nil {
		t.Fatal(err)
	}

	// 1. Without credentials, actor-agnostic cell is seeded; an actor-specific
	// no_issue_found must NOT close the actor='' cell, while reported DOES.
	if _, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := as.RecordCoverage(task.ID, CoverageEntry{
		Surface:       "https://api.example.test/v1/orders",
		RiskArea:      "idor_bola",
		Actor:         "anon",
		Outcome:       OutcomeNoIssueFound,
		Evidence:      "fact#101",
		Proven:        true,
		ProvenMethods: []string{"GET"},
	}); err != nil {
		t.Fatal(err)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundOpenAgnostic := false
	for _, c := range rep.TopUncovered {
		if c.RiskArea == "idor_bola" && c.Actor == "" && c.State == FrontierStateUntested {
			foundOpenAgnostic = true
		}
	}
	if !foundOpenAgnostic {
		t.Fatalf("actor=anon no_issue_found unexpectedly closed actor='' cell: %+v", rep)
	}

	// 2. Adding task credentials seeds per-actor cells (anon + usernames) for
	// actor-scoped risk areas without duplicating non-actor-scoped classes.
	for _, user := range []string{"alice", "bob"} {
		if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
			Domain:   "api.example.test",
			Username: user,
			Password: "fixture-password-not-in-frontier",
			Source:   "user",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil {
		t.Fatal(err)
	}
	rep, err = as.CoverageFrontierSummary(task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	wantActors := map[string]bool{"alice": false, "bob": false}
	for _, c := range rep.TopUncovered {
		if strings.Contains(c.Actor, "fixture-password") {
			t.Fatalf("credential password leaked into frontier actor: %+v", c)
		}
		if c.RiskArea == "idor_bola" {
			if _, ok := wantActors[c.Actor]; ok {
				wantActors[c.Actor] = true
			}
		}
		if c.RiskArea == "injection" && c.Actor != "" {
			t.Fatalf("non-actor-scoped risk_area seeded with actor=%q", c.Actor)
		}
	}
	for actor, seen := range wantActors {
		if !seen {
			t.Fatalf("missing actor-scoped idor_bola cell for %q in %+v", actor, rep.TopUncovered)
		}
	}

	// 3. Running-state lifecycle: marking running sets state='running', recording
	// a terminal outcome keeps it closed, and releasing resets unfinished cells
	// back to 'untested'.
	exp := d.Exploration(task.ExplorationID)
	intentID, err := exp.AddNode(KindIntent, map[string]any{"summary": "check orders endpoint"}, 5, "running", "planner", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	marked, err := as.MarkFrontierCellsRunning(task.ID, intentID, []int64{assetID}, nil)
	if err != nil || marked == 0 {
		t.Fatalf("MarkFrontierCellsRunning = %d, %v", marked, err)
	}
	rep, err = as.CoverageFrontierSummary(task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.CountsByState[FrontierStateRunning] != marked {
		t.Fatalf("running count = %d, want %d", rep.CountsByState[FrontierStateRunning], marked)
	}
	// Close one cell while running; release must leave it verified_clean and
	// return the rest to untested.
	if err := as.RecordCoverage(task.ID, CoverageEntry{
		Surface:       "https://api.example.test/v1/orders",
		RiskArea:      "injection",
		IntentID:      intentID,
		Outcome:       OutcomeNoIssueFound,
		Evidence:      "fact#202",
		Proven:        true,
		ProvenMethods: []string{"GET"},
	}); err != nil {
		t.Fatal(err)
	}
	released, err := as.ReleaseFrontierCellsRunning(task.ID, intentID)
	if err != nil || released != marked-1 {
		t.Fatalf("ReleaseFrontierCellsRunning = %d, %v (want %d)", released, err, marked-1)
	}
	rep, err = as.CoverageFrontierSummary(task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.CountsByState[FrontierStateRunning] != 0 {
		t.Fatalf("expected 0 running cells after release, got %d", rep.CountsByState[FrontierStateRunning])
	}
	if rep.CountsByState[FrontierStateVerifiedClean] < 2 {
		t.Fatalf("expected closed cells preserved after release, counts=%+v", rep.CountsByState)
	}

	// 4. Confirmed vulnerability (OutcomeReported) under an actor still promotes
	// the actor-agnostic cell.
	if err := as.RecordCoverage(task.ID, CoverageEntry{
		Surface:       "https://api.example.test/v1/orders",
		RiskArea:      "idor_bola",
		Actor:         "charlie",
		Outcome:       OutcomeReported,
		Evidence:      "finding#9",
		Proven:        true,
		ProvenMethods: []string{"GET"},
	}); err != nil {
		t.Fatal(err)
	}
	rep, err = as.CoverageFrontierSummary(task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.TopUncovered {
		if c.Surface == "https://api.example.test/v1/orders" && c.RiskArea == "idor_bola" && c.Actor == "" {
			t.Fatalf("expected actor='' cell promoted to vulnerable after OutcomeReported, still open: %+v", c)
		}
	}
}

func TestGenericRiskAreaActorRecordClosesActorAgnosticCellAndSanitizesSurfaces(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("generic convergence", "actor-labeled generic coverage closes actor-empty cell", TaskCreateOptions{
		TaskMode:            TaskModeCoverage,
		CoverageRiskClasses: []string{"injection", "idor_bola"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()

	// SeedFrontierSurfaces is scope-safe and uses the stored normalized asset label:
	// create the declared subdomain scope and the endpoint asset, then pass it twice.
	if _, err := as.AddOperatorScope(task.ID, "subdomain", "api.example.test", "test scope"); err != nil {
		t.Fatal(err)
	}
	assetID, err := as.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://alice:TopSecret@API.example.test/search",
		Method: "GET",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	added, _, err := as.SeedFrontierSurfaces(task.ID, []*Asset{
		{ID: assetID, URL: "https://alice:TopSecret@API.example.test/search"},
		{ID: assetID, URL: "https://api.example.test/search"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// 1 generic (injection, actor='') + 1 actor-scoped (idor_bola, actor='') = 2 cells.
	if added != 2 {
		t.Fatalf("expected 2 deduplicated normalized cells, got %d", added)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.TopUncovered {
		if strings.Contains(c.Surface, "TopSecret") || strings.Contains(c.Surface, "alice:") {
			t.Fatalf("credentials leaked into coverage_frontier.surface: %+v", c)
		}
		if c.Surface != "https://api.example.test/search" {
			t.Fatalf("surface not normalized: %q", c.Surface)
		}
	}

	// Recording a clean generic check with an explicit actor must close the seeded
	// actor='' cell without leaving it open or inserting an orphan actor='alice' row.
	if err := as.RecordCoverage(task.ID, CoverageEntry{
		Surface:       "https://api.example.test/search",
		RiskArea:      "injection",
		Actor:         "alice",
		Outcome:       OutcomeNoIssueFound,
		Evidence:      "fact#501",
		Proven:        true,
		ProvenMethods: []string{"GET"},
	}); err != nil {
		t.Fatal(err)
	}
	rep, err = as.CoverageFrontierSummary(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalCount != 2 {
		t.Fatalf("generic actor-labeled record created an orphan cell: total=%d want 2 (%+v)", rep.TotalCount, rep.TopUncovered)
	}
	if rep.OpenCount != 1 || rep.TopUncovered[0].RiskArea != "idor_bola" {
		t.Fatalf("expected injection cell closed and only idor_bola open, got open=%d (%+v)", rep.OpenCount, rep.TopUncovered)
	}

	// Contrast: on an actor-scoped class (idor_bola), an actor-labeled clean result
	// must still NEVER close a seeded actor='' cell.
	if err := as.RecordCoverage(task.ID, CoverageEntry{
		Surface:       "https://api.example.test/search",
		RiskArea:      "idor_bola",
		Actor:         "bob",
		Outcome:       OutcomeNoIssueFound,
		Evidence:      "fact#502",
		Proven:        true,
		ProvenMethods: []string{"GET"},
	}); err != nil {
		t.Fatal(err)
	}
	rep, err = as.CoverageFrontierSummary(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundUnscopedIDOR := false
	for _, c := range rep.TopUncovered {
		if c.RiskArea == "idor_bola" && c.Actor == "" {
			foundUnscopedIDOR = true
		}
	}
	if !foundUnscopedIDOR {
		t.Fatalf("actor-labeled clean record must NOT close actor='' cell on actor-scoped risk area: %+v", rep.TopUncovered)
	}
}

func TestBuildFrontierSummaryStaticVsDeviceOpen(t *testing.T) {
	t.Parallel()
	cells := []FrontierCell{
		{Surface: "com.example/.MainActivity", RiskArea: "authn_bypass", Vector: "deeplink", State: FrontierStateUntested},
		{Surface: "com.example/.MainActivity", RiskArea: "authn_bypass", Vector: "exported_activity", State: FrontierStateUntested},
		{Surface: "com.example/.MainActivity", RiskArea: "authn_bypass", Vector: "device_only", State: FrontierStateUntested, RequiresDevice: true},
	}
	rep := BuildFrontierSummary(TaskModeCoverage, "", []string{"authn_bypass"}, cells, 10)
	if rep.OpenCount != 3 || rep.StaticOpenCount != 2 || rep.DeviceOpenCount != 1 || rep.BlockingOpenCount() != 2 {
		t.Fatalf("counts = open %d static %d device %d blocking %d", rep.OpenCount, rep.StaticOpenCount, rep.DeviceOpenCount, rep.BlockingOpenCount())
	}
	if rep.BlockingOpenCountForDevice(false) != 2 || rep.BlockingOpenCountForDevice(true) != 3 {
		t.Fatalf("BlockingOpenCountForDevice(false)=%d (true)=%d, want 2 and 3", rep.BlockingOpenCountForDevice(false), rep.BlockingOpenCountForDevice(true))
	}
	if rep.TopUncovered[0].RequiresDevice || rep.TopUncovered[1].RequiresDevice {
		t.Fatalf("static cells must rank before a device-required cell: %+v", rep.TopUncovered)
	}
	if !strings.Contains(rep.TopUncovered[0].String(), "[vector=deeplink]") {
		t.Fatalf("vector missing from cell string: %q", rep.TopUncovered[0].String())
	}
	if !strings.Contains(rep.TopUncovered[2].String(), "[device]") {
		t.Fatalf("device marker missing from cell string: %q", rep.TopUncovered[2].String())
	}
}

func TestBuildFrontierSummaryRunningStaticBeatsUntestedDevice(t *testing.T) {
	t.Parallel()
	cells := []FrontierCell{
		{Surface: "com.example/.Act1", RiskArea: "authn_bypass", Vector: "dev_v1", State: FrontierStateUntested, RequiresDevice: true},
		{Surface: "com.example/.Act2", RiskArea: "authn_bypass", Vector: "dev_v2", State: FrontierStateUntested, RequiresDevice: true},
		{Surface: "com.example/.Act3", RiskArea: "authn_bypass", Vector: "dev_v3", State: FrontierStateUntested, RequiresDevice: true},
		{Surface: "com.example/.Act4", RiskArea: "authn_bypass", Vector: "dev_v4", State: FrontierStateUntested, RequiresDevice: true},
		{Surface: "com.example/.Act5", RiskArea: "authn_bypass", Vector: "dev_v5", State: FrontierStateUntested, RequiresDevice: true},
		{Surface: "com.example/.Act6", RiskArea: "authn_bypass", Vector: "dev_v6", State: FrontierStateUntested, RequiresDevice: true},
		{Surface: "com.example/.StaticEntry", RiskArea: "exported_component", Vector: "deeplink", State: FrontierStateRunning},
	}
	rep := BuildFrontierSummary(TaskModeCoverage, "", []string{"authn_bypass", "exported_component"}, cells, 5)
	if rep.OpenCount != 7 || rep.StaticOpenCount != 1 || rep.DeviceOpenCount != 6 || rep.BlockingOpenCount() != 1 {
		t.Fatalf("counts = open %d static %d device %d blocking %d", rep.OpenCount, rep.StaticOpenCount, rep.DeviceOpenCount, rep.BlockingOpenCount())
	}
	if len(rep.TopUncovered) != 5 {
		t.Fatalf("len(TopUncovered) = %d, want 5", len(rep.TopUncovered))
	}
	first := rep.TopUncovered[0]
	if first.RequiresDevice || first.State != FrontierStateRunning || first.Surface != "com.example/.StaticEntry" || first.Vector != "deeplink" {
		t.Fatalf("running static cell must rank first ahead of untested device cells, got %+v", rep.TopUncovered)
	}
}

func TestFrontierVectorActorDeviceAndLedgerPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("frontier android prereqs", "vector actor device", TaskCreateOptions{
		TaskMode:            TaskModeCoverage,
		CoverageRiskClasses: []string{"exported_component", "authn_bypass"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()

	added, _, err := as.SeedCoverageFrontier(task.ID, []frontierSurface{
		{Surface: "com.example/.MainActivity", Vector: "deeplink"},
		{Surface: "com.example/.MainActivity", Vector: "exported_activity"},
		{Surface: "com.example/.MainActivity", Vector: "device_only", RequiresDevice: true},
	}, []string{"exported_component"}, "")
	if err != nil || added != 3 {
		t.Fatalf("generic seed added=%d err=%v", added, err)
	}
	// An app caller identity is just an actor string; the actor-scoped cell is
	// seeded explicitly for the package that calls the component.
	added, _, err = as.SeedCoverageFrontier(task.ID, []frontierSurface{
		{Surface: "com.example/.MainActivity", Vector: "deeplink"},
	}, []string{"authn_bypass"}, "app:com.attacker")
	if err != nil || added != 1 {
		t.Fatalf("app caller seed added=%d err=%v", added, err)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalCount != 4 || rep.OpenCount != 4 || rep.StaticOpenCount != 3 || rep.DeviceOpenCount != 1 {
		t.Fatalf("seeded frontier = %+v", rep)
	}

	// Closing one vector must not close the other vector on the same surface.
	if err := as.RecordCoverage(task.ID, CoverageEntry{
		Surface:  "com.example/.MainActivity",
		RiskArea: "exported_component",
		Vector:   "deeplink",
		Actor:    "app:com.attacker",
		Outcome:  OutcomeNoIssueFound,
		Evidence: "fact#1",
		Proven:   true,
	}); err != nil {
		t.Fatal(err)
	}
	ledger, err := as.CoverageLedger(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.Entries) != 1 || ledger.Entries[0].Vector != "deeplink" || ledger.Entries[0].Actor != "app:com.attacker" {
		t.Fatalf("ledger entry = %+v", ledger.Entries)
	}
	rep, err = as.CoverageFrontierSummary(task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.TopUncovered {
		if c.RiskArea == "exported_component" && c.Vector == "deeplink" {
			t.Fatalf("deeplink cell stayed open: %+v", rep.TopUncovered)
		}
	}
	if rep.StaticOpenCount != 2 || rep.DeviceOpenCount != 1 {
		t.Fatalf("after deeplink close: %+v", rep)
	}

	// The app-caller cell closes only for the matching actor and vector.
	if err := as.RecordCoverage(task.ID, CoverageEntry{
		Surface:  "com.example/.MainActivity",
		RiskArea: "authn_bypass",
		Vector:   "deeplink",
		Actor:    "app:com.attacker",
		Outcome:  OutcomeNoIssueFound,
		Evidence: "fact#2",
		Proven:   true,
	}); err != nil {
		t.Fatal(err)
	}
	// Waiving the last static cell with its vector leaves only the device-required cell.
	waived, err := as.WaiveFrontierCells(task.ID, []FrontierKey{{
		Surface:  "com.example/.MainActivity",
		RiskArea: "exported_component",
		Vector:   "exported_activity",
	}}, "static analysis complete", "tester")
	if err != nil || waived != 1 {
		t.Fatalf("waive vector cell = %d, %v", waived, err)
	}
	rep, err = as.CoverageFrontierSummary(task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.BlockingOpenCount() != 0 {
		t.Fatalf("static blocking open = %d, want 0 (%+v)", rep.BlockingOpenCount(), rep.TopUncovered)
	}
	if rep.DeviceOpenCount != 1 || rep.OpenCount != 1 {
		t.Fatalf("expected only the device-required cell open: %+v", rep)
	}
}

func TestSeedFrontierSurfacesDeclaredScopePG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("frontier scope", "scope-safe seeding", TaskCreateOptions{
		TaskMode:            TaskModeCoverage,
		CoverageRiskClasses: []string{"injection"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.test", "declared root"); err != nil {
		t.Fatal(err)
	}
	inID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://api.example.test/in", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	outID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://outside.example.org/out", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	added, _, err := as.SeedFrontierSurfaces(task.ID, []*Asset{{ID: inID}, {ID: outID}})
	if err != nil || added != 1 {
		t.Fatalf("SeedFrontierSurfaces = %d, %v; want only the declared-scope asset seeded", added, err)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OpenCount != 1 || rep.TopUncovered[0].Surface != "https://api.example.test/in" {
		t.Fatalf("seeded cells = %+v", rep.TopUncovered)
	}
	added, _, err = as.SeedFrontierSurfaces(task.ID, []*Asset{{ID: outID}})
	if err != nil || added != 0 {
		t.Fatalf("out-of-scope seed added=%d err=%v", added, err)
	}
}
