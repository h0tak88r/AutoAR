package db

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeTaskModeAndCoverage(t *testing.T) {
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

func TestFrontierStateForOutcome(t *testing.T) {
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
		Surface:  "https://api.example.test/v1/orders",
		RiskArea: "idor_bola",
		Actor:    "anon",
		Outcome:  OutcomeNoIssueFound,
		Evidence: "fact#101",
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
		Surface:  "https://api.example.test/v1/orders",
		RiskArea: "injection",
		IntentID: intentID,
		Outcome:  OutcomeNoIssueFound,
		Evidence: "fact#202",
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
		Surface:  "https://api.example.test/v1/orders",
		RiskArea: "idor_bola",
		Actor:    "charlie",
		Outcome:  OutcomeReported,
		Evidence: "finding#9",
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

	// SeedFrontierSurfaces must strip URL credentials and collapse mixed-case hosts.
	added, _, err := as.SeedFrontierSurfaces(task.ID, []*Asset{
		{ID: 1, URL: "https://alice:TopSecret@API.example.test/search"},
		{ID: 1, URL: "https://api.example.test/search"},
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
		Surface:  "https://api.example.test/search",
		RiskArea: "injection",
		Actor:    "alice",
		Outcome:  OutcomeNoIssueFound,
		Evidence: "fact#501",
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
		Surface:  "https://api.example.test/search",
		RiskArea: "idor_bola",
		Actor:    "bob",
		Outcome:  OutcomeNoIssueFound,
		Evidence: "fact#502",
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
