package db

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestCanonicalCoverageRiskAreas(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		// Exact four observed human-readable labels from v0.7.2 web_api tasks.
		{"authn exact", "Authentication / Session Management", []string{"authn_authz"}},
		{"idor exact", "Broken Access Control (IDOR/BOLA)", []string{"idor_bola"}},
		{"compound exact", "Mass Assignment / SSRF / Business Logic", []string{"business_logic", "ssrf"}},
		{"misconfig exact", "Security Misconfiguration / Information Disclosure", []string{"misconfig"}},

		// Mixed case, punctuation, and whitespace variants.
		{"authn slash no spaces", "Authentication/Session Management", []string{"authn_authz"}},
		{"authn dash and extra space", "  AUTHENTICATION -  session   management \n", []string{"authn_authz"}},
		{"idor punctuation variant", "broken-access-control: IDOR / BOLA", []string{"idor_bola"}},
		{"compound punctuation variant", "Mass-Assignment/SSRF/Business_Logic", []string{"business_logic", "ssrf"}},
		{"misconfig ampersand", "Security Misconfiguration & Information Disclosure", []string{"misconfig"}},

		// Reviewed single-label aliases.
		{"authentication", "Authentication", []string{"authn_authz"}},
		{"session management", "Session Management", []string{"authn_authz"}},
		{"broken access control", "Broken Access Control", []string{"idor_bola"}},
		{"access control", "Access Control", []string{"idor_bola"}},
		{"idor", "IDOR", []string{"idor_bola"}},
		{"bola", "BOLA", []string{"idor_bola"}},
		{"mass assignment", "Mass Assignment", []string{"business_logic"}},
		{"security misconfiguration", "Security Misconfiguration", []string{"misconfig"}},
		{"information disclosure", "Information Disclosure", []string{"misconfig"}},
		{"secrets family compound", "Sensitive Information Exposure / Secrets Leakage", []string{"secrets_leakage"}},
		{"sensitive information exposure", "Sensitive Information Exposure", []string{"secrets_leakage"}},
		{"secrets leakage", "Secrets Leakage", []string{"secrets_leakage"}},

		// Unknown / agent-authored sub-classes remain untouched (no fuzzy matching).
		{"sqli unchanged", "SQLi", []string{"sqli"}},
		{"xss unchanged", "XSS", []string{"xss"}},
		{"path_traversal unchanged", "path_traversal", []string{"path_traversal"}},
		{"secrets_leakage canonical", "secrets_leakage", []string{"secrets_leakage"}},
		{"custom check unchanged", "Custom_Check", []string{"custom_check"}},
		{"no fuzzy match on authn phrase", "authentication bypass via jwt", []string{"authentication bypass via jwt"}},

		// Built-in profile classes stay unchanged (including auth_access session_mgmt).
		{"session_mgmt preserved", "session_mgmt", []string{"session_mgmt"}},
		{"authn_bypass preserved", "authn_bypass", []string{"authn_bypass"}},
		{"route_discovery preserved", "route_discovery", []string{"route_discovery"}},

		// Empty / whitespace / control-only input.
		{"empty", "", nil},
		{"whitespace only", "  \t\n\r ", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CanonicalCoverageRiskAreas(tc.raw)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("CanonicalCoverageRiskAreas(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}

	// Verify every built-in profile class maps strictly to itself.
	for _, profile := range CoverageProfileNames() {
		classes, _ := CoverageProfileClasses(profile)
		for _, c := range classes {
			got := CanonicalCoverageRiskAreas(c)
			if !reflect.DeepEqual(got, []string{c}) {
				t.Fatalf("profile %q class %q canonicalized to %v, want [%s]", profile, c, got, c)
			}
		}
	}

	// Returned slice must be a fresh copy so callers cannot corrupt the alias table.
	first := CanonicalCoverageRiskAreas("Mass Assignment / SSRF / Business Logic")
	first[0] = "mutated"
	second := CanonicalCoverageRiskAreas("Mass Assignment / SSRF / Business Logic")
	if !reflect.DeepEqual(second, []string{"business_logic", "ssrf"}) {
		t.Fatalf("alias table mutated by caller: got %v", second)
	}
}

func TestBuildCoverageLedgerMatchesAliasMandatoryClasses(t *testing.T) {
	t.Parallel()
	// Canonical entry satisfies equivalent single-class alias mandatory label.
	l := BuildCoverageLedger(
		[]CoverageEntry{{Surface: "/v1/orders", RiskArea: "idor_bola", Outcome: OutcomeNoIssueFound, Evidence: "fact#1"}},
		[]string{"Broken Access Control (IDOR/BOLA)"},
		CoverageCompleteness{},
	)
	if len(l.Unexamined) != 0 || len(l.Gaps) != 0 {
		t.Fatalf("canonical entry did not satisfy alias mandatory class: unexamined=%v gaps=%v", l.Unexamined, l.Gaps)
	}

	// Compound mandatory label requires BOTH canonical classes to be present.
	partial := BuildCoverageLedger(
		[]CoverageEntry{{Surface: "/v1/orders", RiskArea: "business_logic", Outcome: OutcomeNoIssueFound, Evidence: "fact#2"}},
		[]string{"Mass Assignment / SSRF / Business Logic"},
		CoverageCompleteness{},
	)
	if len(partial.Unexamined) != 1 {
		t.Fatalf("partial compound coverage should remain unexamined: unexamined=%v", partial.Unexamined)
	}
	full := BuildCoverageLedger(
		[]CoverageEntry{
			{Surface: "/v1/orders", RiskArea: "business_logic", Outcome: OutcomeNoIssueFound, Evidence: "fact#2"},
			{Surface: "/v1/orders", RiskArea: "ssrf", Outcome: OutcomeNoIssueFound, Evidence: "fact#3"},
		},
		[]string{"Mass Assignment / SSRF / Business Logic"},
		CoverageCompleteness{},
	)
	if len(full.Unexamined) != 0 || len(full.Gaps) != 0 {
		t.Fatalf("complete compound coverage should satisfy mandatory class: unexamined=%v gaps=%v", full.Unexamined, full.Gaps)
	}
}

func TestEffectiveCoverageRiskAreasCanonicalizesAliasGoalsPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("alias goals effective classes", "dedupe alias goals against web_api", TaskCreateOptions{
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "web_api",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	exp := d.Exploration(task.ExplorationID)
	aliasGoals := []string{
		"Authentication / Session Management",
		"Broken Access Control (IDOR/BOLA)",
		"Mass Assignment / SSRF / Business Logic",
		"Security Misconfiguration / Information Disclosure",
	}
	for _, vc := range aliasGoals {
		if _, err := exp.AddGoal(map[string]any{"text": "Audit " + vc, "vulnclass": vc}, "test"); err != nil {
			t.Fatal(err)
		}
	}

	got, profile, active, err := d.Assets().effectiveCoverageRiskAreas(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !active || profile != "web_api" {
		t.Fatalf("active=%v profile=%q, want true web_api", active, profile)
	}
	want, _ := CoverageProfileClasses("web_api")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("effectiveCoverageRiskAreas = %v, want profile classes only %v", got, want)
	}
}

func TestSeedFrontierAliasGoalsNoDuplicateCellsPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("alias goals seeding 63 surfaces", "verify 63 surfaces seed once per canonical class", TaskCreateOptions{
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "web_api",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	as := d.Assets()
	rootDomain := fmt.Sprintf("alias-seed-%d.test", task.ID)
	host := "api." + rootDomain
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain = $1 OR domain = $2 OR root_domain = $2 OR url LIKE $3`, host, rootDomain, "https://"+host+"/%")
	})
	if _, err := as.AddOperatorScope(task.ID, "subdomain", host, "declared test scope"); err != nil {
		t.Fatal(err)
	}
	// UpsertEndpoint creates 1 parent subdomain asset (host) plus 62 distinct
	// endpoint assets = 63 in-scope surfaces total.
	const surfaceCount = 63
	for i := 1; i <= surfaceCount-1; i++ {
		if _, err := as.UpsertEndpoint(UpsertEndpointReq{
			URL:    fmt.Sprintf("https://%s/v1/resource-%02d", host, i),
			Method: "GET",
			TaskID: task.ID,
		}); err != nil {
			t.Fatal(err)
		}
	}
	exp := d.Exploration(task.ExplorationID)
	aliasGoals := []string{
		"Authentication / Session Management",
		"Broken Access Control (IDOR/BOLA)",
		"Mass Assignment / SSRF / Business Logic",
		"Security Misconfiguration / Information Disclosure",
	}
	for _, vc := range aliasGoals {
		if _, err := exp.AddGoal(map[string]any{"text": "Audit " + vc, "vulnclass": vc}, "test"); err != nil {
			t.Fatal(err)
		}
	}

	added, capped, err := as.RefreshFrontierFromTaskAssets(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if capped {
		t.Fatalf("unexpected frontier cap on 63 surfaces x 7 classes (added=%d)", added)
	}

	wantClasses, _ := CoverageProfileClasses("web_api")
	wantTotal := surfaceCount * len(wantClasses)

	rows, err := d.Query(`SELECT risk_area, COUNT(*) FROM coverage_frontier WHERE task_id=$1 GROUP BY risk_area ORDER BY risk_area`, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	byRisk := map[string]int{}
	total := 0
	for rows.Next() {
		var ra string
		var cnt int
		if err := rows.Scan(&ra, &cnt); err != nil {
			t.Fatal(err)
		}
		byRisk[ra] = cnt
		total += cnt
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	authnAndAlias := byRisk["authn_authz"] + byRisk["authentication / session management"]
	if byRisk["authn_authz"] != surfaceCount || authnAndAlias != surfaceCount {
		t.Fatalf("authn_authz cells=%d (authn_authz + alias=%d), want %d; all=%v", byRisk["authn_authz"], authnAndAlias, surfaceCount, byRisk)
	}
	if total != wantTotal {
		t.Fatalf("total seeded frontier cells=%d, want %d (63 x %d); byRisk=%v", total, wantTotal, len(wantClasses), byRisk)
	}
	for _, alias := range aliasGoals {
		lower := strings.ToLower(alias)
		if cnt := byRisk[lower]; cnt > 0 {
			t.Fatalf("alias risk_area %q seeded %d duplicate frontier cells; byRisk=%v", lower, cnt, byRisk)
		}
	}
}

func TestRecordCoverageCanonicalizesAliasAndCompoundPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("alias record_coverage", "canonicalize risk_area on write", TaskCreateOptions{
		TaskMode:        TaskModeCoverage,
		CoverageProfile: "web_api",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	as := d.Assets()
	rootDomain := fmt.Sprintf("alias-rec-%d.test", task.ID)
	host := "api." + rootDomain
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain = $1 OR domain = $2 OR root_domain = $2 OR url LIKE $3`, host, rootDomain, "https://"+host+"/%")
	})
	surface := fmt.Sprintf("https://%s/v1/orders", host)
	if _, err := as.AddOperatorScope(task.ID, "subdomain", host, "declared test scope"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{
		URL:    surface,
		Method: "GET",
		TaskID: task.ID,
	}); err != nil {
		t.Fatal(err)
	}
	exp := d.Exploration(task.ExplorationID)
	if _, err := exp.AddGoal(map[string]any{"text": "Check BOLA", "vulnclass": "Broken Access Control (IDOR/BOLA)"}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil {
		t.Fatal(err)
	}

	// Single-class alias writes canonical idor_bola and creates no alias cell.
	if err := as.RecordCoverage(task.ID, CoverageEntry{
		Surface:       surface,
		RiskArea:      "Broken Access Control (IDOR/BOLA)",
		Outcome:       OutcomeNoIssueFound,
		Evidence:      "fact#101",
		Proven:        true,
		ProvenMethods: []string{"GET"},
	}); err != nil {
		t.Fatal(err)
	}

	// Compound alias writes both canonical classes (business_logic, ssrf) atomically.
	if err := as.RecordCoverage(task.ID, CoverageEntry{
		Surface:       surface,
		RiskArea:      "Mass Assignment / SSRF / Business Logic",
		Outcome:       OutcomeNoIssueFound,
		Evidence:      "fact#102",
		Proven:        true,
		ProvenMethods: []string{"GET"},
	}); err != nil {
		t.Fatal(err)
	}

	ledger, err := as.CoverageLedger(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	gotLedger := map[string]string{}
	for _, e := range ledger.Entries {
		gotLedger[e.RiskArea] = e.Outcome
	}
	for _, want := range []string{"idor_bola", "business_logic", "ssrf"} {
		if gotLedger[want] != OutcomeNoIssueFound {
			t.Fatalf("coverage_ledger missing canonical %q (got %v)", want, gotLedger)
		}
	}
	for _, forbidden := range []string{"broken access control (idor/bola)", "mass assignment / ssrf / business logic"} {
		if _, exists := gotLedger[forbidden]; exists {
			t.Fatalf("alias %q leaked into coverage_ledger: %v", forbidden, gotLedger)
		}
	}
	if len(ledger.Unexamined) != 0 {
		t.Fatalf("alias goal should be satisfied by canonical idor_bola entry; unexamined=%v", ledger.Unexamined)
	}

	rows, err := d.Query(`SELECT risk_area, state FROM coverage_frontier WHERE task_id=$1 AND surface=$2`, task.ID, surface)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	gotFrontier := map[string]string{}
	for rows.Next() {
		var ra, st string
		if err := rows.Scan(&ra, &st); err != nil {
			t.Fatal(err)
		}
		gotFrontier[ra] = st
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"idor_bola", "business_logic", "ssrf"} {
		if gotFrontier[want] != FrontierStateVerifiedClean {
			t.Fatalf("coverage_frontier[%q] = %q, want %q; all=%v", want, gotFrontier[want], FrontierStateVerifiedClean, gotFrontier)
		}
	}
	for _, forbidden := range []string{"broken access control (idor/bola)", "mass assignment / ssrf / business logic"} {
		if _, exists := gotFrontier[forbidden]; exists {
			t.Fatalf("alias %q leaked into coverage_frontier: %v", forbidden, gotFrontier)
		}
	}
}

func TestRecordCoverageCompoundRespectsRowCapAtomicallyPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("compound cap", "atomic row cap check", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	if _, err := d.Exec(`INSERT INTO coverage_ledger(task_id, surface, risk_area, outcome)
SELECT $1, '/cap-' || g, 'xss', 'needs_follow_up' FROM generate_series(1, $2::int) g`, task.ID, MaxCoverageRowsPerTask-1); err != nil {
		t.Fatal(err)
	}

	as := d.Assets()
	// Compound label needs 2 new rows but only 1 slot remains: must fail atomically with 0 writes.
	err = as.RecordCoverage(task.ID, CoverageEntry{
		Surface:  "/overflow",
		RiskArea: "Mass Assignment / SSRF / Business Logic",
		Outcome:  OutcomeNeedsFollowUp,
	})
	if err == nil || !strings.Contains(err.Error(), "max 2000") {
		t.Fatalf("compound insert past cap: err=%v, want max 2000 error", err)
	}
	cnt, err := as.CoverageEntryCount(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cnt != MaxCoverageRowsPerTask-1 {
		t.Fatalf("partial write on cap failure: count=%d, want %d", cnt, MaxCoverageRowsPerTask-1)
	}
}
