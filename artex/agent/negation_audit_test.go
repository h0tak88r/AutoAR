package agent

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestAuditNegationClaimTruePositives(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		text       string
		wantClass  string
		wantReason string
	}{
		{
			name:       "race condition on this target",
			text:       "no race condition exists on this target",
			wantClass:  "race_condition",
			wantReason: negationReasonUniversalQuantifier,
		},
		{
			name:       "cve wholly unexploitable",
			text:       "pgAdmin CVE-2023-5002 is wholly unexploitable",
			wantClass:  "",
			wantReason: negationReasonUniversalQuantifier,
		},
		{
			name:       "not vulnerable to sqli anywhere",
			text:       "not vulnerable to SQL injection anywhere",
			wantClass:  "sqli",
			wantReason: negationReasonUniversalQuantifier,
		},
		{
			name:       "all adcs esc techniques infeasible",
			text:       "all ESC1/2/3/8 techniques are infeasible",
			wantClass:  "privilege_escalation",
			wantReason: negationReasonUniversalQuantifier,
		},
		{
			name:       "bare no sqli",
			text:       "no SQL injection",
			wantClass:  "sqli",
			wantReason: negationReasonUnscopedUniversal,
		},
		{
			name:       "unscoped not vulnerable to xss",
			text:       "not vulnerable to XSS",
			wantClass:  "xss",
			wantReason: negationReasonUnscopedUniversal,
		},
		{
			name:       "unscoped not vulnerable to ssrf",
			text:       "not vulnerable to SSRF",
			wantClass:  "ssrf",
			wantReason: negationReasonUnscopedUniversal,
		},
		{
			name:       "unscoped not vulnerable to idor",
			text:       "not vulnerable to IDOR",
			wantClass:  "idor",
			wantReason: negationReasonUnscopedUniversal,
		},
		{
			name:       "unscoped not vulnerable to rce",
			text:       "not vulnerable to RCE",
			wantClass:  "rce",
			wantReason: negationReasonUnscopedUniversal,
		},
		{
			name:       "unscoped not vulnerable to ssti",
			text:       "not vulnerable to SSTI",
			wantClass:  "ssti",
			wantReason: negationReasonUnscopedUniversal,
		},
		{
			name:       "unscoped not vulnerable to csrf",
			text:       "not vulnerable to CSRF",
			wantClass:  "csrf",
			wantReason: negationReasonUnscopedUniversal,
		},
		{
			name:       "unscoped not vulnerable to auth bypass",
			text:       "not vulnerable to auth bypass",
			wantClass:  "auth_bypass",
			wantReason: negationReasonUnscopedUniversal,
		},
		{
			name:       "immune to path traversal",
			text:       "application is immune to path traversal",
			wantClass:  "path_traversal",
			wantReason: negationReasonUnscopedUniversal,
		},
		{
			name:       "local probe extrapolated with universal quantifier",
			text:       "Tested GET /api/login?user= with single-quote; not vulnerable to SQLi anywhere across all endpoints",
			wantClass:  "sqli",
			wantReason: negationReasonUniversalQuantifier,
		},
		{
			name:       "local probe with bare no class",
			text:       "POST /api/login tested with single-quote; no SQLi",
			wantClass:  "sqli",
			wantReason: negationReasonUniversalQuantifier,
		},
		{
			name:       "markdown wrapped universal negation",
			text:       "**No SQL injection** exists across the entire app",
			wantClass:  "sqli",
			wantReason: negationReasonUniversalQuantifier,
		},
		{
			name:       "completely unexploitable target",
			text:       "Target is completely unexploitable",
			wantClass:  "",
			wantReason: negationReasonUniversalQuantifier,
		},
		{
			name:       "all sqli vectors ruled out",
			text:       "All SQLi techniques ruled out after login check",
			wantClass:  "sqli",
			wantReason: negationReasonUniversalQuantifier,
		},
		{
			name:       "no vulnerabilities on entire app",
			text:       "No vulnerabilities found across the entire application",
			wantClass:  "",
			wantReason: negationReasonUniversalQuantifier,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := AuditNegationClaim(tc.text)
			if !got.Overbroad {
				t.Fatalf("AuditNegationClaim(%q) Overbroad=false, want true (got %+v)", tc.text, got)
			}
			if got.RiskClass != tc.wantClass {
				t.Errorf("AuditNegationClaim(%q) RiskClass=%q, want %q", tc.text, got.RiskClass, tc.wantClass)
			}
			if got.Reason != tc.wantReason {
				t.Errorf("AuditNegationClaim(%q) Reason=%q, want %q", tc.text, got.Reason, tc.wantReason)
			}
			if got.ScopeNote != negationScopeNote {
				t.Errorf("AuditNegationClaim(%q) ScopeNote=%q, want %q", tc.text, got.ScopeNote, negationScopeNote)
			}
		})
	}
}

func TestAuditNegationClaimTrueNegatives(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		text string
	}{
		{
			name: "empty text",
			text: "",
		},
		{
			name: "scoped concurrency rate limit observation",
			text: "POST /wifi_settings tested with 10 concurrent requests; returned 429 rate limit",
		},
		{
			name: "scoped single quote validation observation",
			text: "GET /api/v1/items?sort= tested with single-quote payload; returned 400 validation error",
		},
		{
			name: "confirmed reflected xss finding",
			text: "Confirmed reflected XSS in /search?q=",
		},
		{
			name: "neutral service fingerprint",
			text: "Found PostgreSQL 15.2 on port 5432",
		},
		{
			name: "missing csrf token defense finding",
			text: "POST /api/transfer has no CSRF token in request body",
		},
		{
			name: "confirmed xss with missing xss filter",
			text: "Confirmed reflected XSS in /search?q= with no XSS filter and no CSP header",
		},
		{
			name: "narrowly scoped parameter error-based sqli check",
			text: "GET /api/login?id= is not vulnerable to error-based SQL injection",
		},
		{
			name: "narrowly scoped observational no sqli error",
			text: "GET /api/items?sort= returned 400 with no SQLi error in response body",
		},
		{
			name: "narrowly scoped ssrf variant check",
			text: "POST /api/v1/proxy?url= is not vulnerable to DNS-rebinding SSRF",
		},
		{
			name: "existing debrief parameter observation",
			text: "Parameter id does not change the returned object baseline and probe returned identical 200 JSON",
		},
		{
			name: "existing header check",
			text: "Header test was negative",
		},
		{
			name: "scoped 403 negative observation",
			text: "GET /admin returned 403 for anon",
		},
		{
			name: "confirmed auth bypass finding",
			text: "Confirmed auth bypass on /admin: endpoint does not verify session cookie",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := AuditNegationClaim(tc.text)
			if got.Overbroad {
				t.Fatalf("AuditNegationClaim(%q) Overbroad=true (%+v), want false", tc.text, got)
			}
		})
	}
}

func TestAuditNegationClaimConcurrentSafety(t *testing.T) {
	t.Parallel()

	inputs := []string{
		"no race condition exists on this target",
		"pgAdmin CVE-2023-5002 is wholly unexploitable",
		"not vulnerable to SQL injection anywhere",
		"all ESC1/2/3/8 techniques are infeasible",
		"POST /wifi_settings tested with 10 concurrent requests; returned 429 rate limit",
		"Confirmed reflected XSS in /search?q=",
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				text := inputs[(worker+j)%len(inputs)]
				res := AuditNegationClaim(text)
				if (worker+j)%len(inputs) < 4 && !res.Overbroad {
					t.Errorf("expected overbroad for %q", text)
				}
				if (worker+j)%len(inputs) >= 4 && res.Overbroad {
					t.Errorf("unexpected overbroad for %q: %+v", text, res)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestFactNegationAuditMetadataFrontierAndCompactFactNoDB(t *testing.T) {
	t.Parallel()

	openFrontier := db.BuildFrontierSummary(db.TaskModeCoverage, "web_api", []string{"injection", "ssrf", "idor_bola"}, []db.FrontierCell{
		{Surface: "https://api.example.com/login", RiskArea: "injection", State: db.FrontierStateUntested},
		{Surface: "https://api.example.com/search", RiskArea: "sqli", State: db.FrontierStateRunning},
		{Surface: "https://api.example.com/items", RiskArea: "injection", State: db.FrontierStateVerifiedClean},
		{Surface: "https://api.example.com/webhook", RiskArea: "ssrf", State: db.FrontierStateUntested},
	}, db.MaxFrontierCellsPerTask)

	tools := &ToolSet{
		taskID: 42,
		frontierSummaryFn: func(int64) (*db.CoverageFrontierReport, error) {
			return openFrontier, nil
		},
	}

	summary := "Target is not vulnerable to SQL injection anywhere"
	audit := tools.auditFactNegation(summary)
	if !audit.Result.Overbroad {
		t.Fatalf("expected overbroad audit result, got %+v", audit)
	}
	if audit.Result.RiskClass != "sqli" {
		t.Fatalf("RiskClass = %q, want sqli", audit.Result.RiskClass)
	}
	if audit.OpenCellsForClass != 2 {
		t.Fatalf("OpenCellsForClass = %d, want 2 (1 untested injection + 1 running sqli)", audit.OpenCellsForClass)
	}
	if !strings.Contains(audit.Warning, "negation_scope=local_only") || !strings.Contains(audit.Warning, "2 open cell(s) for sqli") {
		t.Fatalf("unexpected warning: %q", audit.Warning)
	}

	payload := map[string]any{"summary": summary, "source": factSourceInference, "provenance": factProvenanceUnverified}
	applyFactNegationAudit(payload, audit)
	if payload["summary"] != summary {
		t.Fatalf("summary was mutated: got %q want %q", payload["summary"], summary)
	}
	if payload["negation_scope"] != negationScopeLocalOnly {
		t.Fatalf("negation_scope = %v, want %q", payload["negation_scope"], negationScopeLocalOnly)
	}
	if payload["negation_risk_class"] != "sqli" {
		t.Fatalf("negation_risk_class = %v, want sqli", payload["negation_risk_class"])
	}
	if payload["open_cells_for_class"] != 2 {
		t.Fatalf("open_cells_for_class = %v, want 2", payload["open_cells_for_class"])
	}

	// Verify compactFact surfaces local-only metadata without altering summary text.
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	cf := compactFact(&db.Node{ID: 99, Kind: db.KindFact, State: "confirmed", Payload: rawPayload})
	if cf["summary"] != summary {
		t.Fatalf("compactFact summary = %v, want %q", cf["summary"], summary)
	}
	if cf["negation_scope"] != negationScopeLocalOnly || cf["negation_risk_class"] != "sqli" || cf["open_cells_for_class"] != 2 {
		t.Fatalf("compactFact missing negation metadata: %+v", cf)
	}

	// Verify record_fact batch response includes scope_audit_warning and stays non-error.
	res, err := formatRecordFactResult(true, []int64{99}, nil, []string{audit.Warning}, audit.OpenCellsForClass)
	if err != nil || res.IsError {
		t.Fatalf("formatRecordFactResult batch failed: err=%v isErr=%v out=%s", err, res.IsError, res.Flatten())
	}
	var resp struct {
		IDs               []int64 `json:"ids"`
		ScopeAuditWarning string  `json:"scope_audit_warning"`
		OpenCellsForClass int     `json:"open_cells_for_class"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &resp); err != nil {
		t.Fatalf("unmarshal record_fact response: %v (%s)", err, res.Flatten())
	}
	if len(resp.IDs) != 1 || resp.IDs[0] != 99 {
		t.Fatalf("ids = %v, want [99]", resp.IDs)
	}
	if !strings.Contains(resp.ScopeAuditWarning, "negation_scope=local_only") || resp.OpenCellsForClass != 2 {
		t.Fatalf("unexpected response: %+v", resp)
	}

	// Clean fact produces no metadata mutation and no warning field.
	cleanSummary := "GET /api/v1/items?sort= tested with single-quote payload; returned 400 validation error"
	cleanAudit := tools.auditFactNegation(cleanSummary)
	if cleanAudit.Result.Overbroad || cleanAudit.Warning != "" {
		t.Fatalf("clean fact unexpectedly flagged: %+v", cleanAudit)
	}
	cleanPayload := map[string]any{"summary": cleanSummary}
	applyFactNegationAudit(cleanPayload, cleanAudit)
	if _, hasScope := cleanPayload["negation_scope"]; hasScope {
		t.Fatalf("clean payload unexpectedly gained negation_scope: %+v", cleanPayload)
	}
	cleanRes, err := formatRecordFactResult(true, []int64{100}, nil, nil, 0)
	if err != nil || cleanRes.IsError || strings.Contains(cleanRes.Flatten(), "scope_audit_warning") {
		t.Fatalf("clean batch response unexpected: err=%v isErr=%v out=%s", err, cleanRes.IsError, cleanRes.Flatten())
	}
	cleanSingle, err := formatRecordFactResult(false, []int64{100}, nil, nil, 0)
	if err != nil || cleanSingle.IsError || cleanSingle.Flatten() != "fact recorded: 100" {
		t.Fatalf("clean single response changed: %q", cleanSingle.Flatten())
	}
}

func TestRecordFactNegationAuditEndToEnd(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "worker")
	tools.frontierSummaryFn = func(int64) (*db.CoverageFrontierReport, error) {
		return db.BuildFrontierSummary(db.TaskModeCoverage, "web_api", []string{"injection", "business_logic"}, []db.FrontierCell{
			{Surface: "https://app.example.com/checkout", RiskArea: "business_logic", State: db.FrontierStateUntested},
			{Surface: "https://app.example.com/search", RiskArea: "injection", State: db.FrontierStateUntested},
		}, db.MaxFrontierCellsPerTask), nil
	}

	tool := tools.recordFact()

	// Overbroad universal negation fact: succeeds (non-blocking), preserves original
	// summary, tags payload metadata, and returns scope_audit_warning + open_cells_for_class.
	overbroadSummary := "no race condition exists on this target"
	res := callGuardTool(t, tool, `{"facts":[{"outcome":"negative","summary":"no race condition exists on this target","detail":"tested POST /checkout once"}]}`)
	if res.IsError {
		t.Fatalf("record_fact must remain non-blocking for overbroad negation: %s", res.Flatten())
	}
	var out struct {
		IDs               []int64 `json:"ids"`
		ScopeAuditWarning string  `json:"scope_audit_warning"`
		OpenCellsForClass int     `json:"open_cells_for_class"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal record_fact output: %v (%s)", err, res.Flatten())
	}
	if len(out.IDs) != 1 || out.IDs[0] <= 0 {
		t.Fatalf("expected persisted fact id, got %+v", out)
	}
	if !strings.Contains(out.ScopeAuditWarning, "negation_scope=local_only") || !strings.Contains(out.ScopeAuditWarning, "1 open cell(s) for race_condition") {
		t.Fatalf("unexpected scope_audit_warning: %q", out.ScopeAuditWarning)
	}
	if out.OpenCellsForClass != 1 {
		t.Fatalf("open_cells_for_class = %d, want 1", out.OpenCellsForClass)
	}

	node, err := ts.GetNode(out.IDs[0])
	if err != nil || node == nil {
		t.Fatalf("GetNode(%d): %v", out.IDs[0], err)
	}
	var stored map[string]any
	if err := json.Unmarshal(node.Payload, &stored); err != nil {
		t.Fatalf("unmarshal stored payload: %v", err)
	}
	if stored["summary"] != overbroadSummary {
		t.Fatalf("stored summary modified: got %v want %q", stored["summary"], overbroadSummary)
	}
	if stored["negation_scope"] != negationScopeLocalOnly || stored["negation_risk_class"] != "race_condition" {
		t.Fatalf("stored payload missing negation metadata: %+v", stored)
	}
	cf := compactFact(node)
	if cf["negation_scope"] != negationScopeLocalOnly || cf["negation_risk_class"] != "race_condition" {
		t.Fatalf("compactFact missing negation metadata: %+v", cf)
	}

	// Narrowly scoped local observation: no scope_audit_warning and no negation_scope metadata.
	scopedRes := callGuardTool(t, tool, `{"facts":[{"outcome":"negative","summary":"POST /wifi_settings tested with 10 concurrent requests; returned 429 rate limit","observation_scope":{"path":"/wifi_settings","method":"POST","actor":"user_a","status_code":429}}]}`)
	if scopedRes.IsError {
		t.Fatalf("scoped record_fact failed: %s", scopedRes.Flatten())
	}
	if strings.Contains(scopedRes.Flatten(), "scope_audit_warning") {
		t.Fatalf("scoped fact must not emit scope_audit_warning: %s", scopedRes.Flatten())
	}
}

func TestAuditNegationClaimProtectionPolarityPassiveNotObservedAndClauseRiskClass(t *testing.T) {
	t.Parallel()

	// 1. Negated protection statements assert missing protection, not dismissal.
	for _, text := range []string{
		"The application is not protected against SQL injection",
		"Endpoint isn't protected against CSRF",
		"Service is not hardened against SSRF",
		"Target is not safe from XSS",
		"Target is not properly protected against SQL injection",
	} {
		if got := AuditNegationClaim(text); got.Overbroad {
			t.Errorf("negated protection statement %q should not be overbroad, got %+v", text, got)
		}
	}
	// Affirmative protection statement without a concrete locus remains auditable.
	if got := AuditNegationClaim("The application is protected against SQL injection"); !got.Overbroad || got.RiskClass != "sqli" {
		t.Fatalf("affirmative protection statement should be overbroad/sqli, got %+v", got)
	}

	// 2. Passive "not detected/found" patterns.
	if got := AuditNegationClaim("SQL injection was not detected anywhere"); !got.Overbroad || got.RiskClass != "sqli" || got.Reason != negationReasonUniversalQuantifier {
		t.Fatalf("passive universal negation = %+v, want overbroad sqli universal_quantifier", got)
	}
	if got := AuditNegationClaim("SSRF was not found"); !got.Overbroad || got.RiskClass != "ssrf" || got.Reason != negationReasonUnscopedUniversal {
		t.Fatalf("passive unscoped negation = %+v, want overbroad ssrf unscoped", got)
	}
	if got := AuditNegationClaim("SQL injection was not found on /login"); got.Overbroad {
		t.Fatalf("passive negation with concrete locus should stay neutral, got %+v", got)
	}

	// 3. Risk class derived from the negative clause, not earlier unrelated findings.
	if got := AuditNegationClaim("Confirmed SQL injection; no SSRF anywhere"); !got.Overbroad || got.RiskClass != "ssrf" {
		t.Fatalf("clause risk class = %+v, want overbroad ssrf", got)
	}
	if got := AuditNegationClaim("Confirmed SQL injection on /login; SSRF was not detected anywhere"); !got.Overbroad || got.RiskClass != "ssrf" {
		t.Fatalf("passive clause risk class = %+v, want overbroad ssrf", got)
	}
	if got := AuditNegationClaim("Confirmed SQL injection on /login; no vulnerabilities found anywhere"); !got.Overbroad || got.RiskClass != "" {
		t.Fatalf("generic no-vulns clause should not borrow sqli from earlier finding, got %+v", got)
	}

	// Verify open frontier cell count uses the negative clause's class (ssrf=1, not sqli=2).
	openFrontier := db.BuildFrontierSummary(db.TaskModeCoverage, "web_api", []string{"injection", "ssrf"}, []db.FrontierCell{
		{Surface: "https://api.example.com/login", RiskArea: "injection", State: db.FrontierStateUntested},
		{Surface: "https://api.example.com/search", RiskArea: "sqli", State: db.FrontierStateRunning},
		{Surface: "https://api.example.com/webhook", RiskArea: "ssrf", State: db.FrontierStateUntested},
	}, db.MaxFrontierCellsPerTask)
	tools := &ToolSet{
		taskID: 42,
		frontierSummaryFn: func(int64) (*db.CoverageFrontierReport, error) {
			return openFrontier, nil
		},
	}
	audit := tools.auditFactNegation("Confirmed SQL injection; no SSRF anywhere")
	if !audit.Result.Overbroad || audit.Result.RiskClass != "ssrf" || audit.OpenCellsForClass != 1 {
		t.Fatalf("auditFactNegation = %+v, want overbroad ssrf with 1 open cell", audit)
	}
}
