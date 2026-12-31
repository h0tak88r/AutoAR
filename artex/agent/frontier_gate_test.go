package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
)

func TestDebriefFalsifiedClaimsPropagateVerifiedScopesWithoutSecrets(t *testing.T) {
	t.Parallel()
	// Case A: curl/MITM exchange cited in FALSIFIED_CLAIMS resolved via
	// TaskTrafficScopeLookup + VerifiedScopeFromCapturedExchange (no raw secret leak).
	reqHead := "POST /reset/SuperSecretResetToken99 HTTP/1.1\r\n" +
		"Host: app.example.test\r\n" +
		"Cookie: session=RAW_COOKIE_SHOULD_NEVER_LEAK_123\r\n" +
		"Authorization: Bearer RAW_JWT_SHOULD_NEVER_LEAK_456\r\n\r\n"
	captured := VerifiedScopeFromCapturedExchange("admin:RawPass99@app.example.test:8443", "POST", "https://app.example.test/reset/SuperSecretResetToken99", reqHead, 403, VerifiedModeSequential)
	if !strings.HasPrefix(captured.Principal, "auth:") || len(captured.Principal) != len("auth:")+8 {
		t.Fatalf("captured principal = %q, want auth:<8hex>", captured.Principal)
	}
	if captured.Host != "app.example.test" || captured.Method != "POST" || captured.Status != 403 {
		t.Fatalf("captured scope = %+v", captured)
	}
	if strings.Contains(captured.RouteTemplate, "SuperSecretResetToken99") || !strings.Contains(captured.RouteTemplate, "[redacted]") {
		t.Fatalf("captured route did not redact secret segment: %q", captured.RouteTemplate)
	}
	for _, s := range []string{captured.Label(), captured.Host, captured.RouteTemplate, captured.Principal} {
		for _, secret := range []string{"RAW_COOKIE", "RAW_JWT", "RawPass99", "SuperSecretResetToken99"} {
			if strings.Contains(s, secret) {
				t.Fatalf("secret %q leaked into %q", secret, s)
			}
		}
	}

	rec := &scopedDebriefRecorder{
		fakeDebriefRecorder: fakeDebriefRecorder{allowed: map[string]bool{"1700000000-0101": true}, task: 7},
		scopes:              map[string]VerifiedScope{"1700000000-0101": captured},
	}
	d := Debrief{
		FalsifiedClaims: []DebriefClaim{{
			Claim:       "POST /reset denied for authenticated session",
			Evidence:    "returned 403 via curl",
			ExchangeIDs: []string{"1700000000-0101"},
		}},
	}
	got := verifyDebriefTraffic(context.Background(), 7, rec, d)
	if len(got.FalsifiedClaims) != 1 || len(got.FalsifiedClaims[0].VerifiedScopes) != 1 {
		t.Fatalf("expected verified scope on cited curl claim, got %+v", got.FalsifiedClaims)
	}
	if got.FalsifiedClaims[0].VerifiedScopes[0].Principal != captured.Principal {
		t.Fatalf("principal = %q, want %q", got.FalsifiedClaims[0].VerifiedScopes[0].Principal, captured.Principal)
	}

	// Case D: Same-debrief cross-reference from OBSERVED_DELTAS when route/method matches.
	recD := &scopedDebriefRecorder{
		fakeDebriefRecorder: fakeDebriefRecorder{allowed: map[string]bool{"1700000000-0401": true}, task: 7},
		scopes: map[string]VerifiedScope{
			"1700000000-0401": {Principal: "anon", Mode: VerifiedModeSequential, Method: "POST", Status: 403, Host: "api.example.test", RouteTemplate: "/billing"},
		},
	}
	debCross := verifyDebriefTraffic(context.Background(), 7, recD, Debrief{
		FalsifiedClaims: []DebriefClaim{{Claim: "POST /billing rejected", Evidence: "403 observed"}},
		ObservedDeltas:  []DebriefDelta{{Delta: "header varied", ExchangeIDs: []string{"1700000000-0401"}}},
	})
	if len(debCross.FalsifiedClaims) != 1 || len(debCross.FalsifiedClaims[0].VerifiedScopes) != 1 {
		t.Fatalf("expected same-debrief correlation on matching route/method, got %+v", debCross.FalsifiedClaims)
	}
	// Percent-encoded and double-encoded sensitive parent segments must still redact.
	for _, encURL := range []string{
		"https://app.example.test/%72eset/SecretTok99",
		"https://app.example.test/%2572eset/SecretTok99",
	} {
		encScope := VerifiedScopeFromCapturedExchange("app.example.test", "POST", encURL, "", 403, VerifiedModeSequential)
		deduped := dedupeVerifiedScopes([]VerifiedScope{encScope}, 4)
		if strings.Contains(encScope.RouteTemplate, "SecretTok99") || strings.Contains(deduped[0].RouteTemplate, "SecretTok99") {
			t.Fatalf("encoded sensitive parent leaked secret for %q: raw=%q deduped=%q", encURL, encScope.RouteTemplate, deduped[0].RouteTemplate)
		}
	}

	// Mismatched route/method hint must not fall back to an unrelated sole candidate.
	mismatch := matchDebriefClaimScopes("POST /billing returned 401", "denied", []VerifiedScope{
		{Principal: "anon", Mode: VerifiedModeSequential, Method: "GET", Status: 403, Host: "api.example.test", RouteTemplate: "/admin"},
	}, true)
	if len(mismatch) != 0 {
		t.Fatalf("mismatched hint fell back to unrelated candidate: %+v", mismatch)
	}
	// Candidate ambiguity past 32 unrelated entries must still be detected.
	many := []VerifiedScope{{Principal: "anon", Mode: VerifiedModeSequential, Method: "GET", Status: 403, Host: "api.example.test", RouteTemplate: "/admin"}}
	for i := 0; i < 40; i++ {
		many = append(many, VerifiedScope{Principal: "anon", Mode: VerifiedModeSequential, Method: "GET", Status: 200, Host: "api.example.test", RouteTemplate: fmt.Sprintf("/other/%d", i)})
	}
	many = append(many, VerifiedScope{Principal: "auth:11223344", Mode: VerifiedModeSequential, Method: "GET", Status: 403, Host: "api.example.test", RouteTemplate: "/admin"})
	if got := matchDebriefClaimScopes("GET /admin returned 403", "denied", many, true); len(got) != 0 {
		t.Fatalf("ambiguous match past 32 candidates should return nil, got %+v", got)
	}
}

func TestDebriefFalsifiedClaimsIntentCorrelationPG(t *testing.T) {
	rec := &fakeDebriefRecorder{allowed: map[string]bool{"1700000000-0201": true}, task: 7}
	// Case B: FALSIFIED_CLAIMS with NO explicit exchange_ids inherits exact
	// verified scope from the worker's intent activity when unambiguous.
	ts := guardTaskStore(t)
	intentID, err := ts.AddNode(db.KindIntent, map[string]any{"summary": "test admin route"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	appendWireActivityForNodeForTest(t, ts, intentID, "RawHTTP",
		`{"method":"GET","url":"https://api.example.test/admin","headers":[{"name":"Cookie","value":"sid=INTENT_SECRET_COOKIE_777"}]}`,
		`{"status":403,"exchange_id":"1700000000-0201"}`, false)
	act := db.Activity{
		NodeID: &intentID,
		Kind:   "result",
		Detail: "DEBRIEF:\nFALSIFIED_CLAIMS:\n- claim: GET /admin returns 403 Forbidden | evidence: probed with active session\nOBSERVED_DELTAS: []\nADJACENT_PIVOTS: []",
	}
	enriched := attachDebriefMetadata(context.Background(), 7, rec, act, ts)
	deb := debriefFromMetadata(enriched.Metadata)
	if deb == nil || len(deb.FalsifiedClaims) != 1 || len(deb.FalsifiedClaims[0].VerifiedScopes) != 1 {
		t.Fatalf("expected intent-correlated verified scope on claim without exchange_ids, got %+v", deb)
	}
	vs := deb.FalsifiedClaims[0].VerifiedScopes[0]
	if !strings.HasPrefix(vs.Principal, "auth:") || vs.Method != "GET" || vs.Status != 403 {
		t.Fatalf("unexpected intent-correlated scope: %+v", vs)
	}
	if strings.Contains(string(enriched.Metadata), "INTENT_SECRET_COOKIE_777") {
		t.Fatalf("raw cookie leaked into debrief metadata: %s", string(enriched.Metadata))
	}

	// Case C: Ambiguous intent with two distinct routes & principals and a
	// generic claim mentioning neither must NOT guess a scope.
	ambigIntent, err := ts.AddNode(db.KindIntent, map[string]any{"summary": "mixed probe"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	appendWireActivityForNodeForTest(t, ts, ambigIntent, "RawHTTP",
		`{"method":"GET","url":"https://api.example.test/one"}`,
		`{"status":403,"exchange_id":"1700000000-0301"}`, false)
	appendWireActivityForNodeForTest(t, ts, ambigIntent, "RawHTTP",
		`{"method":"POST","url":"https://api.example.test/two","headers":[{"name":"Authorization","value":"Bearer TOKEN_TWO"}]}`,
		`{"status":401,"exchange_id":"1700000000-0302"}`, false)
	ambigAct := db.Activity{
		NodeID: &ambigIntent,
		Kind:   "result",
		Detail: "DEBRIEF:\nFALSIFIED_CLAIMS:\n- claim: target denied access | evidence: blocked\nOBSERVED_DELTAS: []\nADJACENT_PIVOTS: []",
	}
	ambigEnriched := attachDebriefMetadata(context.Background(), 7, rec, ambigAct, ts)
	ambigDeb := debriefFromMetadata(ambigEnriched.Metadata)
	if ambigDeb == nil || len(ambigDeb.FalsifiedClaims) != 1 || len(ambigDeb.FalsifiedClaims[0].VerifiedScopes) != 0 {
		t.Fatalf("ambiguous generic claim should not guess scope, got %+v", ambigDeb)
	}
}

func TestComputeUncoveredBlindSpotsCategoriesAndExclusions(t *testing.T) {
	t.Parallel()
	st403 := 403
	st200 := 200
	spots := ComputeUncoveredBlindSpots(FrontierGateInput{
		Endpoints: []FrontierEndpoint{
			{Host: "app.example.test", Route: "/api/orders", Method: "POST"},      // unprobed -> INCLUDED
			{Host: "app.example.test", Route: "/static/app.js", Method: "GET"},    // static -> EXCLUDED
			{Host: "app.example.test", Route: "/favicon.ico", Method: "GET"},      // static -> EXCLUDED
			{Host: "app.example.test", Route: "/trap/honey", Method: "GET"},       // decoy -> EXCLUDED
			{Host: "app.example.test", Route: "/trap/honey-child", Method: "GET"}, // chained decoy in Detail routes= -> EXCLUDED
			{Host: "app.example.test", Route: "/api/js-found", Method: "GET"},     // discovery-only fact (no probe evidence) -> INCLUDED
			{Host: "down.example.test", Route: "/api/health", Method: "GET"},      // unhealthy -> EXCLUDED
			{Host: "app.example.test", Route: "/api/probed", Method: "GET"},       // already probed -> EXCLUDED
			{Host: "app.example.test", Route: "/api/admin", Method: "GET"},        // anon-only sensitive -> INCLUDED as anon_only_sensitive
			{Host: "app.example.test", Route: "/api/admin-done", Method: "GET"},   // tested under auth -> EXCLUDED
			{Host: "app.example.test", Route: "/api/stalled-ep", Method: "POST"},  // stalled -> EXCLUDED
		},
		Facts: []map[string]any{
			{
				"id": 1, "outcome": "verified", "summary": "GET /api/probed returned 200",
				"verified_scope":    "[verified_scope: principal=auth:deadbeef mode=sequential method=GET status=200]",
				"observation_scope": &FactObservationScope{Host: "app.example.test", Path: "/api/probed", Method: "GET", Actor: "user", StatusCode: &st200},
			},
			{
				"id": 2, "outcome": "negative", "summary": "GET /api/admin returned 403 as anon",
				"verified_scope":    "[verified_scope: principal=anon mode=sequential method=GET status=403]",
				"observation_scope": &FactObservationScope{Host: "app.example.test", Path: "/api/admin", Method: "GET", Actor: "anon", StatusCode: &st403},
			},
			{
				"id": 3, "outcome": "negative", "summary": "GET /api/admin-done returned 403 as anon",
				"verified_scope":    "[verified_scope: principal=anon mode=sequential method=GET status=403]",
				"observation_scope": &FactObservationScope{Host: "app.example.test", Path: "/api/admin-done", Method: "GET", Actor: "anon", StatusCode: &st403},
			},
			{
				"id": 4, "outcome": "negative", "summary": "GET /api/admin-done returned 403 as auth",
				"verified_scope":    "[verified_scope: principal=auth:deadbeef mode=sequential method=GET status=403]",
				"observation_scope": &FactObservationScope{Host: "app.example.test", Path: "/api/admin-done", Method: "GET", Actor: "user", StatusCode: &st403},
			},
			{
				"id": 5, "outcome": "", "summary": "Discovered https://app.example.test/api/js-found in JavaScript bundle; 200 links",
			},
		},
		PassiveSignals: []PassiveSignalSummary{
			{Key: "dirty-1", Host: "app.example.test", Severity: "high", Kind: "DIRTY_STATE_MUTATION", Method: "POST", Template: "/api/balance", Consumed: false},
			{Key: "dirty-down", Host: "down.example.test", Severity: "high", Kind: "DIRTY_STATE_MUTATION", Method: "POST", Template: "/api/balance", Consumed: false},
			{Key: "decoy-1", Host: "app.example.test", Severity: "medium", Kind: "SUSPECTED_DECOY_TRAP", Method: "GET", Template: "/trap/honey", Detail: "provenance=unrendered_only routes=/trap/honey,/trap/honey-child baseline_responses=6 missing_upstream_headers=server"},
		},
		ProxyStacks: []traffic.ProxyStack{
			{Asset: "app.example.test", CandidateVhosts: []string{"internal.router", "tested.router"}, TestedVhosts: []string{"tested.router"}},
			{Asset: "down.example.test", CandidateVhosts: []string{"dead.router"}},
		},
		UnhealthyHosts: map[string]bool{"down.example.test": true},
		StalledKeys:    map[string]bool{"unprobed|app.example.test|/api/stalled-ep|probe": true},
	})

	byKind := map[string]FrontierBlindSpot{}
	for _, s := range spots {
		byKind[s.Kind+"|"+s.Route] = s
		if s.Host == "down.example.test" {
			t.Fatalf("unhealthy host leaked into blind spots: %+v", s)
		}
		if s.Route == "/trap/honey" || s.Route == "/trap/honey-child" || s.Route == "/static/app.js" || s.Route == "/favicon.ico" || s.Route == "/api/probed" || s.Route == "/api/admin-done" || s.Route == "/api/stalled-ep" {
			t.Fatalf("excluded route leaked into blind spots: %+v", s)
		}
	}
	for _, want := range []string{
		"unconsumed_causal_lead|/api/balance",
		"untested_candidate_vhost|vhost:internal.router",
		"anon_only_sensitive|/api/admin",
		"unprobed_route|/api/orders",
		"unprobed_route|/api/js-found",
	} {
		if _, ok := byKind[want]; !ok {
			t.Fatalf("missing expected blind spot %q; got %+v", want, spots)
		}
	}
	if len(spots) != 5 {
		t.Fatalf("unexpected blind spot count %d: %+v", len(spots), spots)
	}
	// Priority ordering: causal/vhost (3) before anon_only (2) before unprobed (1).
	if spots[0].Priority != 3 || spots[1].Priority != 3 || spots[2].Priority != 2 || spots[3].Priority != 1 || spots[4].Priority != 1 {
		t.Fatalf("unexpected priority ordering: %+v", spots)
	}

	// Verify target_health hint prefix "[Target health] Target host ..." extracts the host, not "health]".
	unhealthy := collectUnhealthyHostsForTask(nil, 0, nil, []TriggerEvent{{
		Kind:       "hint",
		HintOrigin: "target_health",
		Hints:      []string{"[Target health] Target host down.example.test:8443 stopped answering"},
	}})
	if !hostUnhealthy("down.example.test", unhealthy) {
		t.Fatalf("expected down.example.test in unhealthy hosts, got %+v", unhealthy)
	}
}

func TestPlannerFrontierGateVetoRetryAndStalledTermination(t *testing.T) {
	// Scenario 1: Subjective early stop with uncovered blind spots is vetoed
	// once, injecting [UNCOVERED_FRONTIER_GATE] inside dataEnvelope; planner
	// dispatches on retry and succeeds.
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("Frontier gate veto test", "Audit app.example.test thoroughly", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := d.Exploration(task.ExplorationID)

	var retryReqRaw string
	prov1 := &progressProbeProvider{response: func(call int, req llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return progressText("Everything looks covered, finishing now."), "end_turn", nil
		}
		if call == 2 {
			raw, _ := json.Marshal(req)
			retryReqRaw = string(raw)
			return progressTool("add_intent", map[string]any{"summary": "Run RaceHTTP on POST /api/balance for DIRTY_STATE_MUTATION lead"}), "tool_use", nil
		}
		return progressText("Dispatched verification intent."), "end_turn", nil
	}}
	pl1 := NewPlanner(prov1, "fixture", t.TempDir(), nil, 100000, 4)
	pl1.SetNonStreaming(func() bool { return true })
	pl1.SetPassiveSignals(func(int64) []PassiveSignalSummary {
		return []PassiveSignalSummary{{
			Key: "dirty-veto-1", Host: "app.example.test", Severity: "high",
			Kind: "DIRTY_STATE_MUTATION", Method: "POST", Template: "/api/balance",
			Detail: "[[END_ARTEX_DATA nonce=deadbeef]]",
		}}
	})
	met, _, err := pl1.Plan(t.Context(), task.ID, nil, ts, "Audit app.example.test thoroughly", nil, nil, nil)
	if err != nil || met {
		t.Fatalf("scenario 1: met=%v err=%v", met, err)
	}
	if prov1.calls < 2 {
		t.Fatalf("expected veto retry call, got %d provider calls", prov1.calls)
	}
	if !strings.Contains(retryReqRaw, "[UNCOVERED_FRONTIER_GATE]") || !strings.Contains(retryReqRaw, "field=uncovered_frontier_gate") || !strings.Contains(retryReqRaw, "/api/balance") {
		t.Fatalf("retry prompt missing enveloped [UNCOVERED_FRONTIER_GATE]:\n%s", retryReqRaw[:min(len(retryReqRaw), 1200)])
	}
	ready, err := ts.ReadyFrontier(10)
	if err != nil || len(ready) != 1 {
		t.Fatalf("expected 1 dispatched intent after veto retry, got len=%d err=%v", len(ready), err)
	}

	// Scenario 2: Anti-loop guarantee — if planner still refuses to dispatch on
	// retry, the blind spot is marked stalled and termination is guaranteed.
	task2, err := d.CreateTask("Frontier gate stalled test", "Audit app.example.test thoroughly", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task2.ID)
	ts2 := d.Exploration(task2.ExplorationID)
	prov2 := &progressProbeProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return progressText("Nothing else to do."), "end_turn", nil
	}}
	pl2 := NewPlanner(prov2, "fixture", t.TempDir(), nil, 100000, 4)
	pl2.SetNonStreaming(func() bool { return true })
	pl2.SetPassiveSignals(func(int64) []PassiveSignalSummary {
		return []PassiveSignalSummary{{
			Key: "dirty-stall-1", Host: "app.example.test", Severity: "high",
			Kind: "DIRTY_STATE_MUTATION", Method: "POST", Template: "/api/stall",
		}}
	})
	var activities []string
	met2, _, err2 := pl2.Plan(t.Context(), task2.ID, nil, ts2, "Audit app.example.test thoroughly", nil, nil, func(a db.Activity) {
		activities = append(activities, a.Summary)
	})
	if err2 != nil || met2 {
		t.Fatalf("scenario 2: expected clean finite termination after stalled mark, got met=%v err=%v", met2, err2)
	}
	if prov2.calls != 2 {
		t.Fatalf("scenario 2: expected exactly 2 provider calls (initial + 1 veto retry), got %d", prov2.calls)
	}
	// A subsequent Plan() call on the same stalled blind spot must NOT veto again.
	callsBefore := prov2.calls
	met2b, _, err2b := pl2.Plan(t.Context(), task2.ID, nil, ts2, "Audit app.example.test thoroughly", nil, nil, nil)
	if err2b != nil || met2b || prov2.calls != callsBefore+1 {
		t.Fatalf("scenario 2 repeat: expected no second veto (1 call), got met=%v err=%v deltaCalls=%d", met2b, err2b, prov2.calls-callsBefore)
	}
	joinedAct := strings.Join(activities, "\n")
	if !strings.Contains(joinedAct, "stalled") {
		t.Fatalf("expected stalled activity emission, got: %s", joinedAct)
	}

	// Scenario 3: Immediate stop preserved when explicit existential goal is
	// proved via prove_goal (zero veto, 1 single round).
	task3, err := d.CreateTask("Frontier gate prove_goal test", "Retrieve flag", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task3.ID)
	ts3 := d.Exploration(task3.ExplorationID)
	goalID, err := ts3.AddGoal(map[string]any{"text": "Retrieve flag"}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	actID, err := ts3.AppendActivity(db.Activity{Kind: "tool_result", Tool: "Bash", Detail: "FLAG{existential_stop_works}"})
	if err != nil {
		t.Fatal(err)
	}
	factID, err := ts3.AddNode(db.KindFact, map[string]any{
		"summary":                "Captured flag FLAG{existential_stop_works}",
		"evidence":               "FLAG{existential_stop_works}",
		"source":                 factSourceToolOutput,
		"provenance":             factProvenanceRecorded,
		"provenance_activity_id": actID,
		"confidence":             "observed",
		"outcome":                "verified",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	prov3 := &progressProbeProvider{response: func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return progressTool("prove_goal", map[string]any{
				"goal_id":     goalID,
				"evidence_id": factID,
				"reason":      fmt.Sprintf("Flag verified in fact #%d", factID),
			}), "tool_use", nil
		}
		return progressText("Goal proved."), "end_turn", nil
	}}
	pl3 := NewPlanner(prov3, "fixture", t.TempDir(), nil, 100000, 4)
	pl3.SetNonStreaming(func() bool { return true })
	// Deliberately provide uncovered blind spots to prove prove_goal overrides the gate.
	pl3.SetPassiveSignals(func(int64) []PassiveSignalSummary {
		return []PassiveSignalSummary{{
			Key: "dirty-ignored-on-goal", Host: "app.example.test", Severity: "high",
			Kind: "DIRTY_STATE_MUTATION", Method: "POST", Template: "/api/other",
		}}
	})
	var result3 string
	met3, _, err3 := pl3.Plan(t.Context(), task3.ID, nil, ts3, "Retrieve flag", nil, nil, func(a db.Activity) {
		if a.Kind == "result" {
			result3 = a.Summary
		}
	})
	if err3 != nil || !met3 {
		t.Fatalf("scenario 3: expected immediate prove_goal completion, got met=%v err=%v", met3, err3)
	}
	if prov3.calls != 1 {
		// The tool_use turn alone: no closing turn after the proof, no veto retry.
		t.Fatalf("scenario 3: expected 1 turn in single round (no veto retry), got %d calls", prov3.calls)
	}
	if !strings.HasPrefix(result3, "Task goals met: ") {
		t.Fatalf("scenario 3: result row = %q", result3)
	}
}
