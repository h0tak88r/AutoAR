package intercept

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestDeferrableBuiltin(t *testing.T) {
	t.Parallel()
	for name := range deferrableNoTargetBuiltins {
		if !DeferrableNoTargetBuiltin(name) || !DeferrableBuiltin(name) {
			t.Errorf("%s is listed in deferrableNoTargetBuiltins but has no effect: it is not in noTargetTools", name)
		}
	}
	for name := range deferrableTargetBuiltins {
		if noTargetTools[name] {
			t.Errorf("%s is a target-bearing deferrable built-in and must never be in noTargetTools", name)
		}
		if DeferrableNoTargetBuiltin(name) {
			t.Errorf("DeferrableNoTargetBuiltin(%s) = true, want false", name)
		}
		if !DeferrableBuiltin(name) {
			t.Errorf("DeferrableBuiltin(%s) = false, want true", name)
		}
	}
	for name, want := range map[string]struct{ deferrable, noTarget bool }{
		"ghidra_status":            {true, true},
		"ghidra_acme":              {false, false}, // a custom tool may have this name
		"traffic_state_twin":       {true, true},
		"verify_graphql":           {true, false},
		"verify_jwt_oidc":          {true, false},
		"AuthMatrix":               {true, false},
		"verify_sqli":              {true, false},
		"verify_timing":            {true, false},
		"batch_probe":              {true, false},
		"probe_body_contract":      {true, false},
		"param_mine":               {true, false},
		"verify_custom":            {false, false}, // no wildcard prefix matching
		"mcp__srv__verify_graphql": {false, false},
		"RawHTTP":                  {false, false},
		"RaceHTTP":                 {false, false},
		"WebFetch":                 {false, false},
		"Bash":                     {false, false},
		"Read":                     {false, false},
		"Grep":                     {false, false},
		"record_fact":              {false, false},
		"report_finding":           {false, false},
		"traffic_signals":          {false, false},
		"traffic_search":           {false, false},
		"traffic_get":              {false, false},
	} {
		if got := DeferrableBuiltin(name); got != want.deferrable {
			t.Errorf("DeferrableBuiltin(%s) = %v, want %v", name, got, want.deferrable)
		}
		if got := DeferrableNoTargetBuiltin(name); got != want.noTarget {
			t.Errorf("DeferrableNoTargetBuiltin(%s) = %v, want %v", name, got, want.noTarget)
		}
	}
}

func TestDeferrableTargetBuiltinsKeepTargetExtractionAndGate(t *testing.T) {
	t.Parallel()
	wrap := func(tool string, params map[string]any) []byte {
		b, err := json.Marshal(map[string]any{"tool_name": tool, "params": params})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	mustMarshal := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	cases := []struct {
		tool     string
		params   map[string]any
		wantHost []string
		wantURLs []string
	}{
		{
			tool: "verify_graphql",
			params: map[string]any{
				"request": map[string]any{
					"method": "POST",
					"url":    "https://api.example.com/graphql",
				},
			},
			wantHost: []string{"api.example.com"},
			wantURLs: []string{"https://api.example.com/graphql"},
		},
		{
			tool: "verify_jwt_oidc",
			params: map[string]any{
				"request": map[string]any{
					"method": "GET",
					"url":    "https://api.example.com/me",
				},
				"issuer": "https://idp.example.com/auth",
			},
			wantHost: []string{"api.example.com", "idp.example.com"},
			wantURLs: []string{"https://api.example.com/me", "https://idp.example.com/auth"},
		},
		{
			tool: "verify_jwt_oidc",
			params: map[string]any{
				"exchange_id": "ex-1",
				"issuer":      "https://jwks.example.com/.well-known/jwks.json",
			},
			wantHost: []string{"jwks.example.com"},
			wantURLs: []string{"https://jwks.example.com/.well-known/jwks.json"},
		},
		{
			tool: "verify_sqli",
			params: map[string]any{
				"request": map[string]any{"url": "https://shop.example.com/item?id=1"},
				"param":   "id",
			},
			wantHost: []string{"shop.example.com"},
			wantURLs: []string{"https://shop.example.com/item?id=1"},
		},
		{
			tool: "verify_timing",
			params: map[string]any{
				"request": map[string]any{"url": "https://shop.example.com/search?q=a"},
				"param":   "q",
				"payload": "a' AND SLEEP({delay})-- -",
			},
			wantHost: []string{"shop.example.com"},
			wantURLs: []string{"https://shop.example.com/search?q=a"},
		},
		{
			tool: "batch_probe",
			params: map[string]any{
				"request": map[string]any{"url": "https://shop.example.com/filter?tag=a"},
				"param":   "tag",
				"probes":  []map[string]any{{"value": "x"}},
			},
			wantHost: []string{"shop.example.com"},
			wantURLs: []string{"https://shop.example.com/filter?tag=a"},
		},
		{
			tool: "probe_body_contract",
			params: map[string]any{
				"request":    map[string]any{"method": "POST", "url": "https://api.example.com/v1/profile", "body": `{"name":"a"}`},
				"candidates": []string{"role"},
			},
			wantHost: []string{"api.example.com"},
			wantURLs: []string{"https://api.example.com/v1/profile"},
		},
		{
			tool: "param_mine",
			params: map[string]any{
				"request":    map[string]any{"url": "https://api.example.com/v1/orders"},
				"candidates": []string{"debug=true", "role"},
			},
			wantHost: []string{"api.example.com"},
			wantURLs: []string{"https://api.example.com/v1/orders"},
		},
		{
			tool: "AuthMatrix",
			params: map[string]any{
				"endpoints": []string{"ex-1"},
				"identities": []map[string]any{{
					"label":   "user_b",
					"headers": []map[string]string{{"name": "Referer", "value": "https://admin.example.com/panel"}},
				}},
			},
			// AutoAR: a header it sends names no target (autoar_probed.go).
		},
	}

	for _, tc := range cases {
		directParams := mustMarshal(tc.params)
		wrappedCall := wrap(tc.tool, tc.params)
		directTargets := ExtractTargets(tc.tool, directParams)
		wrappedTargets := ExtractTargets(executeExtraTool, wrappedCall)
		if !slices.Equal(wrappedTargets, directTargets) {
			t.Errorf("%s: wrapped targets %+v != direct targets %+v", tc.tool, wrappedTargets, directTargets)
		}
		var gotHosts []string
		for _, tgt := range wrappedTargets {
			gotHosts = append(gotHosts, tgt.Host)
		}
		for _, wantHost := range tc.wantHost {
			if !slices.Contains(gotHosts, wantHost) {
				t.Errorf("%s: wrapped targets %+v missing host %q", tc.tool, wrappedTargets, wantHost)
			}
		}
		declared := extractDeclared(executeExtraTool, wrappedCall)
		for _, wantURL := range tc.wantURLs {
			if !slices.Contains(declared.urls, wantURL) {
				t.Errorf("%s: wrapped declared URLs %+v missing %q", tc.tool, declared.urls, wantURL)
			}
		}
	}

	// End-to-end target gate enforcement: unpinned targets require approval, and
	// URL / domain deny rules block deferred target-bearing verifiers.
	g := newGate(t)
	g.res.set("api.example.com", "203.0.113.10")
	g.res.set("idp.example.com", "203.0.113.11")

	gqlCall := string(wrap("verify_graphql", map[string]any{
		"request": map[string]any{"method": "POST", "url": "https://api.example.com/graphql"},
	}))
	req := g.requests("unpinned wrapped verify_graphql", g.check(executeExtraTool, gqlCall))
	if req.Host != "api.example.com" || req.Port != 443 {
		t.Fatalf("unpinned wrapped verify_graphql requested %+v, want api.example.com:443", req)
	}
	g.store.approve(req)
	g.passes("pinned wrapped verify_graphql", g.check(executeExtraTool, gqlCall))

	// Exact and fuzzy URL block rules must still block the pinned host when called through ExecuteExtraTool.
	for _, rule := range []db.AssetInterceptRule{
		{ID: 1, Enabled: true, Kind: "exact_url", Pattern: "https://api.example.com/graphql"},
		{ID: 2, Enabled: true, Kind: "fuzzy_url", Pattern: "/graphql"},
	} {
		g.store.rules = []db.AssetInterceptRule{rule}
		if _, res := g.ic.CheckTargets(t.Context(), g.scope, executeExtraTool, []byte(gqlCall)); res.Code != TargetRuleBlocked {
			t.Fatalf("%s block rule on wrapped verify_graphql: code=%q reason=%q, want %q", rule.Kind, res.Code, res.Reason, TargetRuleBlocked)
		}
	}

	// A domain block rule on issuer must block wrapped verify_jwt_oidc even when the API host is pinned.
	g.store.rules = []db.AssetInterceptRule{{
		ID: 3, Enabled: true, Kind: "exact_domain", Pattern: "idp.example.com",
	}}
	jwtCall := string(wrap("verify_jwt_oidc", map[string]any{
		"request": map[string]any{"method": "GET", "url": "https://api.example.com/me"},
		"issuer":  "https://idp.example.com/auth",
	}))
	if _, res := g.ic.CheckTargets(t.Context(), g.scope, executeExtraTool, []byte(jwtCall)); res.Code != TargetRuleBlocked {
		t.Fatalf("domain block rule on wrapped verify_jwt_oidc issuer: code=%q reason=%q, want %q", res.Code, res.Reason, TargetRuleBlocked)
	}
}

func TestIsNoTargetTool(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"task_brief", "sleep", "ask_operator", "TodoWrite", "knowledge_lookup",
		"cve_lookup", "save_task_credential", "path_access", "lease_status",
		"wait_for_lease", "node_detail", "oob_probe", "oob_check", "dnslog",
		"record_fact", "Read", "Write", "traffic_search", "diff_identity",
		"ingest_scan_output", "ghidra_job", "code_symbols",
	} {
		if !IsNoTargetTool(name) {
			t.Errorf("IsNoTargetTool(%q) = false, want true", name)
		}
	}
	for _, name := range []string{
		"Bash", "WebFetch", "py_exec", "RawHTTP", "RaceHTTP",
		"batch_probe", "probe_body_contract", "param_mine", "AuthMatrix", "verify_sqli",
		"ExecuteExtraTool", "mcp__browser__browser_navigate",
	} {
		if IsNoTargetTool(name) {
			t.Errorf("IsNoTargetTool(%q) = true, want false", name)
		}
	}
}
