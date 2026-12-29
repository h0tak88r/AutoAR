package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestObservationBlindspotsSurfacesUntestedDimensions(t *testing.T) {
	ts := guardTaskStore(t)
	scope := map[string]any{
		"host":                "api.alpha.test",
		"path":                "/admin",
		"method":              "GET",
		"actor":               "anon",
		"status_code":         403,
		"untested_dimensions": []string{"admin_role", "POST_method"},
	}
	factID, err := ts.AddNode(db.KindFact, map[string]any{
		"summary":           "anonymous GET /admin returned 403",
		"outcome":           "negative",
		"observation_scope": scope,
	}, 0, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}

	items := observationBlindspots(ts, 10)
	if len(items) != 1 || items[0].FactID != factID {
		t.Fatalf("blindspots = %+v, want fact #%d", items, factID)
	}
	if len(items[0].Untested) != 2 || items[0].Untested[0] != "admin_role" {
		t.Fatalf("untested dimensions = %v", items[0].Untested)
	}

	env := newDataEnvelope()
	block := observationBlindspotBlock(ts, env)
	if !strings.Contains(block, "field=observation_blindspots") || !strings.Contains(block, "admin_role") || !strings.Contains(block, "api.alpha.test") {
		t.Fatalf("blindspot block missing typed data or frame: %s", block)
	}
}

func TestObservationBlindspotsDedupesScopeAndSkipsResolvedFacts(t *testing.T) {
	ts := guardTaskStore(t)
	older, err := ts.AddNode(db.KindFact, map[string]any{
		"outcome": "negative",
		"observation_scope": map[string]any{
			"host":                "api.alpha.test",
			"path":                "/orders",
			"method":              "GET",
			"actor":               "user_a",
			"untested_dimensions": []string{"other_roles"},
		},
	}, 0, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	newer, err := ts.AddNode(db.KindFact, map[string]any{
		"outcome": "negative",
		"observation_scope": map[string]any{
			"host":                "api.alpha.test",
			"path":                "/orders",
			"method":              "GET",
			"actor":               "user_a",
			"untested_dimensions": []string{"other_methods"},
		},
	}, 0, "confirmed", "worker-2", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AddNode(db.KindFact, map[string]any{
		"outcome": "verified",
		"observation_scope": map[string]any{
			"host":   "api.alpha.test",
			"path":   "/health",
			"method": "GET",
		},
	}, 0, "confirmed", "worker-3", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AddNode(db.KindFact, map[string]any{
		"outcome": "negative",
		"observation_scope": map[string]any{
			"host":                "api.alpha.test",
			"path":                "/profile",
			"method":              "GET",
			"actor":               "user_a",
			"untested_dimensions": []string{"other_roles"},
		},
	}, 0, "confirmed", "worker-4", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AddNode(db.KindFact, map[string]any{
		"outcome": "verified",
		"observation_scope": map[string]any{
			"host":   "api.alpha.test",
			"path":   "/profile",
			"method": "GET",
			"actor":  "user_a",
		},
	}, 0, "confirmed", "worker-5", nil); err != nil {
		t.Fatal(err)
	}

	items := observationBlindspots(ts, 10)
	if len(items) != 1 {
		t.Fatalf("blindspots = %+v, want only the newest scoped entry", items)
	}
	if items[0].FactID != newer || items[0].FactID == older {
		t.Fatalf("blindspot fact = %d, want newest #%d", items[0].FactID, newer)
	}
	if len(items[0].Untested) != 1 || items[0].Untested[0] != "other_methods" {
		t.Fatalf("untested dimensions = %v", items[0].Untested)
	}
}

func makeFactNodeForTest(t *testing.T, id int64, payload map[string]any) *db.Node {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return &db.Node{
		ID:      id,
		Kind:    db.KindFact,
		State:   "confirmed",
		Payload: raw,
	}
}

func extractEnvelopedBody(t *testing.T, block, nonce string) string {
	t.Helper()
	openMarker := dataOpenPrefix + nonce + " field=observation_blindspots]]\n"
	closeMarker := "\n" + dataClosePrefix + nonce + "]]"
	start := strings.Index(block, openMarker)
	if start < 0 {
		t.Fatalf("missing open envelope marker in:\n%s", block)
	}
	rest := block[start+len(openMarker):]
	end := strings.Index(rest, closeMarker)
	if end < 0 {
		t.Fatalf("missing close envelope marker in:\n%s", block)
	}
	return rest[:end]
}

func TestObservationBlindspotsRedactsSensitiveValuesNoDB(t *testing.T) {
	t.Parallel()
	sentinels := []string{
		"SENTINEL_AUTH_PASS",
		"SENTINEL_URL_PASS",
		"SENTINEL_QUERY_TOK",
		"SENTINEL_QUERY_SIG",
		"SENTINEL_FRAG_VAL",
		"SENTINEL_BEARER_VAL",
		"SENTINEL_BASIC_VAL",
		"SENTINEL_COOKIE_VAL",
		"SENTINEL_COLON_PASS",
		"SENTINEL_DIM_KV",
		"SENTINEL_DIM_HDR",
		"SENTINEL_DIM_SK1234",
		"AKIAIOSFODNN7EXAMPLE",
		"SENTINEL_JWT_SIG",
		"SENTINEL_EQ_VAL",
	}

	nodes := []*db.Node{
		makeFactNodeForTest(t, 103, map[string]any{
			"summary": "scoped check 3",
			"outcome": "negative",
			"observation_scope": map[string]any{
				"host":                "https://alice:SENTINEL_URL_PASS@api.alpha.test:8443/ignored?x=1#f",
				"path":                "/billing#SENTINEL_FRAG_VAL",
				"method":              "POST",
				"actor":               "Basic SENTINEL_BASIC_VAL",
				"untested_dimensions": []string{"POST_method", "x-api-key: SENTINEL_DIM_HDR", "sk-live-SENTINEL_DIM_SK1234", "AKIAIOSFODNN7EXAMPLE"},
			},
		}),
		makeFactNodeForTest(t, 102, map[string]any{
			"summary": "scoped check 2",
			"outcome": "negative",
			"observation_scope": map[string]any{
				"host":                "api.alpha.test",
				"path":                "/session",
				"method":              "GET",
				"actor":               "Cookie: sid=SENTINEL_COOKIE_VAL",
				"untested_dimensions": []string{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SENTINEL_JWT_SIG", "param=SENTINEL_EQ_VAL"},
			},
		}),
		makeFactNodeForTest(t, 101, map[string]any{
			"summary": "scoped check 1",
			"outcome": "negative",
			"observation_scope": map[string]any{
				"host":                "alice:SENTINEL_AUTH_PASS@api.alpha.test:8443",
				"path":                "/admin?token=SENTINEL_QUERY_TOK&sig=SENTINEL_QUERY_SIG#SENTINEL_FRAG_VAL",
				"method":              "GET",
				"actor":               "Bearer SENTINEL_BEARER_VAL",
				"status_code":         403,
				"untested_dimensions": []string{"admin_role", "api_key=SENTINEL_DIM_KV"},
			},
		}),
		// Distinct Bearer actor on the same host/path/method must NOT collide with fact #101.
		makeFactNodeForTest(t, 100, map[string]any{
			"summary": "scoped check 0",
			"outcome": "negative",
			"observation_scope": map[string]any{
				"host":                "alice:SENTINEL_AUTH_PASS@api.alpha.test:8443",
				"path":                "/admin?token=SENTINEL_QUERY_TOK&sig=SENTINEL_QUERY_SIG#SENTINEL_FRAG_VAL",
				"method":              "GET",
				"actor":               "alice:SENTINEL_COLON_PASS",
				"untested_dimensions": []string{"other_roles"},
			},
		}),
	}

	items, omitted := collectObservationBlindspotsFromNodes(nodes, observationBlindspotMaxItems)
	if omitted != 0 || len(items) != 4 {
		t.Fatalf("items = %d omitted = %d, want 4 items and 0 omitted (distinct raw actors must not collide)", len(items), omitted)
	}

	env := newDataEnvelope()
	block := renderObservationBlindspotsWithOmitted(items, omitted, env)
	lowerBlock := strings.ToLower(block)
	for _, s := range sentinels {
		if strings.Contains(lowerBlock, strings.ToLower(s)) {
			t.Fatalf("sensitive sentinel %q leaked into blindspot block:\n%s", s, block)
		}
	}
	for _, want := range []string{"api.alpha.test:8443", "/admin", "/billing", "admin_role", "POST_method", "other_roles", "[redacted]"} {
		if !strings.Contains(block, want) {
			t.Fatalf("expected safe field %q in blindspot block:\n%s", want, block)
		}
	}

	// Verify attachCompactFactScope (recent_facts / list_facts / task_brief) applies the same redaction.
	for _, n := range nodes {
		m := map[string]any{"id": n.ID}
		attachCompactFactScope(m, n)
		js, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		lowerJS := strings.ToLower(string(js))
		for _, s := range sentinels {
			if strings.Contains(lowerJS, strings.ToLower(s)) {
				t.Fatalf("sensitive sentinel %q leaked into compact fact #%d: %s", s, n.ID, string(js))
			}
		}
	}

	// Verify direct renderObservationBlindspots calls also redact defensively.
	direct := renderObservationBlindspots([]ObservationBlindspot{{
		FactID:   999,
		Outcome:  "negative",
		Host:     "u:SENTINEL_AUTH_PASS@api.alpha.test",
		Path:     "/secret?token=SENTINEL_QUERY_TOK#SENTINEL_FRAG_VAL",
		Method:   "GET",
		Actor:    "Bearer SENTINEL_BEARER_VAL",
		Untested: []string{"api_key=SENTINEL_DIM_KV", "admin_role"},
	}}, env)
	lowerDirect := strings.ToLower(direct)
	for _, s := range sentinels {
		if strings.Contains(lowerDirect, strings.ToLower(s)) {
			t.Fatalf("direct render leaked sentinel %q:\n%s", s, direct)
		}
	}
	if !strings.Contains(direct, "host=api.alpha.test") || !strings.Contains(direct, "path=/secret") || !strings.Contains(direct, "admin_role") {
		t.Fatalf("direct render lost safe fields:\n%s", direct)
	}
}

func TestObservationBlindspotsRedactsSensitiveValuesInPlannerRoundInput(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "worker")
	rec := tools.recordFact()

	sentinels := []string{
		"SENTINEL_AUTH_PASS_21",
		"SENTINEL_QUERY_TOK_21",
		"SENTINEL_FRAG_VAL_21",
		"SENTINEL_BEARER_VAL_21",
		"SENTINEL_DIM_KEY_21",
	}

	res := callGuardTool(t, rec, `{
		"facts": [{
			"outcome": "negative",
			"summary": "anonymous access denied on admin route",
			"observation_scope": {
				"host": "svc:SENTINEL_AUTH_PASS_21@api.alpha.test:8443",
				"path": "/admin?token=SENTINEL_QUERY_TOK_21#SENTINEL_FRAG_VAL_21",
				"method": "GET",
				"actor": "Bearer SENTINEL_BEARER_VAL_21",
				"status_code": 403,
				"untested_dimensions": ["admin_role", "api_key=SENTINEL_DIM_KEY_21"]
			}
		}]
	}`)
	if res.IsError {
		t.Fatalf("record_fact failed: %s", res.Flatten())
	}

	checkRound := func(label string) string {
		env := newDataEnvelope()
		overview := tools.graphOverviewDataFor(context.Background(), true)
		msg := plannerSituational(nil, storeTriggerLookup(ts), overview, env)
		lowerMsg := strings.ToLower(msg)
		for _, s := range sentinels {
			if strings.Contains(lowerMsg, strings.ToLower(s)) {
				t.Fatalf("%s: sentinel %q leaked into planner situational message:\n%s", label, s, msg)
			}
		}
		if !strings.Contains(msg, "api.alpha.test:8443") || !strings.Contains(msg, "/admin") || !strings.Contains(msg, "admin_role") {
			t.Fatalf("%s: safe scope values missing from planner situational message:\n%s", label, msg)
		}
		return msg
	}

	// Rank 1: fact is inside both recent_facts and observation_blindspots.
	checkRound("rank-1")

	// Push the fact beyond recent_facts (cap 20) so it sits at rank 21.
	for i := 1; i <= 20; i++ {
		r := callGuardTool(t, rec, fmt.Sprintf(`{"facts":[{"outcome":"verified","summary":"ordinary fact %d"}]}`, i))
		if r.IsError {
			t.Fatalf("ordinary fact %d failed: %s", i, r.Flatten())
		}
	}

	// Rank 21: fact is out of recent_facts and resurfaced via observation_blindspots.
	msg21 := checkRound("rank-21")
	if !strings.Contains(msg21, "field=observation_blindspots") {
		t.Fatalf("rank-21 message missing observation_blindspots block")
	}
}

func TestObservationBlindspotsBlockedIncompleteAndIndeterminateScopesNoDB(t *testing.T) {
	t.Parallel()
	t.Run("blocked without dimensions does not erase open blindspot", func(t *testing.T) {
		nodes := []*db.Node{
			makeFactNodeForTest(t, 2, map[string]any{
				"outcome": "blocked",
				"observation_scope": map[string]any{
					"host":   "api.alpha.test",
					"path":   "/admin",
					"method": "GET",
					"actor":  "user_a",
				},
			}),
			makeFactNodeForTest(t, 1, map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"host":                "api.alpha.test",
					"path":                "/admin",
					"method":              "GET",
					"actor":               "user_a",
					"untested_dimensions": []string{"admin_role"},
				},
			}),
		}
		items, _ := collectObservationBlindspotsFromNodes(nodes, 10)
		if len(items) != 1 || items[0].FactID != 1 || items[0].Untested[0] != "admin_role" {
			t.Fatalf("blocked observation erased blindspot: got %+v, want fact #1", items)
		}
	})

	t.Run("incomplete without dimensions does not erase open blindspot", func(t *testing.T) {
		nodes := []*db.Node{
			makeFactNodeForTest(t, 2, map[string]any{
				"outcome": "incomplete",
				"observation_scope": map[string]any{
					"host":   "api.alpha.test",
					"path":   "/admin",
					"method": "GET",
					"actor":  "user_a",
				},
			}),
			makeFactNodeForTest(t, 1, map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"host":                "api.alpha.test",
					"path":                "/admin",
					"method":              "GET",
					"actor":               "user_a",
					"untested_dimensions": []string{"admin_role"},
				},
			}),
		}
		items, _ := collectObservationBlindspotsFromNodes(nodes, 10)
		if len(items) != 1 || items[0].FactID != 1 || items[0].Untested[0] != "admin_role" {
			t.Fatalf("incomplete observation erased blindspot: got %+v, want fact #1", items)
		}
	})

	t.Run("blocked with dimensions does not suppress older negative blindspot", func(t *testing.T) {
		nodes := []*db.Node{
			makeFactNodeForTest(t, 2, map[string]any{
				"outcome": "blocked",
				"observation_scope": map[string]any{
					"host":                "api.alpha.test",
					"path":                "/admin",
					"method":              "GET",
					"actor":               "user_a",
					"untested_dimensions": []string{"rate_limit"},
				},
			}),
			makeFactNodeForTest(t, 1, map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"host":                "api.alpha.test",
					"path":                "/admin",
					"method":              "GET",
					"actor":               "user_a",
					"untested_dimensions": []string{"admin_role"},
				},
			}),
		}
		items, _ := collectObservationBlindspotsFromNodes(nodes, 10)
		if len(items) != 2 {
			t.Fatalf("blocked observation with dims hid older blindspot: got %+v, want 2 items", items)
		}
	})

	t.Run("negative without dimensions does not resolve open blindspot", func(t *testing.T) {
		nodes := []*db.Node{
			makeFactNodeForTest(t, 2, map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"host":   "api.alpha.test",
					"path":   "/admin",
					"method": "GET",
					"actor":  "user_a",
				},
			}),
			makeFactNodeForTest(t, 1, map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"host":                "api.alpha.test",
					"path":                "/admin",
					"method":              "GET",
					"actor":               "user_a",
					"untested_dimensions": []string{"admin_role"},
				},
			}),
		}
		items, _ := collectObservationBlindspotsFromNodes(nodes, 10)
		if len(items) != 1 || items[0].FactID != 1 {
			t.Fatalf("negative without dims erased blindspot: got %+v, want fact #1", items)
		}
	})

	t.Run("verified without dimensions resolves matching comparable scope", func(t *testing.T) {
		nodes := []*db.Node{
			makeFactNodeForTest(t, 2, map[string]any{
				"outcome": "verified",
				"observation_scope": map[string]any{
					"host":   "api.alpha.test",
					"path":   "/admin",
					"method": "GET",
					"actor":  "user_a",
				},
			}),
			makeFactNodeForTest(t, 1, map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"host":                "api.alpha.test",
					"path":                "/admin",
					"method":              "GET",
					"actor":               "user_a",
					"untested_dimensions": []string{"admin_role"},
				},
			}),
		}
		items, _ := collectObservationBlindspotsFromNodes(nodes, 10)
		if len(items) != 0 {
			t.Fatalf("verified observation did not resolve blindspot: got %+v, want 0 items", items)
		}
	})

	t.Run("actor comparison is case-sensitive", func(t *testing.T) {
		nodes := []*db.Node{
			makeFactNodeForTest(t, 2, map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"host":                "api.alpha.test",
					"path":                "/admin",
					"method":              "GET",
					"actor":               "case",
					"untested_dimensions": []string{"dim_lower"},
				},
			}),
			makeFactNodeForTest(t, 1, map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"host":                "api.alpha.test",
					"path":                "/admin",
					"method":              "GET",
					"actor":               "Case",
					"untested_dimensions": []string{"dim_upper"},
				},
			}),
		}
		items, _ := collectObservationBlindspotsFromNodes(nodes, 10)
		if len(items) != 2 {
			t.Fatalf("case-distinct actors collided: got %+v, want 2 items", items)
		}
	})

	t.Run("indeterminate scopes keep fact identity and never collide or resolve", func(t *testing.T) {
		statusOnlyNodes := []*db.Node{
			makeFactNodeForTest(t, 2, map[string]any{
				"outcome": "verified",
				"observation_scope": map[string]any{
					"status_code": 204,
				},
			}),
			makeFactNodeForTest(t, 1, map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"status_code":         200,
					"untested_dimensions": []string{"other_roles"},
				},
			}),
		}
		items, _ := collectObservationBlindspotsFromNodes(statusOnlyNodes, 10)
		if len(items) != 1 || items[0].FactID != 1 {
			t.Fatalf("status-only observation erased blindspot: got %+v, want fact #1", items)
		}

		dimOnlyNodes := []*db.Node{
			makeFactNodeForTest(t, 4, map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"untested_dimensions": []string{"dim_two"},
				},
			}),
			makeFactNodeForTest(t, 3, map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"untested_dimensions": []string{"dim_one"},
				},
			}),
		}
		items, _ = collectObservationBlindspotsFromNodes(dimOnlyNodes, 10)
		if len(items) != 2 {
			t.Fatalf("dimension-only facts collided: got %+v, want 2 items", items)
		}
	})

	t.Run("unknown legacy outcome is omitted", func(t *testing.T) {
		badOutcome := strings.Repeat("X", 8192) + "\nINJECTED_LINE"
		nodes := []*db.Node{
			makeFactNodeForTest(t, 10, map[string]any{
				"outcome": badOutcome,
				"observation_scope": map[string]any{
					"host":                "api.alpha.test",
					"path":                "/legacy",
					"method":              "GET",
					"untested_dimensions": []string{"admin_role"},
				},
			}),
		}
		items, _ := collectObservationBlindspotsFromNodes(nodes, 10)
		if len(items) != 1 || items[0].Outcome != "" {
			t.Fatalf("invalid outcome was not omitted: %+v", items)
		}
		block := renderObservationBlindspots(items, newDataEnvelope())
		if strings.Contains(block, "INJECTED_LINE") || strings.Contains(block, "outcome=") {
			t.Fatalf("invalid legacy outcome leaked into block:\n%s", block)
		}
	})
}

func TestObservationBlindspotsBoundedSizeAndTruncationNoDB(t *testing.T) {
	t.Parallel()
	t.Run("13 items with 10 dimensions each report dim and item caps", func(t *testing.T) {
		nodes := make([]*db.Node, 0, 13)
		for i := 13; i >= 1; i-- {
			dims := make([]string, 0, 10)
			for d := 1; d <= 10; d++ {
				dims = append(dims, fmt.Sprintf("d%d", d))
			}
			nodes = append(nodes, makeFactNodeForTest(t, int64(i), map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"host":                "api.test",
					"path":                fmt.Sprintf("/r%d", i),
					"method":              "GET",
					"untested_dimensions": dims,
				},
			}))
		}

		items, omitted := collectObservationBlindspotsFromNodes(nodes, observationBlindspotMaxItems)
		if len(items) != observationBlindspotMaxItems || omitted != 1 {
			t.Fatalf("len=%d omitted=%d, want %d and 1", len(items), omitted, observationBlindspotMaxItems)
		}
		if items[0].OmittedDims != 2 || len(items[0].Untested) != observationBlindspotMaxDims {
			t.Fatalf("dims=%d omittedDims=%d, want %d and 2", len(items[0].Untested), items[0].OmittedDims, observationBlindspotMaxDims)
		}

		env := newDataEnvelope()
		block := renderObservationBlindspotsWithOmitted(items, omitted, env)
		body := extractEnvelopedBody(t, block, env.nonce)
		if len(body) > observationBlindspotMaxBodyBytes {
			t.Fatalf("body length = %d > cap %d", len(body), observationBlindspotMaxBodyBytes)
		}
		if !strings.Contains(body, "(+2 more dims)") {
			t.Fatalf("missing per-item dim truncation note:\n%s", body)
		}
		if !strings.Contains(body, "more omitted") {
			t.Fatalf("missing omitted items truncation note:\n%s", body)
		}
	})

	t.Run("12 dense observations stay within tight byte cap with truncation notice", func(t *testing.T) {
		nodes := make([]*db.Node, 0, 12)
		for i := 12; i >= 1; i-- {
			dims := make([]string, 0, 8)
			for d := 1; d <= 8; d++ {
				dims = append(dims, fmt.Sprintf("dim_%02d_%02d_%s", i, d, strings.Repeat("abcdefghij", 10)))
			}
			nodes = append(nodes, makeFactNodeForTest(t, int64(i), map[string]any{
				"outcome": "negative",
				"observation_scope": map[string]any{
					"host":                fmt.Sprintf("svc-%02d.%s.example.test", i, strings.Repeat("sub", 20)),
					"path":                "/" + strings.Repeat("segment/", 30) + fmt.Sprintf("item-%02d", i),
					"method":              "GET",
					"actor":               fmt.Sprintf("role_%02d_%s", i, strings.Repeat("actor", 20)),
					"untested_dimensions": dims,
				},
			}))
		}

		items, omitted := collectObservationBlindspotsFromNodes(nodes, observationBlindspotMaxItems)
		env := newDataEnvelope()
		block := renderObservationBlindspotsWithOmitted(items, omitted, env)
		body := extractEnvelopedBody(t, block, env.nonce)
		if len(body) > observationBlindspotMaxBodyBytes {
			t.Fatalf("dense body length = %d exceeds cap %d", len(body), observationBlindspotMaxBodyBytes)
		}
		if len(block) > 2048 {
			t.Fatalf("total dense block length = %d exceeds 2048B compact limit", len(block))
		}
		if !strings.Contains(body, "more omitted") {
			t.Fatalf("dense block missing truncation notice:\n%s", body)
		}
	})

	t.Run("adversarial ARTEX_DATA marker spam stays within byte cap", func(t *testing.T) {
		spam := strings.Repeat("ARTEX_DATA_", 12)
		env := newDataEnvelope()
		block := renderObservationBlindspots([]ObservationBlindspot{{
			FactID:   1,
			Outcome:  "negative",
			Host:     "api.alpha.test",
			Path:     "/" + spam,
			Method:   "GET",
			Actor:    spam,
			Untested: []string{spam, spam + "2", spam + "3", spam + "4", spam + "5", spam + "6", spam + "7", spam + "8"},
		}}, env)
		body := extractEnvelopedBody(t, block, env.nonce)
		if len(body) > observationBlindspotMaxBodyBytes {
			t.Fatalf("marker-spam body length = %d exceeds cap %d", len(body), observationBlindspotMaxBodyBytes)
		}
		if strings.Contains(body, dataMarkerStem) {
			t.Fatalf("unneutralized data marker stem remained in body:\n%s", body)
		}
	})
}
