package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestRecordFactObservationScopeRoundTripAndNormalization(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "worker")
	tool := tools.recordFact()

	// Validate the published schema accepts observation_scope and rejects unknown nested keys.
	schema := tool.InputSchema()
	validPayload := `{
		"facts": [{
			"outcome": "negative",
			"summary": "GET /admin returned 403 for anon",
			"observation_scope": {
				"host": "API.Example.COM.",
				"path": "/admin\n",
				"method": "get",
				"actor": "  anon  ",
				"status_code": 403,
				"untested_dimensions": ["admin_role", "ADMIN_ROLE", "POST_method", "   "]
			}
		}]
	}`
	if err := actool.ValidateInput(schema, json.RawMessage(validPayload)); err != nil {
		t.Fatalf("schema rejected valid observation_scope: %v", err)
	}
	// Published schema declares additionalProperties=false on observation_scope;
	// the handler enforces case-sensitive nested keys via exactObservationScopeFields.
	itemProps := schema["properties"].(map[string]any)["facts"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	scopeSchema, ok := itemProps["observation_scope"].(map[string]any)
	if !ok || scopeSchema["additionalProperties"] != false {
		t.Fatalf("observation_scope schema missing additionalProperties=false: %+v", itemProps["observation_scope"])
	}
	unknownNested := `{"facts":[{"summary":"x","observation_scope":{"Actor":"anon"}}]}`
	out := callGuardTool(t, tool, unknownNested)
	if !out.IsError || !strings.Contains(out.Flatten(), "observation_scope") {
		t.Fatalf("handler accepted unknown nested observation_scope field: %s", out.Flatten())
	}

	// Out-of-range status_code must fail cleanly without writing a node.
	badStatus := `{"facts":[{"summary":"x","observation_scope":{"status_code":999}}]}`
	out = callGuardTool(t, tool, badStatus)
	if !out.IsError || !strings.Contains(out.Flatten(), "status_code") {
		t.Fatalf("expected status_code error, got: %s", out.Flatten())
	}
	if tools.Writes().Facts != 0 {
		t.Fatalf("invalid inputs wrote %d facts", tools.Writes().Facts)
	}

	// Valid scoped negative fact writes normalized observation_scope and no scope_warning.
	res := callGuardTool(t, tool, validPayload)
	if res.IsError {
		t.Fatalf("record_fact failed: %s", res.Flatten())
	}
	var written struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &written); err != nil || len(written.IDs) != 1 {
		t.Fatalf("unexpected record_fact output: %s", res.Flatten())
	}
	node, err := ts.GetNode(written.IDs[0])
	if err != nil || node == nil {
		t.Fatalf("GetNode(%d): %v", written.IDs[0], err)
	}
	cf := compactFact(node)
	if cf["outcome"] != "negative" {
		t.Fatalf("outcome = %v, want negative", cf["outcome"])
	}
	if _, warned := cf["scope_warning"]; warned {
		t.Fatalf("fully scoped negative fact must not emit scope_warning: %+v", cf)
	}
	scope, ok := cf["observation_scope"].(*FactObservationScope)
	if !ok || scope == nil {
		t.Fatalf("missing observation_scope in compactFact: %+v", cf)
	}
	if scope.Host != "api.example.com" || scope.Path != "/admin" || scope.Method != "GET" ||
		scope.Actor != "anon" || scope.StatusCode == nil || *scope.StatusCode != 403 {
		t.Fatalf("unexpected normalized observation_scope: %+v", scope)
	}
	if len(scope.UntestedDimensions) != 2 || scope.UntestedDimensions[0] != "admin_role" || scope.UntestedDimensions[1] != "POST_method" {
		t.Fatalf("unexpected normalized untested_dimensions: %+v", scope.UntestedDimensions)
	}
}

func TestRecordFactUnscopedNegativeWarningInCompactFactAndTaskBrief(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "worker")
	tool := tools.recordFact()

	// Omitting observation_scope on a negative fact must STILL succeed (never block writes),
	// while surfacing scope_warning in compactFact (recent_facts / list_facts) and task_brief.
	negUnscoped := callGuardTool(t, tool, `{"facts":[{"outcome":"negative","summary":"Endpoint /admin returned 403"}]}`)
	if negUnscoped.IsError {
		t.Fatalf("unscoped negative fact must not be rejected: %s", negUnscoped.Flatten())
	}
	// Missing only actor.
	negNoActor := callGuardTool(t, tool, `{"facts":[{"outcome":"negative","summary":"POST /admin denied","observation_scope":{"method":"POST","path":"/admin"}}]}`)
	if negNoActor.IsError {
		t.Fatalf("partial scoped negative fact must not be rejected: %s", negNoActor.Flatten())
	}
	// Positive/verified fact without observation_scope must NOT emit scope_warning.
	posFact := callGuardTool(t, tool, `{"facts":[{"outcome":"verified","summary":"Health endpoint returns 200"}]}`)
	if posFact.IsError {
		t.Fatalf("verified fact failed: %s", posFact.Flatten())
	}

	facts, err := ts.ListByKind(db.KindFact, 10)
	if err != nil {
		t.Fatalf("ListByKind failed: %v", err)
	}
	var nonOrigin []*db.Node
	for _, f := range facts {
		if f.State == "origin" {
			continue
		}
		nonOrigin = append(nonOrigin, f)
	}
	if len(nonOrigin) != 3 {
		t.Fatalf("expected 3 recorded facts (excluding task origin), got %d", len(nonOrigin))
	}
	var sawBothMissing, sawActorMissing, sawPositiveClean bool
	for _, f := range nonOrigin {
		cf := compactFact(f)
		sum, _ := cf["summary"].(string)
		warn, _ := cf["scope_warning"].(string)
		switch {
		case strings.Contains(sum, "Endpoint /admin"):
			if !strings.Contains(warn, "actor and method") {
				t.Fatalf("expected actor+method scope_warning on unscoped negative, got %q", warn)
			}
			sawBothMissing = true
		case strings.Contains(sum, "POST /admin"):
			if !strings.Contains(warn, "actor not recorded") {
				t.Fatalf("expected actor scope_warning on method-only negative, got %q", warn)
			}
			sawActorMissing = true
		case strings.Contains(sum, "Health endpoint"):
			if warn != "" {
				t.Fatalf("positive fact should not carry scope_warning: %q", warn)
			}
			sawPositiveClean = true
		}
	}
	if !sawBothMissing || !sawActorMissing || !sawPositiveClean {
		t.Fatalf("missing expected fact checks: both=%v actor=%v pos=%v", sawBothMissing, sawActorMissing, sawPositiveClean)
	}

	// Verify task_brief carries outcome, observation_scope, and scope_warning for negative facts.
	brief := tools.taskBriefData(context.Background())
	if len(brief.LastFacts) < 3 {
		t.Fatalf("expected at least 3 last_facts in task_brief, got %d", len(brief.LastFacts))
	}
	foundWarn := false
	for _, entry := range brief.LastFacts {
		if w, ok := entry["scope_warning"].(string); ok && strings.Contains(w, "unscoped_negative") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("task_brief.LastFacts did not surface scope_warning: %+v", brief.LastFacts)
	}
}

func TestRecordFactEmptyObservationScopeOmitted(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "worker")
	res := callGuardTool(t, tools.recordFact(), `{"facts":[{"summary":"Service responds on 443","observation_scope":{"host":"  ","untested_dimensions":[" "]}}]}`)
	if res.IsError {
		t.Fatalf("empty observation_scope should be accepted: %s", res.Flatten())
	}
	var written struct {
		IDs []int64 `json:"ids"`
	}
	_ = json.Unmarshal([]byte(res.Flatten()), &written)
	node, err := ts.GetNode(written.IDs[0])
	if err != nil || node == nil {
		t.Fatalf("GetNode: %v", err)
	}
	if _, hasScope := compactFact(node)["observation_scope"]; hasScope {
		t.Fatalf("empty observation_scope should be omitted from stored payload")
	}
}

func TestRepairRecordFactSchemaPreservesObservationScope(t *testing.T) {
	t.Parallel()
	repaired := RepairRecordFactSchema(map[string]any{})
	props := repaired["properties"].(map[string]any)["facts"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	scope, ok := props["observation_scope"].(map[string]any)
	if !ok || scope["additionalProperties"] != false {
		t.Fatalf("RepairRecordFactSchema missing strict observation_scope schema: %+v", props["observation_scope"])
	}
}

// Pure unit test (runs with or without ARTEX_PG_DSN) verifying handler-level
// case-sensitive key rejection, normalization, and unscoped-negative warnings.
func TestObservationScopeDecodeNormalizeAndWarningNoDB(t *testing.T) {
	t.Parallel()
	if _, _, err := decodeRecordFactInput(json.RawMessage(`{"facts":[{"summary":"x","observation_scope":{"Actor":"anon"}}]}`)); err == nil {
		t.Fatal("decodeRecordFactInput accepted case-mismatched observation_scope.Actor")
	}
	in, batch, err := decodeRecordFactInput(json.RawMessage(`{"facts":[{"outcome":"negative","summary":"403","observation_scope":{"host":"API.TEST.","method":"get","actor":"anon","status_code":403}}]}`))
	if err != nil || !batch || len(in.Facts) != 1 || in.Facts[0].ObservationScope == nil {
		t.Fatalf("decodeRecordFactInput failed: err=%v batch=%v in=%+v", err, batch, in)
	}
	norm, err := normalizeFactObservationScope(in.Facts[0].ObservationScope)
	if err != nil || norm.Host != "api.test" || norm.Method != "GET" || norm.Actor != "anon" {
		t.Fatalf("unexpected normalized scope: %+v err=%v", norm, err)
	}
	if w := factScopeWarning("negative", norm); w != "" {
		t.Fatalf("expected no warning for scoped negative, got %q", w)
	}
	if w := factScopeWarning("negative", nil); !strings.Contains(w, "actor and method") {
		t.Fatalf("expected actor+method warning for unscoped negative, got %q", w)
	}
}
