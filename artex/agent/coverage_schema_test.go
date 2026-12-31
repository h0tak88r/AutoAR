package agent

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestRecordCoveragePublishedContract(t *testing.T) {
	t.Parallel()
	base := NewToolSet(nil, "worker").recordCoverage()
	// An existing installation can still have the old schema in its tools row.
	stored := map[string]any{"type": "object", "properties": map[string]any{
		"surface":            map[string]any{"type": "string", "description": "Operator surface guidance", "default": "/operator-default"},
		"actor":              map[string]any{"type": "number", "description": "Operator actor guidance", "default": "reviewer"},
		"discovery_artifact": map[string]any{"type": "object"},
	}}
	for _, tool := range []actool.CoreTool{base, DecorateTool(base, "Operator tool guidance", stored)} {
		schema := tool.InputSchema()
		for _, input := range []string{
			`{"surface":"/api","risk_area":"idor","outcome":"needs_follow_up"}`,
			`{"surface":"/api","risk_area":"route_discovery","outcome":"no_issue_found","discovery_artifact":{"wordlist_run":{"wordlist":"routes.txt","entries_tested":50,"discovered":[]},"nested_paths":["/api/v1"],"parameters_tested":["id"],"method_matrix":["GET /api: 404"],"static_docs_js_reviewed":["app.js"]}}`,
		} {
			if err := actool.ValidateInput(schema, json.RawMessage(input)); err != nil {
				t.Errorf("valid coverage rejected: %v", err)
			}
		}
		props := schema["properties"].(map[string]any)
		actor, _ := props["actor"].(map[string]any)
		if actor["type"] != "string" {
			t.Errorf("actor must remain a string in the published schema, got %v", actor)
		}
		for _, required := range schema["required"].([]string) {
			if required == "actor" {
				t.Error("actor must remain optional")
			}
		}
		for field, limit := range map[string]int{"surface": 200, "risk_area": 64, "vector": 64, "actor": 128, "evidence": 500, "reason": 500} {
			p, _ := props[field].(map[string]any)
			if p["maxLength"] != limit {
				t.Errorf("%s maxLength = %v, want %d", field, p["maxLength"], limit)
			}
		}
		for field, want := range map[string]string{"surface": "max 200 characters", "reason": "max 500 characters"} {
			p, _ := props[field].(map[string]any)
			desc, _ := p["description"].(string)
			if strings.HasPrefix(desc, "Operator ") {
				continue
			}
			if !strings.Contains(desc, want) {
				t.Errorf("%s description should advertise %q: %q", field, want, desc)
			}
		}
		artifact, _ := props["discovery_artifact"].(map[string]any)
		if !reflect.DeepEqual(artifact["required"], []string{"wordlist_run", "nested_paths", "parameters_tested", "method_matrix", "static_docs_js_reviewed"}) {
			t.Errorf("missing discovery requirements: %v", artifact["required"])
		}
		artifactProps, _ := artifact["properties"].(map[string]any)
		wordlist, _ := artifactProps["wordlist_run"].(map[string]any)
		wordlistProps, _ := wordlist["properties"].(map[string]any)
		discovered, _ := wordlistProps["discovered"].(map[string]any)
		items, _ := discovered["items"].(map[string]any)
		if discovered["type"] != "array" || items["type"] != "string" {
			t.Errorf("discovered must advertise a string array, got %v", discovered)
		}
		entries, _ := wordlistProps["entries_tested"].(map[string]any)
		if entries["type"] != "integer" || entries["minimum"] != 50 {
			t.Errorf("wordlist minimum is not advertised: %v", entries)
		}
		for _, field := range []string{"nested_paths", "parameters_tested", "method_matrix", "static_docs_js_reviewed"} {
			p, _ := artifactProps[field].(map[string]any)
			item, _ := p["items"].(map[string]any)
			if p["type"] != "array" || p["minItems"] != 1 || item["type"] != "string" {
				t.Errorf("%s must advertise nonempty string entries: %v", field, p)
			}
		}
	}
	decorated := DecorateTool(base, "Operator tool guidance", stored)
	if decorated.Description() != "Operator tool guidance" ||
		decorated.InputSchema()["properties"].(map[string]any)["surface"].(map[string]any)["description"] != "Operator surface guidance" {
		t.Fatal("operator descriptions were lost")
	}
	if decorated.InputSchema()["properties"].(map[string]any)["surface"].(map[string]any)["default"] != "/operator-default" {
		t.Fatal("operator default was lost")
	}
	actor, _ := decorated.InputSchema()["properties"].(map[string]any)["actor"].(map[string]any)
	if actor["description"] != "Operator actor guidance" || actor["default"] != "reviewer" {
		t.Fatal("operator actor annotations were lost")
	}
}

func TestRecordCoverageContractWritesDiscovery(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("coverage-contract", "local fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	input := `{"surface":"/api","risk_area":"route_discovery","actor":"reviewer","outcome":"no_issue_found","evidence":"fixture fact 12","discovery_artifact":{"wordlist_run":{"wordlist":"routes.txt","entries_tested":50,"discovered":[]},"nested_paths":["/api/v1"],"parameters_tested":["id"],"method_matrix":["GET /api: 404"],"static_docs_js_reviewed":["app.js"]}}`
	if r := callGuardTool(t, ts.recordCoverage(), input); r.IsError {
		t.Fatalf("complete discovery rejected: %s", r.Flatten())
	}
	for _, bad := range []string{
		strings.Replace(input, `"discovered":[]`, `"discovered":0`, 1),
		strings.Replace(input, `"entries_tested":50`, `"entries_tested":1`, 1),
		strings.Replace(input, `"nested_paths":["/api/v1"]`, `"nested_paths":[]`, 1),
		strings.Replace(input, `"parameters_tested":["id"],`, ``, 1),
		`{"surface":"` + strings.Repeat("界", 201) + `","risk_area":"idor","outcome":"needs_follow_up"}`,
		`{"surface":"/api","risk_area":"idor","outcome":"ruled_out","reason":"` + strings.Repeat("a", 501) + `"}`,
	} {
		if r := callGuardTool(t, ts.recordCoverage(), bad); !r.IsError {
			t.Fatal("handler accepted invalid discovery")
		}
	}
	ledger, err := d.Assets().CoverageLedger(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.Entries) != 1 || ledger.Entries[0].Surface != "/api" || ledger.Entries[0].Actor != "reviewer" || ledger.Entries[0].Evidence != "fixture fact 12" || ledger.Entries[0].Outcome != "no_issue_found" {
		t.Fatalf("persisted coverage changed: %+v", ledger.Entries)
	}
}

func TestRecordCoverageSchemaRejectsKnownBadArguments(t *testing.T) {
	t.Parallel()
	schema := NewToolSet(nil, "").recordCoverage().InputSchema()
	// The SDK reads required as []any, as received over JSON. It checks shape;
	// numeric and length limits remain enforced by the handler above.
	raw, err := json.Marshal(schema)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	valid := `{"surface":"/api","risk_area":"route_discovery","outcome":"no_issue_found","discovery_artifact":{"wordlist_run":{"wordlist":"routes.txt","entries_tested":50,"discovered":[]},"nested_paths":["/api/v1"],"parameters_tested":["id"],"method_matrix":["GET /api: 404"],"static_docs_js_reviewed":["app.js"]}}`
	for _, input := range []string{
		strings.Replace(valid, `"discovered":[]`, `"discovered":0`, 1),
		strings.Replace(valid, `"method_matrix":["GET /api: 404"]`, `"method_matrix":[{"GET":404}]`, 1),
		strings.Replace(valid, `"parameters_tested":["id"],`, ``, 1),
	} {
		if err := actool.ValidateInput(schema, json.RawMessage(input)); err == nil {
			t.Errorf("schema accepted known invalid arguments: %s", input)
		}
	}
}
