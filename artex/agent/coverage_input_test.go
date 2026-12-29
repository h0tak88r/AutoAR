package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// record_coverage opts out of the harness schema check and decodes its own
// input: the handler coerces a bare string into a one-element list wherever
// the schema declares []string (#1197).
func TestRecordCoverageAcceptsRawInput(t *testing.T) {
	t.Parallel()
	r, ok := NewToolSet(nil, "worker").recordCoverage().(interface{ AcceptsRawInput() bool })
	if !ok || !r.AcceptsRawInput() {
		t.Fatal("record_coverage does not report AcceptsRawInput; the harness would reject string slices before the coercion runs")
	}
}

func TestDecodeCoverageInputCoercesStringSlices(t *testing.T) {
	t.Parallel()
	// Every discovery_artifact list field as a bare string: all coerce to
	// one-element lists and the artifact passes the completeness checks.
	in := `{"surface":"/api","risk_area":"route_discovery","outcome":"no_issue_found","evidence":"fixture fact 12","discovery_artifact":{` +
		`"wordlist_run":{"wordlist":"routes.txt","entries_tested":50,"discovered":"/api/v1/admin"},` +
		`"nested_paths":"/api/v1/users","parameters_tested":"id","method_matrix":"GET /api/users: 404","static_docs_js_reviewed":"app.js"}}`
	out, err := decodeCoverageInput(json.RawMessage(in))
	if err != nil {
		t.Fatalf("string slices refused: %v", err)
	}
	if out.DiscoveryArtifact == nil {
		t.Fatal("discovery_artifact lost")
	}
	wr := out.DiscoveryArtifact.WordlistRun
	if len(wr.Discovered) != 1 || wr.Discovered[0] != "/api/v1/admin" {
		t.Errorf("wordlist_run.discovered = %+v, want [/api/v1/admin]", wr.Discovered)
	}
	if len(out.DiscoveryArtifact.NestedPaths) != 1 || out.DiscoveryArtifact.NestedPaths[0] != "/api/v1/users" {
		t.Errorf("nested_paths = %+v, want [/api/v1/users]", out.DiscoveryArtifact.NestedPaths)
	}
	if len(out.DiscoveryArtifact.ParametersTested) != 1 || out.DiscoveryArtifact.ParametersTested[0] != "id" {
		t.Errorf("parameters_tested = %+v, want [id]", out.DiscoveryArtifact.ParametersTested)
	}
	if len(out.DiscoveryArtifact.MethodMatrix) != 1 || out.DiscoveryArtifact.MethodMatrix[0] != "GET /api/users: 404" {
		t.Errorf("method_matrix = %+v", out.DiscoveryArtifact.MethodMatrix)
	}
	if len(out.DiscoveryArtifact.StaticDocsJSReviewed) != 1 || out.DiscoveryArtifact.StaticDocsJSReviewed[0] != "app.js" {
		t.Errorf("static_docs_js_reviewed = %+v", out.DiscoveryArtifact.StaticDocsJSReviewed)
	}
	if missing := out.DiscoveryArtifact.MissingChecks(); len(missing) > 0 {
		t.Errorf("coerced artifact incomplete: %v", missing)
	}
	// Arrays pass through untouched, including the empty discovered list the
	// schema documents ("use [] when none were discovered").
	arr := `{"discovery_artifact":{"wordlist_run":{"wordlist":"routes.txt","entries_tested":50,"discovered":[]},` +
		`"nested_paths":["/a","/b"],"parameters_tested":["id"],"method_matrix":["GET: 404"],"static_docs_js_reviewed":["app.js"]}}`
	out2, err := decodeCoverageInput(json.RawMessage(arr))
	if err != nil {
		t.Fatalf("array input refused: %v", err)
	}
	if len(out2.DiscoveryArtifact.WordlistRun.Discovered) != 0 || len(out2.DiscoveryArtifact.NestedPaths) != 2 {
		t.Errorf("array input changed: %+v", out2.DiscoveryArtifact)
	}
}

func TestDecodeCoverageInputTypeErrorMessages(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{`{"surface":5}`, "surface: expected string, got number"},
		{`{"outcome":true}`, "outcome: expected string, got bool"},
		{`{"discovery_artifact":{"wordlist_run":{"discovered":5}}}`, `discovery_artifact.wordlist_run.discovered: expected []string, got number; e.g. ["/login"]`},
		{`{"discovery_artifact":{"nested_paths":[1,"/x"]}}`, `discovery_artifact.nested_paths[0]: expected string, got number; e.g. ["/api/v1/users"]`},
		{`{"discovery_artifact":{"method_matrix":{"GET":404}}}`, `discovery_artifact.method_matrix: expected []string, got object; e.g. ["GET /api/users: 404"]`},
		{`{"discovery_artifact":"routes.txt"}`, "discovery_artifact must be a JSON object"},
		{`{"discovery_artifact":{"wordlist_run":7}}`, "discovery_artifact.wordlist_run must be a JSON object"},
		{`5`, "input must be a JSON object"},
		{`null`, "input must be a JSON object"},
	} {
		_, err := decodeCoverageInput(json.RawMessage(tc.in))
		if err == nil {
			t.Errorf("%s: expected an error, got nil", tc.in)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s:\n got %q\nwant it to contain %q", tc.in, err.Error(), tc.want)
		}
	}
}

// TestRecordCoverageCoercedStringSliceWrites runs a call whose slice fields
// are bare strings all the way through the handler: it records, exactly like
// the array-shaped call.
func TestRecordCoverageCoercedStringSliceWrites(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("coverage-coerce-1197", "local fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	input := `{"surface":"/api","risk_area":"route_discovery","outcome":"no_issue_found","evidence":"fixture fact 12","discovery_artifact":{` +
		`"wordlist_run":{"wordlist":"routes.txt","entries_tested":50,"discovered":"/api/v1/admin"},` +
		`"nested_paths":"/api/v1/users","parameters_tested":"id","method_matrix":"GET /api/users: 404","static_docs_js_reviewed":"app.js"}}`
	r := callGuardTool(t, ts.recordCoverage(), input)
	if r.IsError {
		t.Fatalf("string-slice coverage call refused: %s", r.Flatten())
	}
	if got := r.Flatten(); got != "recorded" {
		t.Errorf("result = %q, want recorded", got)
	}
	ledger, err := d.Assets().CoverageLedger(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.Entries) != 1 || ledger.Entries[0].Surface != "/api" || ledger.Entries[0].Outcome != "no_issue_found" {
		t.Fatalf("persisted coverage changed: %+v", ledger.Entries)
	}
}
