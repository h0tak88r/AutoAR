package agent

import "testing"

// The server-level registry behind buildDomainReg injects any bound domain tool
// into agents whose own ToolSet dropped it. Its ToolSet is task-less, so a coverage
// tool registered there can only answer "requires a task context" — and, worse,
// re-adds record_coverage to a worker whose coverage_enabled=false already filtered
// it out (#892). Keep the coverage-only tools out of the registry.
func TestAllDomainToolsExcludesCoverageOnlyTools(t *testing.T) {
	t.Parallel()
	ts := NewToolSet(nil, "")
	all := ts.AllDomainTools()
	for name := range coverageOnlyTools {
		for _, tool := range all {
			if tool.Name() == name {
				t.Fatalf("%s is in AllDomainTools; a task-less instance injects it into tasks with coverage off", name)
			}
		}
	}
	// The registry still has to carry the rest; an empty list would make injection a
	// no-op and hide the bug rather than fix it.
	if len(all) == 0 {
		t.Fatal("AllDomainTools is empty")
	}
	for _, want := range []string{"insert_assets", "list_assets", "report_finding"} {
		found := false
		for _, tool := range all {
			if tool.Name() == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s is missing from AllDomainTools", want)
		}
	}
}
