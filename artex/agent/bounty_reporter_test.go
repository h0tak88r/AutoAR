package agent

import (
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// Every model call of the report writer carries its prompt and tools, so in
// AutoAR mode it gets only what a report needs. Upstream mode is unchanged.
func TestBountyReporterCarriesOnlyWhatItUses(t *testing.T) {
	t.Cleanup(func() { SetHuntingRules(false) })
	bound := []actool.CoreTool{dummyTool("update_finding_report"), dummyTool("get_finding_traffic"), dummyTool("bind_finding_traffic"),
		dummyTool("traffic_search"), dummyTool("get_task_graph"), dummyTool("list_task_findings"), dummyTool("mcp__autoar__coverage"), dummyTool("ExecuteExtraTool")}
	def := DeferredInfo{FindingGuidance: "general", DNSLogGuidance: "general", Deferred: []string{"mcp__autoar__coverage"}, GlobalNames: []string{"mcp__autoar__coverage"}}

	SetHuntingRules(false)
	if got, d := trimBountyReporter("reporter", bound, def); len(got) != len(bound) || d.FindingGuidance == "" || len(chatBaseTools("reporter", t.TempDir())) == 0 {
		t.Fatal("upstream mode changed")
	}
	SetHuntingRules(true)
	if got, _ := trimBountyReporter("worker", bound, def); len(got) != len(bound) {
		t.Fatal("another agent lost tools")
	}
	got, d := trimBountyReporter("reporter", bound, def)
	names := toolNameSet(got)
	if len(got) != 4 || !names["update_finding_report"] || !names["get_finding_traffic"] || !names["bind_finding_traffic"] || !names["traffic_search"] {
		t.Fatalf("tools %v", names)
	}
	if d.FindingGuidance+d.DNSLogGuidance != "" || len(d.Deferred)+len(d.GlobalNames) != 0 {
		t.Fatalf("%+v", d)
	}
	if n := len(chatBaseTools("reporter", t.TempDir())); n != 0 {
		t.Fatalf("%d file tools", n)
	}
	sys := chatSystem("reporter", t.TempDir(), t.TempDir())
	if strings.Contains(sys, "File output rules") || strings.Contains(sys, "nuclei") || !strings.Contains(sys, "Untrusted content") {
		t.Fatalf("system prompt:\n%s", sys)
	}
}
