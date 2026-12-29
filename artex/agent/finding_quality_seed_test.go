package agent

import (
	"strings"
	"testing"
)

// The finding quality gates (attacker-goal proof standard, measured impact,
// proof basis, bounded testing) must stay in the executor agents' default
// seeds. Methodology adapted from VulnHunter (Apache-2.0) and
// bug-bounty-hunting-prompts (MIT).
func TestPromptSeedsCarryFindingQualityGates(t *testing.T) {
	t.Parallel()
	for name, tmpl := range BuiltinPromptSeeds() {
		switch name {
		case "worker", "pentest":
			for _, marker := range []string{
				"attacker's goal achieved end to end",
				"a number with its denominator",
				"State the proof basis",
				"at most three non-owned objects",
			} {
				if !strings.Contains(tmpl, marker) {
					t.Errorf("%s seed missing quality-gate marker %q", name, marker)
				}
			}
		}
	}
	for _, marker := range []string{
		"## Measured impact",
		"denominator",
		"claim, not a measurement",
	} {
		if !strings.Contains(ReporterDefaultPrompt, marker) {
			t.Errorf("reporter prompt missing measured-impact marker %q", marker)
		}
	}
}

func TestReporterSeedEditorialGuidance(t *testing.T) {
	t.Parallel()
	body, err := renderTmpl(ReporterDefaultPrompt, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{
		"Use only existing evidence",
		"Do not run new live tests or fabricate unexecuted payloads",
		"preserve relevant artifact links",
		"list_task_worker_traces(task_id)",
		"get_task_worker_trace",
		"search_task_worker_traces(task_id, q)",
		"get_task_graph(task_id)",
		"without repeating the finding title",
		"affected component and the observed failure",
		"what happened and who was affected",
		"expected and observed behavior",
		"limits of the sample",
		"## Reproduction steps",
		"already-recorded evidence",
		"## PoC",
		"verification status separate from confidence",
		"expected behavior after the fix",
		"Redact credentials",
		"vulnerability structure and reproduction mechanism",
		"[REDACTED]",
	} {
		if !strings.Contains(body, marker) {
			t.Errorf("rendered reporter prompt missing editorial guidance %q", marker)
		}
	}
	for _, assumption := range []string{
		"just confirmed and registered",
		"worst-case consequences",
		"Markdown title (#)",
		"provide executable instructions",
	} {
		if strings.Contains(body, assumption) {
			t.Errorf("reporter prompt includes obsolete guidance %q", assumption)
		}
	}
}
