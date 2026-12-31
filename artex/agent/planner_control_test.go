package agent

import (
	"strings"
	"testing"
)

func TestPlannerCompactViewEnvToggle(t *testing.T) {
	t.Setenv(PlannerCompactViewEnv, "")
	if plannerCompactViewEnabled() {
		t.Fatal("compact planner view must be off by default")
	}
	for _, value := range []string{"1", "true", "on", "yes"} {
		t.Setenv(PlannerCompactViewEnv, value)
		if !plannerCompactViewEnabled() {
			t.Fatalf("%s=%q did not enable compact planner view", PlannerCompactViewEnv, value)
		}
	}
	t.Setenv(PlannerCompactViewEnv, "0")
	if plannerCompactViewEnabled() {
		t.Fatal("0 must not enable compact planner view")
	}
}

func TestCompactPlannerControlOverviewKeepsControlStateDropsHistory(t *testing.T) {
	t.Parallel()
	full := map[string]any{
		"task":                   map[string]any{"goal": "test"},
		"goals":                  []any{map[string]any{"id": 1}},
		"hints":                  []any{},
		"open_intents":           []any{map[string]any{"id": 2}},
		"running_intents":        []any{},
		"paused_intents":         []any{},
		"frontier_ready":         3,
		"frontier_open":          5,
		"done_intents_total":     8,
		"findings_total":         1,
		"finding_list":           []any{map[string]any{"id": 9}},
		"facts":                  12,
		"gate_constants":         []any{map[string]any{"id": 4}},
		"coverage":               map[string]any{"pct": 40},
		"recent_facts":           []any{map[string]any{"id": 10}},
		"recent_done_intents":    []any{map[string]any{"id": 11}},
		"cold_digests":           []any{map[string]any{"id": 12}},
		"cold_digests_more":      []any{13},
		"related_tasks":          []any{map[string]any{"id": 14}},
		"planning_continuations": []any{map[string]any{"id": 15}},
	}

	out := compactPlannerControlOverview(full)
	for _, key := range []string{"task", "goals", "open_intents", "frontier_open", "done_intents_total", "findings_total", "finding_list", "facts", "gate_constants", "coverage"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("compact overview lost control-state key %q", key)
		}
	}
	for _, key := range []string{"recent_facts", "recent_done_intents", "cold_digests", "cold_digests_more", "related_tasks", "planning_continuations"} {
		if _, ok := out[key]; ok {
			t.Fatalf("compact overview kept historical key %q", key)
		}
	}
	if len(out) >= len(full) {
		t.Fatalf("compact overview has %d keys, full has %d", len(out), len(full))
	}
	if full["recent_facts"] == nil {
		t.Fatal("input map was mutated")
	}
}

func TestAppendCompactPlannerLead(t *testing.T) {
	t.Parallel()
	lead := "lead"
	if got := appendCompactPlannerLead(lead, false); got != lead {
		t.Fatalf("compact=false changed lead: %q", got)
	}
	got := appendCompactPlannerLead(lead, true)
	if !strings.HasPrefix(got, lead) || !strings.Contains(got, "Compact control-state view") || !strings.Contains(got, "graph_overview") {
		t.Fatalf("compact=true lead missing guidance: %q", got)
	}
}

func TestCompactPlannerControlOverviewPreservesContinuationError(t *testing.T) {
	t.Parallel()
	const (
		goalsErr = "Goal counts unavailable; do not infer completion from the recent window."
		contErr  = "Continuation candidates unavailable; a missing view is not completion."
		pauseErr = "Paused work could not be read; do not infer that the queue is empty."
	)

	withErr := map[string]any{
		"task":                         map[string]any{"goal": "test"},
		"goals_count_error":            goalsErr,
		"planning_continuations_error": contErr,
		"paused_intents_error":         pauseErr,
		"planning_continuations":       map[string]any{"candidates": []any{map[string]any{"id": 15}}},
	}
	outErr := compactPlannerControlOverview(withErr)
	if got, _ := outErr["planning_continuations_error"].(string); got != contErr {
		t.Fatalf("compact overview dropped planning_continuations_error: got %q, want %q", got, contErr)
	}
	if got, _ := outErr["goals_count_error"].(string); got != goalsErr {
		t.Fatalf("compact overview dropped goals_count_error: got %q, want %q", got, goalsErr)
	}
	if got, _ := outErr["paused_intents_error"].(string); got != pauseErr {
		t.Fatalf("compact overview dropped paused_intents_error: got %q, want %q", got, pauseErr)
	}
	if _, ok := outErr["planning_continuations"]; ok {
		t.Fatal("compact overview must still omit planning_continuations list")
	}
	rendered := renderGraphOverviewWithMode(outErr, newDataEnvelope(), true)
	if !strings.Contains(rendered, "planning_continuations_error") || !strings.Contains(rendered, contErr) {
		t.Fatalf("rendered compact overview missing planning_continuations_error: %q", rendered)
	}

	emptyList := map[string]any{
		"task":                   map[string]any{"goal": "test"},
		"planning_continuations": map[string]any{"candidates": []any{}, "total": 0, "has_more": false},
	}
	outEmpty := compactPlannerControlOverview(emptyList)
	if _, ok := outEmpty["planning_continuations"]; ok {
		t.Fatal("compact overview kept empty planning_continuations list")
	}
	if _, ok := outEmpty["planning_continuations_error"]; ok {
		t.Fatal("compact overview must not synthesize planning_continuations_error when list is simply empty")
	}
}

func TestCompactPlannerPromptAndToolConsistency(t *testing.T) {
	t.Cleanup(func() { SetPromptOverride(nil) })
	SetPromptOverride(nil)

	sample := map[string]any{
		"task":          map[string]any{"goal": "test"},
		"goals":         []map[string]any{{"id": 1, "state": "open", "text": "prove access"}},
		"frontier_open": 1,
		"facts":         4,
	}

	toolDesc := NewToolSet(nil, "").graphOverview().Description()
	if strings.Contains(toolDesc, "already receive this snapshot") {
		t.Fatalf("graph_overview description still claims full snapshot is always attached: %q", toolDesc)
	}
	if !strings.Contains(toolDesc, "compact control-state view") {
		t.Fatalf("graph_overview description missing compact-mode pull guidance: %q", toolDesc)
	}

	fullSys := plannerSystemWithMode("prove access", "/data", "/work", false)
	if strings.Contains(fullSys, "no need to call it again") {
		t.Fatalf("default planner system prompt still says no need to call graph_overview: %q", fullSys)
	}
	if strings.Contains(fullSys, "## Compact Control-State View") {
		t.Fatalf("full mode system prompt should not append compact section: %q", fullSys)
	}
	fullSit := plannerSituationalWithMode(nil, triggerLookup{}, sample, newDataEnvelope(), false)
	if !strings.Contains(fullSit, "graph_overview pre-fetched, the same fields that tool returns") {
		t.Fatalf("full mode situational header changed unexpectedly: %q", fullSit)
	}

	compactSys := plannerSystemWithMode("prove access", "/data", "/work", true)
	if strings.Contains(compactSys, "no need to call it again") {
		t.Fatalf("compact mode system prompt contradicts compact view: %q", compactSys)
	}
	if strings.Contains(compactSys, "call graph_overview or list_facts when you need finished-intent history") {
		t.Fatalf("compact mode system prompt wrongly points finished-intent history to list_facts: %q", compactSys)
	}
	if !strings.Contains(compactSys, "call graph_overview for recent_done_intents") {
		t.Fatalf("compact mode system prompt missing graph_overview guidance for recent_done_intents: %q", compactSys)
	}
	if !strings.Contains(compactSys, "## Compact Control-State View") || !strings.Contains(compactSys, "graph_overview") || !strings.Contains(compactSys, "list_facts") {
		t.Fatalf("compact mode system prompt missing compact control-state note: %q", compactSys)
	}

	lookWithBlindspots := triggerLookup{
		blindspots: func(env dataEnvelope) string {
			return "\n\n[Blind spots]\n" + env.wrap("observation_blindspots", "example") + "\n"
		},
	}
	compactSit := plannerSituationalWithMode(nil, lookWithBlindspots, sample, newDataEnvelope(), true)
	if strings.Contains(compactSit, "the same fields that tool returns") {
		t.Fatalf("compact mode situational header still claims full graph_overview parity: %q", compactSit)
	}
	if !strings.Contains(compactSit, "compact control-state view") || !strings.Contains(compactSit, "graph_overview") || !strings.Contains(compactSit, "list_facts") {
		t.Fatalf("compact mode situational header missing pull-tool guidance: %q", compactSit)
	}
	if !strings.Contains(compactSit, "[Blind spots]") {
		t.Fatalf("compact mode situational block dropped blindspots section: %q", compactSit)
	}

	// Custom DB prompt override must still get the code-owned compact-mode note
	// when compact=true, and stay clean when compact=false.
	SetPromptOverride(func(k string) (string, bool) {
		if k == "planner" {
			return "CUSTOM PLANNER {{.Goal}}", true
		}
		return "", false
	})
	customFull := plannerSystemWithMode("prove access", "/data", "/work", false)
	if !strings.HasPrefix(customFull, "CUSTOM PLANNER prove access") || strings.Contains(customFull, "## Compact Control-State View") {
		t.Fatalf("custom full system prompt unexpected: %q", customFull)
	}
	customCompact := plannerSystemWithMode("prove access", "/data", "/work", true)
	if !strings.HasPrefix(customCompact, "CUSTOM PLANNER prove access") || !strings.Contains(customCompact, "## Compact Control-State View") {
		t.Fatalf("custom compact system prompt missing code-owned compact note: %q", customCompact)
	}
}

func TestCompactPlannerControlOverviewPreservesUnlockedChainsAndStagnation(t *testing.T) {
	t.Parallel()
	full := map[string]any{
		"task": map[string]any{"goal": "test"},
		"stagnation_warning": map[string]any{
			"directions":  []map[string]any{{"host": "app.test", "action": "pivot_surface"}},
			"instruction": "pivot to an unlocked chain",
		},
		"unlocked_chains": []UnlockedChain{{
			RuleID:        "lfi_to_secret_or_rce",
			Priority:      90,
			Host:          "app.test",
			Preconditions: []string{"vuln_confirmed(file_read, app.test)"},
			NextAction:    "inspect .env and signing secrets",
		}},
		"recent_facts":        []any{map[string]any{"id": 10}},
		"recent_done_intents": []any{map[string]any{"id": 11}},
	}

	out := compactPlannerControlOverview(full)
	if _, ok := out["stagnation_warning"]; !ok {
		t.Fatal("compact overview dropped stagnation_warning")
	}
	if _, ok := out["unlocked_chains"]; !ok {
		t.Fatal("compact overview dropped unlocked_chains")
	}
	if _, ok := out["recent_facts"]; ok {
		t.Fatal("compact overview kept historical recent_facts")
	}
	rendered := renderGraphOverviewWithMode(out, newDataEnvelope(), true)
	if !strings.Contains(rendered, "field=stagnation_warning") {
		t.Fatalf("rendered compact overview missing stagnation_warning frame: %q", rendered)
	}
	if !strings.Contains(rendered, "field=unlocked_chains") || !strings.Contains(rendered, "lfi_to_secret_or_rce") {
		t.Fatalf("rendered compact overview missing unlocked_chains frame: %q", rendered)
	}
}
