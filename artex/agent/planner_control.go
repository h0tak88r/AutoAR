package agent

import (
	"context"
	"os"
	"strings"
)

// PlannerCompactViewEnv enables the experimental compact planner context. It
// implements the "blackboard as dashboard, not reasoning interface" direction:
// the planner still gets the control state (goals, queue, frontier counts,
// findings, gate constants, leases), while historical graph lists are requested
// on demand through the existing read tools.
const PlannerCompactViewEnv = "ARTEX_PLANNER_COMPACT_VIEW"

// plannerCompactViewLeadSuffix tells the planner why some fields are absent so
// the missing lists are not read as an empty graph.
const plannerCompactViewLeadSuffix = "\n\n[Compact control-state view]: historical graph lists (recent facts, finished intents, cold digests, related tasks, planning continuations) are omitted from this round. Use graph_overview, list_facts, list_findings, list_planning_continuations or node_detail when you need historical detail."

func plannerCompactViewEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(PlannerCompactViewEnv))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// plannerCompactSystemSuffix is appended to the code-owned tail of the planner
// system prompt when compact view mode is active so even customized prompts
// explicitly note that historical lists must be fetched on demand.
const plannerCompactSystemSuffix = "\n\n## Compact Control-State View\nThis round attaches only the compact control-state subset of graph_overview (task, goals, queue and frontier counts, active/paused intents, findings, coverage, guard state, and error flags), not the full snapshot. Historical lists (recent_facts, recent_done_intents, cold_digests, related_tasks, planning_continuations) are omitted from the launch message even if earlier instructions assume a full attached overview. Call graph_overview for the full snapshot, or use list_facts, list_findings, list_planning_continuations, or node_detail when you need historical detail."

// plannerControlOverviewKeys is the allowlist retained in compact mode. It keeps
// the task contract, goals, queue state, coverage signals, findings and guard
// state, and drops the growing history lists that the planner can query on demand.
var plannerControlOverviewKeys = []string{
	"task", "goals", "hints", "task_credentials", "task_credentials_note",
	"frontier_ready", "goals_total", "open_goals_total", "goals_order", "goals_count_error",
	"planning_continuations_error",
	"open_intents", "running_intents",
	"paused_intents", "paused_intents_total", "paused_intents_error", "paused_work_instruction",
	"wait_candidates", "wait_candidates_has_more", "wait_candidates_error",
	"frontier_open", "done_intents_total",
	"findings_total", "finding_list", "facts", "stagnation_warning", "unlocked_chains", "gap_chains", "hypothesis_reassessment", "coverage",
	"capabilities_held", "capabilities_required", "capabilities_closed",
	"capabilities_held_total", "capabilities_required_total", "capabilities_closed_total",
	"gate_constants", "open_hypotheses", "closed_hypotheses", "mutation_leases",
	"gate_constants_total", "open_hypotheses_total", "closed_hypotheses_total",
	"host_cooldowns", "host_budget", "verify_budget", "source_exposure", "attack_state",
}

// compactPlannerControlOverview returns the allowlisted control-state subset of a
// full graph overview. It does not mutate the input map.
func compactPlannerControlOverview(full map[string]any) map[string]any {
	out := make(map[string]any, len(plannerControlOverviewKeys))
	for _, key := range plannerControlOverviewKeys {
		if value, ok := full[key]; ok {
			out[key] = value
		}
	}
	return out
}

// plannerOverviewData selects the planner's overview payload for one round and
// reports whether compact mode was used.
func plannerOverviewData(ctx context.Context, tsx *ToolSet) (map[string]any, bool) {
	full := tsx.graphOverviewDataFor(ctx, true)
	addHostSignals(ctx, full)
	if !plannerCompactViewEnabled() {
		return compactPlannerOverviewHistory(full), false
	}
	return compactPlannerControlOverview(compactPlannerOverviewHistory(full)), true
}

func appendCompactPlannerLead(lead string, compact bool) string {
	if !compact {
		return lead
	}
	return lead + plannerCompactViewLeadSuffix
}

func plannerCompactSystemNote(compact bool) string {
	if !compact {
		return ""
	}
	return plannerCompactSystemSuffix
}
