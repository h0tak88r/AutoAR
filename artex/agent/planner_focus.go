package agent

import (
	"context"
	"encoding/json"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func compactPlanningContinuation(n *db.Node) map[string]any {
	m := compactNode(n)
	var payload map[string]any
	_ = json.Unmarshal(n.Payload, &payload)
	for _, key := range []string{"outcome", "checkpoint", "revisit_condition", "test_dimension", "supersedes"} {
		if value, ok := payload[key]; ok {
			m[key] = value
		}
	}
	for key, limit := range map[string]int{"summary": 200, "checkpoint": 800, "revisit_condition": 400, "test_dimension": 200} {
		if text, ok := m[key].(string); ok && len([]rune(text)) > limit {
			m[key] = string([]rune(text)[:limit]) + "…"
			m["truncated"] = true
		}
	}
	delete(m, "tested_asset_ids")
	return m
}
func (t *ToolSet) planningContinuations(ctx context.Context, before int64, limit int, q string) (map[string]any, error) {
	nodes, total, more, err := t.ts.PlanningContinuations(ctx, before, limit, q)
	if err != nil {
		return nil, err
	}
	entries := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		entries = append(entries, compactPlanningContinuation(n))
	}
	out := map[string]any{"candidates": entries, "total": total, "has_more": more, "instruction": "Older incomplete checkpoints/blockers across the full graph. Read relevant node_detail evidence and check open goals, newer evidence, paused/scheduled/running work before acting. A candidate is not proof that work remains or that waiting is justified. Do not repeat completed work."}
	if more && len(nodes) > 0 {
		out["next_before"] = nodes[len(nodes)-1].ID
	}
	return out, nil
}
func (t *ToolSet) planningFocusOverview(ctx context.Context, out map[string]any) {
	total, open, err := t.ts.PlanningGoalCounts(ctx)
	if err != nil {
		out["goals_count_error"] = "Goal counts unavailable; do not infer completion from the recent window."
	} else {
		out["goals_total"] = total
		out["open_goals_total"] = open
		out["goals_order"] = "open goals first; if open_goals_total exceeds visible open entries, use list_goals with state=open and pagination"
	}
	focus, err := t.planningContinuations(ctx, 0, 10, "")
	if err != nil {
		out["planning_continuations_error"] = "Continuation candidates unavailable; a missing view is not completion."
	} else {
		out["planning_continuations"] = focus
	}
}
func (t *ToolSet) listPlanningContinuations() actool.CoreTool {
	return t.readExpTool("list_planning_continuations", "Find older incomplete checkpoints and evidenced blocker candidates across the entire task graph, including records outside recent windows and folded in digests. Read node_detail before judging relevance; this is not a queue or automatic permission to repeat work.", obj(map[string]any{"before": intp("older-than node ID cursor"), "limit": intp("default 10, maximum 50"), "q": str("optional keyword in full fact metadata, including checkpoint and revisit condition")}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var a struct {
			Before int64
			Limit  int
			Q      string
		}
		if err := json.Unmarshal(raw, &a); err != nil {
			return actool.Errorf("invalid continuation query"), nil
		}
		out, err := t.planningContinuations(ctx, a.Before, a.Limit, a.Q)
		if err != nil {
			return actool.Result{}, err
		}
		return jsonResult(out)
	})
}

func listGoalsSchema() map[string]any {
	return obj(map[string]any{"state": str("optional open or met"), "page": intp("1-based page"), "limit": intp("page size, default 100, max 200")})
}
