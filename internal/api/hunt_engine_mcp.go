package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// mcpHuntEngineRuns is hunt_runs on the embedded engine's tasks. It returns nil
// for a built-in run (their ids are not numbers) that can still be read or
// stopped the old way.
func mcpHuntEngineRuns(role, actor, action, id string, args map[string]any) map[string]any {
	wait := 20 * time.Second
	if action == "create" {
		wait = huntCreateBudget
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	engineRole := huntengine.RoleMember
	if role == mcpRoleAdmin {
		engineRole = huntengine.RoleAdmin
	}
	if n, err := strconv.ParseInt(id, 10, 64); id != "" && (err != nil || n <= 0) {
		switch action {
		case "status", "stop":
			return nil
		case "start", "resume":
			return mcpErr(fmt.Errorf("run %s is from the old Hunt Runs and cannot be started any more; create a new hunt", id))
		}
	}

	switch action {
	case "create":
		if start, set := args["start"].(bool); set && !start {
			return mcpErr(fmt.Errorf("nothing was created: with AutoAR Hunt a hunt starts at once, so create it when it may run"))
		}
		in := huntTaskInput{Name: argStr(args, "name"), Goal: mcpHuntGoal(args), Platform: argStr(args, "platform"), Handle: argStr(args, "program"),
			Targets: mcpStrings(args["targets"]), Instructions: argStr(args, "instructions"), TimeoutMinutes: argInt(args, "timeout_minutes", 0),
			TestAccountIDs: mcpAccountIDs(args["test_account_ids"]), Blind: argBool(args, "blind")}
		if t := strings.TrimSpace(argStr(args, "target")); t != "" {
			in.Targets = append([]string{t}, in.Targets...)
		}
		// "h1 acme", the label findings show, names the platform too.
		if in.Platform == "" || strings.Contains(strings.TrimSpace(in.Handle), " ") {
			in.Platform, in.Handle = mcpProgramRef(in.Platform, "", in.Handle)
		}
		if s := strings.TrimSpace(argStr(args, "scope")); s != "" {
			in.Instructions = strings.TrimSpace("Focus on: " + s + "\n" + in.Instructions)
		}
		tid, herr := createHuntTask(ctx, actor, engineRole, in)
		if herr != nil {
			return mcpErr(herr)
		}
		text := fmt.Sprintf("hunt %s created and started: %s%s", tid, huntPagePrefix, huntTaskPath(tid))
		if argInt(args, "budget_tool_calls", 0) > 0 {
			text += "\nbudget_tool_calls has no effect on it; timeout_minutes limits a hunt"
		}
		if role == mcpRoleAdmin && len(in.TestAccountIDs) == 0 {
			if _, n, err := db.ListTargetTestAccounts(db.TestAccountFilter{Program: in.Handle, Limit: 1}); err == nil && n > 0 {
				text += fmt.Sprintf("\n%d test account(s) are saved for this program and none was given to the hunt. To use them, create it with test_account_ids (ids from test_accounts action=list).", n)
			}
		}
		return mcpText(text)

	case "list", "status", "start", "resume", "stop":
	default:
		return mcpErr(fmt.Errorf("hunt_runs: action must be one of create | list | status | start | stop | resume"))
	}

	cl, err := huntengine.NewClient()
	if err != nil {
		return mcpErr(fmt.Errorf("the hunt engine is set up wrongly"))
	}
	if action == "list" {
		limit := argInt(args, "limit", 50)
		if limit <= 0 || limit > 200 {
			limit = 50
		}
		var out struct {
			Tasks []huntEngineTask `json:"tasks"`
		}
		if err := cl.JSONAs(ctx, actor, engineRole, http.MethodGet, "/api/tasks", nil, &out); err != nil {
			return mcpErr(huntEngineFailure("The hunts could not be read", err, true))
		}
		if len(out.Tasks) > limit {
			out.Tasks = out.Tasks[:limit]
		}
		rows := make([]map[string]any, 0, len(out.Tasks))
		for _, t := range out.Tasks {
			rows = append(rows, mcpHuntRow(t))
		}
		old := ""
		if runs, err := db.ListRuns(1000); err == nil && len(runs) > 0 {
			old = fmt.Sprintf(" (and %d old run(s) from before AutoAR Hunt; status still takes their id)", len(runs))
		}
		return mcpText(fmt.Sprintf("%d hunt(s)%s:\n%s", len(rows), old, mcpJSON(rows)))
	}
	if id == "" {
		return mcpErr(fmt.Errorf("id is required (action=%s)", action))
	}
	path := "/api/tasks/" + id
	if action == "status" {
		var t huntEngineTask
		if err := cl.JSONAs(ctx, actor, engineRole, http.MethodGet, path, nil, &t); err != nil {
			return mcpErr(huntEngineFailure("Hunt "+id+" could not be read", err, true))
		}
		return mcpText(mcpJSON(mcpHuntRow(t)))
	}
	control, verb := "resume", "resumed"
	if action == "stop" {
		control, verb = "pause", "stopped (paused, resumable)"
	}
	if err := cl.JSONAs(ctx, actor, engineRole, http.MethodPost, path+"/control", map[string]string{"action": control}, nil); err != nil {
		return mcpErr(huntEngineFailure("Hunt "+id+" was not changed", err, true))
	}
	auditActor(actor, "hunt.engine."+control, id, "")
	huntStatusReset()
	return mcpText(fmt.Sprintf("hunt %s %s", id, verb))
}

func mcpHuntRow(t huntEngineTask) map[string]any {
	row := map[string]any{"id": t.ID, "name": t.Name, "status": t.state(), "goals": t.Goals, "goals_met": t.GoalsMet,
		"findings": t.Findings, "page": huntPagePrefix + huntTaskPath(t.ID)}
	if t.Created > 0 {
		row["created"] = time.Unix(t.Created, 0).UTC().Format(time.RFC3339)
	}
	return row
}

// mcpHuntGoal joins the goal and the goals list hunt_runs always took.
func mcpHuntGoal(args map[string]any) string {
	parts := []string{}
	if g := strings.TrimSpace(argStr(args, "goal")); g != "" {
		parts = append(parts, g)
	}
	if raw := strings.TrimSpace(argStr(args, "goals")); raw != "" {
		var goals []string
		if json.Unmarshal([]byte(raw), &goals) != nil {
			goals = strings.Split(raw, ",")
		}
		for _, g := range goals {
			if g = strings.TrimSpace(g); g != "" {
				parts = append(parts, "- "+g)
			}
		}
	}
	return strings.Join(parts, "\n")
}

func mcpAccountIDs(v any) []int64 {
	raw, _ := v.([]any)
	var out []int64
	for _, x := range raw {
		out = append(out, huntJSONInt(x))
	}
	return out
}

func mcpStrings(v any) []string {
	raw, _ := v.([]any)
	var out []string
	for _, x := range raw {
		if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}
