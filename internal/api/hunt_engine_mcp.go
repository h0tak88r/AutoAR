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

// mcpHuntEngineRuns is hunt_runs on the embedded engine's tasks.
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

	switch action {
	case "create":
		if start, set := args["start"].(bool); set && !start {
			return mcpErr(fmt.Errorf("nothing was created: with AutoAR Hunt a hunt starts at once, so create it when it may run"))
		}
		in := huntTaskInput{Name: argStr(args, "name"), Goal: mcpHuntGoal(args), Platform: argStr(args, "platform"), Handle: argStr(args, "program"),
			Targets: mcpStrings(args["targets"]), Instructions: argStr(args, "instructions"), TimeoutMinutes: argInt(args, "timeout_minutes", 0),
			TestAccountIDs: mcpHuntIDs(args["test_account_ids"]), Blind: argBool(args, "blind"), Workers: argInt(args, "workers", 0),
			huntTaskOptions: huntTaskOptions{TaskMode: argStr(args, "mode"), CoverageProfile: argStr(args, "profile"),
				PlanHeartbeatSeconds: argInt(args, "heartbeat", 0) * 60, Turbo: argBool(args, "turbo")}}
		for _, id := range mcpHuntIDs(args["linked_hunts"]) {
			in.SourceTaskIDs = append(in.SourceTaskIDs, strconv.FormatInt(id, 10))
		}
		if t := strings.TrimSpace(argStr(args, "target")); t != "" {
			in.Targets = append([]string{t}, in.Targets...)
		}
		if limits, set := args["limits"].([]any); set { // an empty list means none
			in.Limits = append([]string{}, mcpStrings(limits)...)
		}
		// "h1 acme", the label findings show, names the platform too.
		if in.Platform == "" || strings.Contains(strings.TrimSpace(in.Handle), " ") {
			in.Platform, in.Handle = mcpProgramRef(in.Platform, "", in.Handle)
		}
		if s := strings.TrimSpace(argStr(args, "scope")); s != "" {
			in.Instructions = strings.TrimSpace("Focus on: " + s + "\n" + in.Instructions)
		}
		if name := strings.TrimSpace(argStr(args, "category")); name != "" {
			id, err := mcpHuntCategory(ctx, actor, engineRole, name)
			if err != nil {
				return mcpErr(err)
			}
			in.CategoryID = &id
		}
		tid, note, herr := createHuntTask(ctx, actor, engineRole, in)
		if herr != nil {
			return mcpErr(herr)
		}
		text := fmt.Sprintf("hunt %s created and started: %s%s", tid, huntPagePrefix, huntTaskPath(tid))
		if note != "" {
			text += "\n" + note
		}
		if argInt(args, "budget_tool_calls", 0) > 0 {
			text += "\nbudget_tool_calls has no effect on it; timeout_minutes limits a hunt"
		}
		if role == mcpRoleAdmin && len(in.TestAccountIDs) == 0 {
			if _, n, err := db.ListTargetTestAccounts(db.TestAccountFilter{Program: in.Handle, Limit: 1}); err == nil && n > 0 {
				text += fmt.Sprintf("\n%d test account(s) are saved for this program and none was given to the hunt. To use them, create it with test_account_ids (ids from test_accounts action=list).", n)
			}
		}
		return mcpText(text)

	case "list", "status", "start", "resume", "stop", "blockers", "answer":
	default:
		return mcpErr(fmt.Errorf("hunt_runs: action must be one of create | list | status | start | stop | resume | blockers | answer"))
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
		return mcpText(fmt.Sprintf("%d hunt(s):\n%s", len(rows), mcpJSON(rows)))
	}
	if id == "" {
		return mcpErr(fmt.Errorf("id is required (action=%s)", action))
	}
	if n, err := strconv.ParseInt(id, 10, 64); err != nil || n <= 0 {
		return mcpErr(fmt.Errorf("there is no hunt %q; action=list shows the number of each hunt", id))
	}
	path := "/api/tasks/" + id
	if action == "status" {
		var t huntEngineTask
		if err := cl.JSONAs(ctx, actor, engineRole, http.MethodGet, path, nil, &t); err != nil {
			return mcpErr(huntEngineFailure("Hunt "+id+" could not be read", err, true))
		}
		return mcpText(mcpJSON(mcpHuntRow(t)))
	}
	switch action {
	case "blockers":
		var out struct {
			Items []map[string]any `json:"items"`
		}
		if err := cl.JSONAs(ctx, actor, engineRole, http.MethodGet, path+"/blockers", nil, &out); err != nil {
			return mcpErr(huntEngineFailure("What hunt "+id+" waits for could not be read", err, true))
		}
		return mcpText(fmt.Sprintf("%d open:\n%s", len(out.Items), mcpJSON(out.Items)))
	case "answer":
		node, err := strconv.ParseInt(strings.TrimSpace(argStr(args, "blocker")), 10, 64)
		if err != nil || node <= 0 {
			return mcpErr(fmt.Errorf("blocker is required: its id from action=blockers"))
		}
		in := map[string]any{"answer": strings.TrimSpace(argStr(args, "answer")), "not_needed": argBool(args, "not_needed")}
		if in["answer"] == "" && in["not_needed"] == false {
			return mcpErr(fmt.Errorf("give an answer, or not_needed=true"))
		}
		var out struct {
			Saved bool `json:"saved"`
		}
		if err := cl.JSONAs(ctx, actor, engineRole, http.MethodPost, fmt.Sprintf("%s/blockers/%d", path, node), in, &out); err != nil {
			return mcpErr(huntEngineFailure("The answer was not taken", err, true))
		}
		auditActor(actor, "hunt.engine.answer", id, fmt.Sprintf("blocker %d", node))
		if out.Saved {
			return mcpText("answer kept: the hunt stands still and reads it when it goes on")
		}
		return mcpText("answered: the hunt goes on with it")
	}
	control, verb := "resume", "resumed"
	if action == "stop" {
		control, verb = "pause", "stopped (paused, resumable)"
	} else if words := argStr(args, "instructions"); words != "" {
		if err := huntInstruct(ctx, cl, actor, engineRole, path+"/constraints", words); err != nil {
			return mcpErr(huntEngineFailure("The instructions of hunt "+id+" were not changed, so it was not resumed", err, true))
		}
		auditActor(actor, "hunt.engine.instruct", id, "")
	}
	if err := cl.JSONAs(ctx, actor, engineRole, http.MethodPost, path+"/control", map[string]string{"action": control}, nil); err != nil {
		return mcpErr(huntEngineFailure("Hunt "+id+" was not changed", err, true))
	}
	auditActor(actor, "hunt.engine."+control, id, "")
	huntStatusReset()
	return mcpText(fmt.Sprintf("hunt %s %s", id, verb))
}

// huntInstruct replaces the operator's instructions of a hunt, or gives it the first ones.
func huntInstruct(ctx context.Context, cl *huntengine.Client, user, role, path, words string) error {
	var list struct {
		Constraints []struct {
			ID   json.Number `json:"id"`
			Kind string      `json:"kind"`
			Text string      `json:"text"`
		} `json:"constraints"`
	}
	if err := cl.JSONAs(ctx, user, role, http.MethodGet, path, nil, &list); err != nil {
		return err
	}
	method := http.MethodPost
	for _, c := range list.Constraints {
		if c.Kind == "allow" && strings.HasPrefix(c.Text, huntOperatorSays) {
			method, path = http.MethodPatch, path+"/"+c.ID.String()
			break
		}
	}
	return cl.JSONAs(ctx, user, role, method, path, huntConstraint{"allow", huntOperatorSays + words}, nil)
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

// mcpHuntCategory is the number of the hunt category with that name.
func mcpHuntCategory(ctx context.Context, actor, role, name string) (int64, error) {
	cl, err := huntengine.NewClient()
	if err != nil {
		return 0, fmt.Errorf("the hunt engine is set up wrongly")
	}
	var out struct {
		Categories []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"categories"`
	}
	if err := cl.JSONAs(ctx, actor, role, http.MethodGet, "/api/task-categories", nil, &out); err != nil {
		return 0, huntEngineFailure("The hunt categories could not be read", err, true)
	}
	names := []string{}
	for _, c := range out.Categories {
		if strings.EqualFold(c.Name, name) {
			return c.ID, nil
		}
		names = append(names, c.Name)
	}
	return 0, fmt.Errorf("there is no hunt category %q; there are: %s", name, firstNonEmptyStr(strings.Join(names, ", "), "none"))
}

// mcpHuntIDs reads the ids of accounts or hunts, as numbers or as text. What is neither
// becomes 0, which is refused later, not left out.
func mcpHuntIDs(v any) []int64 {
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
