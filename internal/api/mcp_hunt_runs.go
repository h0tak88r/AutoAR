package api

// What the `hunt_runs` MCP tool reads of a hunt in its own words, shorter than the engine
// has it. Its other actions are requests of the Hunt pages: mcp_hunt_actions.go.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// huntOwnReads are the actions of huntRead.
var huntOwnReads = []string{"list", "status", "observations", "coverage", "activity", "blockers"}

func mcpHuntRuns(role, actor, base string, args map[string]any) map[string]any {
	action, id := strings.ToLower(strings.TrimSpace(argStr(args, "action"))), huntWord(args["id"])
	if !slices.Contains(huntOwnReads, action) {
		return huntRunsTool.call(role, actor, base, args)
	}
	cl, err := huntMCPClient()
	if err != nil {
		return mcpErr(err)
	}
	if n, err := strconv.ParseInt(id, 10, 64); action != "list" && (err != nil || n <= 0) {
		return mcpErr(fmt.Errorf("there is no AutoAi run %q; action=list shows the number of each run", id))
	}
	h := &huntActionCall{tool: huntRunsTool, action: huntRunsTool.actions[slices.IndexFunc(huntRunsTool.actions, func(a huntAction) bool { return a.Name == action })]}
	if err := h.take(args); err != nil {
		return mcpErr(err)
	}
	args = h.given
	limit := argInt(args, "limit", 20) // one note can have 2 KB
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The engine shows the caller what its pages show them: a member sees no passwords and keys.
	read := func(path string, out any) error {
		return cl.JSONAs(ctx, actor, huntTokenRole(role), http.MethodGet, path, nil, out)
	}
	text, err := huntRead(read, action, id, limit, args)
	if err != nil {
		what := "The AutoAi runs"
		if action != "list" {
			what = "AutoAi run " + id
		}
		return mcpErr(huntEngineFailure(what+" could not be read", err, true))
	}
	return mcpText(text)
}

func huntRead(read func(string, any) error, action, id string, limit int, args map[string]any) (string, error) {
	path, of := "/api/tasks/"+id, url.Values{"task": {id}, "limit": {strconv.Itoa(limit)}}
	switch action {
	case "list":
		var out struct {
			Tasks []huntEngineTask `json:"tasks"`
		}
		if err := read("/api/tasks", &out); err != nil {
			return "", err
		}
		rows := []map[string]any{}
		for _, t := range out.Tasks[:min(limit, len(out.Tasks))] {
			rows = append(rows, mcpHuntRow(t))
		}
		return fmt.Sprintf("%d AutoAi run(s):\n%s", len(rows), mcpJSON(rows)), nil

	case "status":
		var goals, rules map[string]any
		var hunt, results json.RawMessage
		for p, out := range map[string]any{"": &hunt, "/goals": &goals, "/constraints": &rules, "/outcome": &results} {
			if err := read(path+p, out); err != nil {
				return "", err
			}
		}
		var t huntEngineTask
		var set map[string]any
		if err := errors.Join(json.Unmarshal(hunt, &t), json.Unmarshal(hunt, &set)); err != nil {
			return "", err
		}
		row := mcpHuntRow(t)
		huntAsCreated(row, set)
		row["goal_list"], row["rules"], row["results"] = goals["goals"], rules["constraints"], results
		return mcpJSON(row), nil

	case "observations":
		of.Set("kind", firstNonEmptyStr(strings.ToLower(argStr(args, "kind")), "fact"))
		of.Set("q", argStr(args, "q"))
		of.Set("page", strconv.Itoa(max(1, argInt(args, "page", 1))))
		of.Set("size", strconv.Itoa(limit))
		var out struct {
			Items []struct {
				ID      string `json:"id"`
				Kind    string `json:"type"`
				Payload string `json:"payload"`
				State   string `json:"state"`
				At      string `json:"ts"`
			} `json:"items"`
			Total int `json:"total"`
		}
		if err := read("/api/exploration/nodes?"+of.Encode(), &out); err != nil {
			return "", err
		}
		rows := []map[string]any{}
		for _, n := range out.Items {
			row := map[string]any{"id": n.ID, "kind": n.Kind, "state": n.State, "at": n.At, "text": n.Payload}
			if json.Valid([]byte(n.Payload)) {
				row["text"] = json.RawMessage(n.Payload)
			}
			rows = append(rows, row)
		}
		return fmt.Sprintf("%d of %d, page %s:\n%s", len(rows), out.Total, of.Get("page"), mcpJSON(rows)), nil

	case "coverage":
		var out map[string]any
		if err := read(path+"/coverage", &out); err != nil {
			return "", err
		}
		for _, k := range []string{"entries", "gaps"} {
			if rows, _ := out[k].([]any); len(rows) > limit {
				out[k], out[k+"_total"] = rows[:limit], len(rows)
			}
		}
		return mcpJSON(out), nil

	case "activity":
		if seq := argInt(args, "entry", 0); seq > 0 {
			var out struct {
				Detail string `json:"detail"`
			}
			if err := read(fmt.Sprintf("/api/exploration/activity/%d?%s", seq, of.Encode()), &out); err != nil {
				return "", err
			}
			return out.Detail, nil
		}
		of.Set("session", firstNonEmptyStr(argStr(args, "session"), "plan"))
		of.Set("before", strconv.Itoa(max(0, argInt(args, "before", 0))))
		var out struct {
			Items []struct {
				Seq     int64  `json:"seq"`
				Worker  string `json:"worker"`
				At      string `json:"ts"`
				Kind    string `json:"kind"`
				Tool    string `json:"tool,omitempty"`
				Failed  bool   `json:"is_error,omitempty"`
				Summary string `json:"summary"`
			} `json:"items"`
			More bool `json:"has_more"`
		}
		if err := read("/api/exploration/activity/history?"+of.Encode(), &out); err != nil {
			return "", err
		}
		slices.Reverse(out.Items)
		return fmt.Sprintf("%d entries, older ones: %t\n%s", len(out.Items), out.More, mcpJSON(out.Items)), nil
	}
	var out struct {
		Items []map[string]any `json:"items"`
	}
	if err := read(path+"/blockers", &out); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d open:\n%s", len(out.Items), mcpJSON(out.Items)), nil
}

// huntAsCreated adds what the hunt was given at its start, under the names of the New hunt form
// where it has one. Its instructions and limits are among its rules.
func huntAsCreated(row, set map[string]any) {
	for _, k := range []string{"description", "goal", "task_mode", "coverage_profile", "turbo", "target_gate", "auto_open_hosts", "bug_hunt", "no_accounts", "llm_profile_ids", "llm_rotate",
		"source_task_ids", "company_ids", "category_name", "started_by", "started_by_role", "pause_reason", "end_reason"} {
		switch v := set[k].(type) {
		case nil:
		case string:
			if v != "" {
				row[k] = clipRunes(v, 20000)
			}
		case []any:
			if len(v) > 0 {
				row[k] = v
			}
		default:
			row[k] = v
		}
	}
	if s, ok := set["timeout_seconds"].(float64); ok {
		row["timeout_minutes"] = math.Ceil(s / 60) // 0 = none
	}
	id, _ := strconv.ParseInt(fmt.Sprint(row["id"]), 10, 64)
	if own, ok, err := db.GetHuntEngineTask(id); err == nil && ok {
		row["platform"], row["handle"] = own.Platform, own.Handle
		if len(own.Targets) > 0 {
			row["targets"] = own.Targets
		}
	}
}

func mcpHuntRow(t huntEngineTask) map[string]any {
	row := map[string]any{"id": t.ID, "name": t.Name, "status": t.state(), "goals": t.Goals, "goals_met": t.GoalsMet,
		"findings": t.Findings, "page": huntPagePrefix + huntTaskPath(t.ID)}
	if t.Created > 0 {
		row["created"] = time.Unix(t.Created, 0).UTC().Format(time.RFC3339)
	}
	if t.Cost != nil {
		row["cost_usd"] = math.Round(t.Cost.USD*100) / 100
		if t.Cost.Plan > 0 {
			row["claude_plan_calls"] = t.Cost.Plan
		}
	}
	return row
}
