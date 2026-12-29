package api

// What the `hunt_runs` MCP tool reads of a hunt in its own words, shorter than the engine
// has it. Its other actions are requests of the Hunt pages: mcp_hunt_actions.go.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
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
		return mcpErr(fmt.Errorf("there is no hunt %q; action=list shows the number of each hunt", id))
	}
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
		what := "The hunts"
		if action != "list" {
			what = "Hunt " + id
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
		return fmt.Sprintf("%d hunt(s):\n%s", len(rows), mcpJSON(rows)), nil

	case "status":
		var t huntEngineTask
		var goals, rules map[string]any
		var results json.RawMessage
		for p, out := range map[string]any{"": &t, "/goals": &goals, "/constraints": &rules, "/outcome": &results} {
			if err := read(path+p, out); err != nil {
				return "", err
			}
		}
		row := mcpHuntRow(t)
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
