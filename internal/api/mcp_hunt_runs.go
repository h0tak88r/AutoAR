package api

// The `hunt_runs` MCP tool: what an agent or a teammate reads of the hunts over MCP. It
// changes nothing: a hunt costs money, so only a person starts, stops or answers one, in the
// dashboard. An agent that is told to "hunt" a program must not start one by mistake.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

var mcpHuntRunsTool = mcpTool{
	Name: "hunt_runs",
	Description: "Read the hunts that run in the dashboard under Hunt. Reading only: no tool starts, stops, answers or deletes a hunt, a person does that in the dashboard. " +
		"When you are told to hunt a program, test it yourself with your own tools. " +
		"action=list (id, state, goals, findings and page of each hunt) | status (one hunt: its goals, rules and results in numbers) " +
		"| observations (what its agents noted, the latest first; kind=fact by default) | coverage (what was tested, and what is left) " +
		"| activity (what its agents did, the latest first) | blockers (what it waits for from a person). " +
		"Its findings with their reports: list_findings finder=hunt:<id>, then get_finding.",
	InputSchema: obj(map[string]any{
		"action":  strProp("list | status | observations | coverage | activity | blockers"),
		"id":      strProp("number of the hunt (every action but list)"),
		"kind":    strProp("fact (what a test showed) | intent (a test: planned, running or done) | hint | digest (action=observations; default fact)"),
		"q":       strProp("text filter (action=observations)"),
		"session": strProp("main (the agent you chat with) | plan (the planner) | intent:<id> (one test, id from action=observations kind=intent) (action=activity; default plan)"),
		"entry":   intProp("seq of one entry, to read all of it (action=activity)"),
		"before":  intProp("only entries older than this seq (action=activity)"),
		"page":    intProp("page, from 1 (action=observations)"),
		"limit":   intProp("max rows (default 20, max 200)"),
	}, "action"),
}

func init() {
	mcpTools = append(mcpTools, mcpHuntRunsTool)
	mcpRoleTools["hunt_runs"] = mcpHuntRuns
}

func mcpHuntRuns(role, actor, _ string, args map[string]any) map[string]any {
	action, id := strings.ToLower(strings.TrimSpace(argStr(args, "action"))), strings.TrimSpace(argStr(args, "id"))
	switch action {
	case "list", "status", "observations", "coverage", "activity", "blockers":
	case "create", "start", "resume", "stop", "answer":
		return mcpErr(fmt.Errorf("hunts are read-only here: only a person can %s one, in the dashboard under Hunt. Do not look for another way. Test with your own tools, and record it with tasks and create_finding", action))
	default:
		return mcpErr(errors.New("hunt_runs: action must be one of list | status | observations | coverage | activity | blockers"))
	}
	cl, err := huntengine.NewClient()
	if errors.Is(err, huntengine.ErrOff) {
		return mcpErr(errors.New("hunt is not set up on this AutoAR; docs/HUNT_ENGINE.md says how an admin sets it up"))
	}
	if err != nil {
		return mcpErr(errors.New("the hunt engine is set up wrongly"))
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
	engineRole := huntengine.RoleMember
	if role == mcpRoleAdmin {
		engineRole = huntengine.RoleAdmin
	}
	read := func(path string, out any) error {
		return cl.JSONAs(ctx, actor, engineRole, http.MethodGet, path, nil, out)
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
	return row
}
