package api

// The `hunt_runs` MCP tool: what an agent or a teammate does with hunts over MCP.
// Members may use it, as the Hunt pages of the dashboard (see mcp_member.go).

import (
	"errors"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

var mcpHuntRunsTool = mcpTool{
	Name: "hunt_runs",
	Description: "Hunts: agents that test one program within its scope, as in the dashboard under Hunt. " +
		"action=create (needs platform + program; every target is checked against that program's scope; the hunt starts at once) " +
		"| list (id, state, goals, findings and page of each hunt) | status (one hunt by id) " +
		"| start or resume (go on with a paused hunt) | stop (pause it, resumable) " +
		"| blockers (what the hunt needs from a person: questions, tests that cannot go on, failed checks) | answer (blocker, and answer or not_needed=true). " +
		"Read what a hunt found with list_findings finder=hunt:<id>. Requests to approve wait under Hunt, Approval Records.",
	InputSchema: obj(map[string]any{
		"action":           strProp("create | list | status | start | stop | resume | blockers | answer"),
		"id":               strProp("number of the hunt (every action but create and list)"),
		"limit":            intProp("max rows (action=list; default 50, max 200)"),
		"blocker":          strProp("id of the blocker, from action=blockers (action=answer)"),
		"answer":           strProp("the answer, or what was done about it, at most 4000 characters (action=answer)"),
		"not_needed":       boolProp("the hunt goes on without it (action=answer)"),
		"platform":         strProp("platform: h1, bc, ywh, it, sa (action=create; required)"),
		"program":          strProp("program handle (action=create; required)"),
		"name":             strProp("name of the hunt (action=create)"),
		"goal":             strProp("what to achieve (action=create; default: bugs with demonstrated impact)"),
		"goals":            strProp("JSON array of goals, e.g. [\"IDOR on /api/*\",\"auth bypass\"] (action=create)"),
		"target":           strProp("target host or URL (action=create; empty = everything in scope)"),
		"targets":          strArrProp("several targets (action=create)"),
		"scope":            strProp("what to focus on within the program's scope (action=create)"),
		"instructions":     strProp("instructions for the agents (action=create; with action=start or resume they replace the ones the hunt has)"),
		"limits":           strArrProp("what the agents must not do, one entry each (action=create; default: " + strings.Join(huntLimits, " ") + ")"),
		"test_account_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "saved test accounts the agents sign in with, ids from test_accounts action=list (action=create, the admin's token only; their passwords go to the AI models)"},
		"blind":            boolProp("do not tell the agents which findings and tests AutoAR already has on the program (action=create; default false)"),
		"timeout_minutes":  intProp("time limit, 0=none (action=create)"),
		"mode":             strProp("goal: ends when the goals are reached | coverage: goes on until everything is tested for the risks of the profile (action=create; default goal)"),
		"profile":          strProp("risks of the coverage mode: web_api | auth_access | recon_surface | android_apk (action=create; default web_api)"),
		"linked_hunts":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "numbers of up to 8 hunts whose results this one builds on (action=create)"},
		"category":         strProp("name of a hunt category that exists (action=create)"),
		"heartbeat":        intProp("minutes without news after which the planner looks again (action=create; default 10, the least)"),
		"workers":          intProp("agents that test at once, 1 to 20 (action=create; default 3)"),
		"turbo":            boolProp("accept approval requests automatically; the hunt stays in scope (action=create; default false)"),
	}, "action"),
}

func init() {
	mcpTools = append(mcpTools, mcpHuntRunsTool)
	mcpRoleTools["hunt_runs"] = mcpHuntRuns
}

func mcpHuntRuns(role, actor, _ string, args map[string]any) map[string]any {
	if _, err := huntengine.Load(); errors.Is(err, huntengine.ErrOff) {
		return mcpErr(errors.New("hunt is not set up on this AutoAR; docs/HUNT_ENGINE.md says how an admin sets it up"))
	}
	return mcpHuntEngineRuns(role, actor, strings.ToLower(argStr(args, "action")), strings.TrimSpace(argStr(args, "id")), args)
}
