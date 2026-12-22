package api

// The `hunt_runs` MCP tool: the autonomous Hunt Run engine over MCP, so an
// agent orchestrator or a teammate can list runs, read a run's state, and drive
// its lifecycle — including the operator take-over resume.
//
// Operator take-over: when a run hits a bot-challenge / CAPTCHA it pauses itself
// into the operator_needed state. The agent must NEVER try to solve or bypass
// the challenge — a human solves it in a browser and then calls action=resume.
// There is no "solve" action here by design.
//
// Member-allowed: Hunt Runs are a feature, and the dashboard's hunt routes are
// open to any authenticated user (secrets/money/settings stay admin-only), so
// this tool is on the member allowlist (see mcp_member.go) to match.

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

var mcpHuntRunsTool = mcpTool{
	Name:        "hunt_runs",
	Description: "Autonomous Hunt Runs: the operator-supervised engine that drives one scope-bound audit of a target. action=create (create a new run; requires target; optionally set program, platform, instructions, scope, budget_tool_calls, goals; set start=true to launch immediately) | list (recent runs, each with its status and whether it is live) | status (one run by id: status, budget used/total, node counts, and — when the run paused for operator take-over — the latest operator-needed message) | start (launch a created or paused run in the background) | stop (pause a running run; resumable) | resume (continue a run that paused itself on a bot-challenge/CAPTCHA, AFTER a human has solved the challenge manually in a browser). The engine and the agent NEVER solve or bypass a bot-challenge — when a run is operator_needed a human solves it, then resume continues the run. When AutoAR Hunt (the embedded engine) is set up, every action works on its hunts instead: create needs platform + program, checks each target against that program's scope and starts at once.",
	InputSchema: obj(map[string]any{
		"action":            strProp("create | list | status | start | stop | resume"),
		"id":                strProp("run id (status | start | stop | resume)"),
		"limit":             intProp("max rows (action=list; default 50, max 200)"),
		"name":              strProp("name of the hunt (action=create, AutoAR Hunt only)"),
		"goal":              strProp("what to achieve (action=create, AutoAR Hunt only; default: bugs with demonstrated impact)"),
		"target":            strProp("target host or URL (action=create; required, but with AutoAR Hunt optional: empty = everything in scope)"),
		"targets":           strArrProp("several targets (action=create, AutoAR Hunt only)"),
		"test_account_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "saved test accounts the agents sign in with, ids from test_accounts action=list (action=create, AutoAR Hunt and the admin's token only; their passwords go to the AI models)"},
		"blind":             boolProp("do not tell the agents what AutoAR already found or tested on the program (action=create, AutoAR Hunt only; default false)"),
		"timeout_minutes":   intProp("time limit, 0=none (action=create, AutoAR Hunt only)"),
		"program":           strProp("program handle (action=create; required with AutoAR Hunt)"),
		"platform":          strProp("platform: h1, bc, ywh, it, sa (action=create; required with AutoAR Hunt)"),
		"instructions":      strProp("hunt instructions for the planner (action=create)"),
		"scope":             strProp("scope description or in-scope list (action=create)"),
		"budget_tool_calls": intProp("max tool calls budget; 0=unbounded (action=create; default 500; no effect with AutoAR Hunt, use timeout_minutes)"),
		"goals":             strProp("JSON array of goal titles, e.g. [\"IDOR on /api/*\",\"auth bypass\"] (action=create)"),
		"start":             boolProp("launch immediately after creation (action=create; default false; with AutoAR Hunt every hunt starts at once and false is refused)"),
	}, "action"),
}

func init() {
	mcpTools = append(mcpTools, mcpHuntRunsTool)
	mcpRoleTools["hunt_runs"] = mcpHuntRuns
}

// mcpHuntRuns handles the hunt_runs tool. With the embedded hunt engine set up it
// works on the engine's tasks (mcpHuntEngineRuns); otherwise on the built-in Hunt
// Runs. Every role on the allowlist that already gated the call can do the same (as
// on the dashboard); only admins see tokens and passwords typed into a run's text.
func mcpHuntRuns(role, actor, base string, args map[string]any) map[string]any {
	_ = db.Init()
	action := strings.ToLower(argStr(args, "action"))
	id := strings.TrimSpace(argStr(args, "id"))
	if huntengine.Enabled() {
		if res := mcpHuntEngineRuns(role, actor, action, id, args); res != nil {
			return res
		}
	}
	switch action {
	case "create":
		target := strings.TrimSpace(argStr(args, "target"))
		if target == "" {
			return mcpErr(fmt.Errorf("target is required (action=create)"))
		}
		budget := int64(argInt(args, "budget_tool_calls", 500))
		if budget < 0 {
			budget = 500
		}
		run, err := db.CreateRun(db.HuntRun{
			Target:          target,
			Program:         strings.TrimSpace(argStr(args, "program")),
			Platform:        strings.TrimSpace(argStr(args, "platform")),
			Instructions:    strings.TrimSpace(argStr(args, "instructions")),
			Scope:           strings.TrimSpace(argStr(args, "scope")),
			BudgetToolCalls: budget,
		})
		if err != nil {
			return mcpErr(err)
		}
		if goalsRaw := strings.TrimSpace(argStr(args, "goals")); goalsRaw != "" {
			var goals []string
			if json.Unmarshal([]byte(goalsRaw), &goals) != nil {
				goals = strings.Split(goalsRaw, ",")
			}
			for _, g := range goals {
				g = strings.TrimSpace(g)
				if g == "" {
					continue
				}
				if _, gerr := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeGoal, Title: g, Model: db.ModelNone}); gerr != nil {
					return mcpErr(gerr)
				}
			}
		}
		auditActor(actor, "hunt.run.create", run.ID, run.Target)
		if argBool(args, "start") {
			if serr := startHuntRun(run.ID); serr != nil {
				return mcpText(fmt.Sprintf("run %s created but start failed: %v\n%s", run.ID, serr, mcpJSON(huntRunView(run, role == mcpRoleAdmin))))
			}
			auditActor(actor, "hunt.run.start", run.ID, "")
			return mcpText(fmt.Sprintf("run %s created and started\n%s", run.ID, mcpJSON(huntRunView(run, role == mcpRoleAdmin))))
		}
		return mcpText(fmt.Sprintf("run %s created (pending — call start to launch)\n%s", run.ID, mcpJSON(huntRunView(run, role == mcpRoleAdmin))))

	case "list":
		limit := argInt(args, "limit", 50)
		if limit <= 0 || limit > 200 {
			limit = 50
		}
		runs, err := db.ListRuns(limit)
		if err != nil {
			return mcpErr(err)
		}
		type row struct {
			*db.HuntRun
			Live bool `json:"live"`
		}
		out := make([]row, 0, len(runs))
		for _, r := range runs {
			out = append(out, row{HuntRun: huntRunView(r, false), Live: huntSvc.IsRunning(r.ID)})
		}
		return mcpText(fmt.Sprintf("%d run(s):\n%s", len(out), mcpJSON(out)))

	case "status":
		if id == "" {
			return mcpErr(fmt.Errorf("id is required (action=status)"))
		}
		run, err := db.GetRun(id)
		if err != nil {
			return mcpErr(err)
		}
		if run == nil {
			return mcpErr(fmt.Errorf("run not found"))
		}
		nodes, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Limit: 5000})
		counts := map[string]int{}
		for _, n := range nodes {
			counts[n.Kind]++
		}
		res := map[string]any{"run": huntRunView(run, role == mcpRoleAdmin), "live": huntSvc.IsRunning(run.ID), "counts": counts, "models": huntRunModels(nodes)}
		if run.Status == db.RunOperatorNeeded {
			res["operator_needed"] = true
			if msg := latestOperatorNeededMessage(huntNodesView(nodes, role == mcpRoleAdmin)); msg != "" {
				res["operator_message"] = msg
			}
		}
		return mcpText(mcpJSON(res))

	case "start", "resume":
		if id == "" {
			return mcpErr(fmt.Errorf("id is required (action=%s)", action))
		}
		run, err := db.GetRun(id)
		if err != nil {
			return mcpErr(err)
		}
		if run == nil {
			return mcpErr(fmt.Errorf("run not found"))
		}
		if err := startHuntRun(id); err != nil {
			return mcpErr(err)
		}
		auditActor(actor, "hunt.run."+action, id, run.Status)
		verb := "started"
		if action == "resume" {
			verb = "resumed"
		}
		return mcpText(fmt.Sprintf("run %s %s", id, verb))

	case "stop":
		if id == "" {
			return mcpErr(fmt.Errorf("id is required (action=stop)"))
		}
		status, err := stopHuntRun(id)
		if err != nil {
			return mcpErr(err)
		}
		if status == "not running" {
			return mcpText(fmt.Sprintf("run %s is not running", id))
		}
		auditActor(actor, "hunt.run.stop", id, "")
		return mcpText(fmt.Sprintf("run %s %s (resumable)", id, status))

	default:
		return mcpErr(fmt.Errorf("hunt_runs: action must be one of list | status | start | stop | resume"))
	}
}

// latestOperatorNeededMessage returns the body of the most recent
// "operator needed" fact the engine wrote when it paused for a bot-challenge.
func latestOperatorNeededMessage(nodes []*db.HuntNode) string {
	msg := ""
	for _, n := range nodes {
		if n.Kind == db.NodeFact && strings.HasPrefix(n.Title, "operator needed:") && n.Body != "" {
			msg = n.Body // nodes are oldest-first; keep the last match
		}
	}
	return msg
}
