package api

// The `graph` MCP tool: the dual-graph surface. Agents use this to build and
// query both layers of the dual-graph:
//
//   - Asset layer: what exists (domains, subdomains, IPs, endpoints, services,
//     technologies, params) and how they relate (resolves_to, hosts, serves,
//     runs, exposes, child_of, linked_to).
//   - Exploration layer: what agents did (goals, intents, facts, findings,
//     hints, summaries) on a Hunt Run, with edges (spawns, derived_from,
//     yields, proves) — this is the existing hunt_nodes/edges, now queryable
//     from MCP.
//
// Cross-layer: exploration nodes link to asset nodes via asset_id, so the
// planner can ask "what has been tested on this asset" and "what assets has
// this check touched."

import (
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

var mcpGraphTool = mcpTool{
	Name: "graph",
	Description: `Dual-graph: the target's asset map and the exploration history. ` +
		`action=add_asset (upsert an asset node: type + value + program, optional label/meta/source) ` +
		`| add_asset_edge (link two asset nodes: from_id + to_id + type, optional label) ` +
		`| list_assets (filter by type/program/value substring; returns nodes + counts) ` +
		`| asset_graph (full asset graph for a program: nodes + edges) ` +
		`| neighbors (all edges from/to one asset node) ` +
		`| stats (asset counts by type for a program) ` +
		`| run_graph (full exploration graph for a Hunt Run: nodes + edges) ` +
		`| add_node (add an exploration node to a run, optionally linking it to an asset via asset_id) ` +
		`| add_edge (add an exploration edge between two hunt nodes in a run) ` +
		`| list_nodes (filter exploration nodes by run_id/kind/status). ` +
		`Asset types: domain, subdomain, ip, port, endpoint, service, tech, param. ` +
		`Asset edge types: resolves_to, hosts, serves, runs, exposes, child_of, linked_to. ` +
		`Exploration node kinds: goal, intent, fact, finding, hint, summary. ` +
		`Exploration edge kinds: spawns, derived_from, yields, proves.`,
	InputSchema: obj(map[string]any{
		"action":   strProp("add_asset | add_asset_edge | list_assets | asset_graph | neighbors | stats | run_graph | add_node | add_edge | list_nodes"),
		"type":     strProp("asset node type or asset edge type (add_asset, add_asset_edge, list_assets)"),
		"value":    strProp("asset value: hostname, IP, URL path, tech name… (add_asset, list_assets substring)"),
		"label":    strProp("human label (add_asset, add_asset_edge)"),
		"program":  strProp("program handle (add_asset, list_assets, asset_graph, stats)"),
		"meta":     strProp("JSON metadata blob (add_asset)"),
		"source":   strProp("who/what discovered this (add_asset)"),
		"from_id":  strProp("source node id (add_asset_edge, add_edge)"),
		"to_id":    strProp("target node id (add_asset_edge, add_edge)"),
		"id":       strProp("node id (neighbors) or run id (run_graph)"),
		"run_id":   strProp("run id (add_node, add_edge, list_nodes)"),
		"kind":     strProp("exploration node kind or edge kind (add_node, add_edge, list_nodes)"),
		"status":   strProp("exploration node status (add_node, list_nodes)"),
		"title":    strProp("node title (add_node)"),
		"body":     strProp("node body (add_node)"),
		"host":     strProp("host (add_node)"),
		"class":    strProp("vuln class (add_node)"),
		"severity": strProp("severity (add_node)"),
		"asset_id": strProp("link exploration node to this asset node (add_node)"),
		"limit":    intProp("max rows (list_assets, list_nodes; default 500)"),
		"offset":   intProp("pagination offset"),
	}, "action"),
}

func init() {
	mcpTools = append(mcpTools, mcpGraphTool)
	mcpRoleTools["graph"] = mcpGraph
}

func mcpGraph(role, actor, base string, args map[string]any) map[string]any {
	_ = db.Init()
	action := strings.ToLower(argStr(args, "action"))

	switch action {

	// ── Asset layer ──────────────────────────────────────────────────────────

	case "add_asset":
		node, err := db.UpsertAssetNode(db.AssetNode{
			Type:    argStr(args, "type"),
			Value:   argStr(args, "value"),
			Label:   argStr(args, "label"),
			Program: argStr(args, "program"),
			Meta:    argStr(args, "meta"),
			Source:  argStr(args, "source"),
		})
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("asset node %s (%s: %s):\n%s", node.ID, node.Type, node.Value, mcpJSON(node)))

	case "add_asset_edge":
		edge, err := db.UpsertAssetEdge(db.AssetEdge{
			FromID: argStr(args, "from_id"),
			ToID:   argStr(args, "to_id"),
			Type:   argStr(args, "type"),
			Label:  argStr(args, "label"),
		})
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("asset edge %s → %s (%s):\n%s", edge.FromID, edge.ToID, edge.Type, mcpJSON(edge)))

	case "list_assets":
		nodes, total, err := db.ListAssetNodes(db.AssetNodeFilter{
			Type:    argStr(args, "type"),
			Program: argStr(args, "program"),
			Value:   argStr(args, "value"),
			Limit:   argInt(args, "limit", 500),
			Offset:  argInt(args, "offset", 0),
		})
		if err != nil {
			return mcpErr(err)
		}
		if nodes == nil {
			nodes = []*db.AssetNode{}
		}
		return mcpText(fmt.Sprintf("%d asset(s) (total %d):\n%s", len(nodes), total, mcpJSON(nodes)))

	case "asset_graph":
		prog := argStr(args, "program")
		if prog == "" {
			return mcpErr(fmt.Errorf("program is required (action=asset_graph)"))
		}
		nodes, edges, err := db.ProgramAssetGraph(prog, argInt(args, "limit", 2000))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("%d nodes, %d edges:\n%s", len(nodes), len(edges),
			mcpJSON(map[string]any{"nodes": nodes, "edges": edges})))

	case "neighbors":
		id := argStr(args, "id")
		if id == "" {
			return mcpErr(fmt.Errorf("id is required (action=neighbors)"))
		}
		edges, err := db.AssetNeighbors(id)
		if err != nil {
			return mcpErr(err)
		}
		node, _ := db.GetAssetNode(id)
		return mcpText(fmt.Sprintf("%d edge(s):\n%s", len(edges),
			mcpJSON(map[string]any{"node": node, "edges": edges})))

	case "stats":
		stats, err := db.AssetGraphStats(argStr(args, "program"))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(stats))

	// ── Exploration layer (hunt graph) ───────────────────────────────────────

	case "run_graph":
		id := argStr(args, "id")
		if id == "" {
			return mcpErr(fmt.Errorf("id is required (action=run_graph)"))
		}
		nodes, edges, err := db.RunGraph(id)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("%d nodes, %d edges:\n%s", len(nodes), len(edges),
			mcpJSON(map[string]any{"nodes": huntNodesView(nodes, role == mcpRoleAdmin), "edges": edges})))

	case "add_node":
		runID := argStr(args, "run_id")
		if runID == "" {
			return mcpErr(fmt.Errorf("run_id is required (action=add_node)"))
		}
		node, err := db.AddNode(db.HuntNode{
			RunID:    runID,
			Kind:     argStr(args, "kind"),
			Status:   argStr(args, "status"),
			Title:    argStr(args, "title"),
			Body:     argStr(args, "body"),
			Host:     argStr(args, "host"),
			Class:    argStr(args, "class"),
			Severity: argStr(args, "severity"),
			AssetID:  argStr(args, "asset_id"),
		})
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("node %s (%s, %s):\n%s", node.ID, node.Kind, node.Status, mcpJSON(node)))

	case "add_edge":
		runID := argStr(args, "run_id")
		if runID == "" {
			return mcpErr(fmt.Errorf("run_id is required (action=add_edge)"))
		}
		edge, err := db.AddEdge(runID, argStr(args, "from_id"), argStr(args, "to_id"), argStr(args, "kind"))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("edge %s → %s (%s):\n%s", edge.FromID, edge.ToID, edge.Kind, mcpJSON(edge)))

	case "list_nodes":
		nodes, err := db.ListNodes(db.HuntNodeFilter{
			RunID:  argStr(args, "run_id"),
			Kind:   argStr(args, "kind"),
			Status: argStr(args, "status"),
			Limit:  argInt(args, "limit", 500),
			Offset: argInt(args, "offset", 0),
		})
		if err != nil {
			return mcpErr(err)
		}
		if nodes == nil {
			nodes = []*db.HuntNode{}
		}
		return mcpText(fmt.Sprintf("%d node(s):\n%s", len(nodes), mcpJSON(huntNodesView(nodes, role == mcpRoleAdmin))))

	default:
		return mcpErr(fmt.Errorf("graph: action must be one of add_asset | add_asset_edge | list_assets | asset_graph | neighbors | stats | run_graph | add_node | add_edge | list_nodes"))
	}
}
