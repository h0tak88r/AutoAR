package api

// The `graph` MCP tool: the asset map agents build and query: what exists on a
// program (domains, subdomains, IPs, endpoints, services, technologies, params)
// and how it relates (resolves_to, hosts, serves, runs, exposes, child_of,
// linked_to).

import (
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

var mcpGraphTool = mcpTool{
	Name: "graph",
	Description: `A map that agents draw by hand: which assets of a program relate to which. Scans and hunts do not fill it; for the known subdomains, hosts, endpoints and ports use corpus action=search. ` +
		`action=add_asset (upsert an asset node: type + value + program, optional label/meta/source) ` +
		`| add_asset_edge (link two asset nodes: from_id + to_id + type, optional label) ` +
		`| list_assets (filter by type/program/value substring; returns nodes + counts) ` +
		`| asset_graph (full asset graph for a program: nodes + edges) ` +
		`| neighbors (all edges from/to one asset node) ` +
		`| stats (asset counts by type for a program). ` +
		`Asset types: domain, subdomain, ip, port, endpoint, service, tech, param. ` +
		`Asset edge types: resolves_to, hosts, serves, runs, exposes, child_of, linked_to.`,
	InputSchema: obj(map[string]any{
		"action":  strProp("add_asset | add_asset_edge | list_assets | asset_graph | neighbors | stats"),
		"type":    strProp("asset node type or asset edge type (add_asset, add_asset_edge, list_assets)"),
		"value":   strProp("asset value: hostname, IP, URL path, tech name… (add_asset, list_assets substring)"),
		"label":   strProp("human label (add_asset, add_asset_edge)"),
		"program": strProp("program handle (add_asset, list_assets, asset_graph, stats)"),
		"meta":    strProp("JSON metadata blob (add_asset)"),
		"source":  strProp("who/what discovered this (add_asset)"),
		"from_id": strProp("source node id (add_asset_edge)"),
		"to_id":   strProp("target node id (add_asset_edge)"),
		"id":      strProp("node id (neighbors)"),
		"limit":   intProp("max rows (list_assets, asset_graph; default 500 and 2000)"),
		"offset":  intProp("pagination offset"),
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

	default:
		return mcpErr(fmt.Errorf("graph: action must be one of add_asset | add_asset_edge | list_assets | asset_graph | neighbors | stats"))
	}
}
