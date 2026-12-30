package api

import (
	"errors"
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

var mcpScanNodesTool = mcpTool{Name: "scan_nodes",
	Description: "Other servers that run the scans, so that no scan traffic leaves the AutoAR server. While at least one node is on, every scan type runs on the nodes and never on the AutoAR server; hunts are not affected. A node needs SSH with a key and Docker; AutoAR downloads its own image there. Admin only. action=list (state, what it is doing, last error) | add (label + host; ssh_key for the first node, later ones use the key and user of the node added last unless you give others; port default 22, user default root) | enable | disable (id) | check (id; runs in the background, see list) | full_scans (id + count: how many scans over all hosts it runs at once, 1 to 4, new nodes 1; each needs about 0.5 GB of memory and half a processor core all the time) | remove (id).",
	InputSchema: obj(map[string]any{
		"action":  strProp("list | add | enable | disable | check | full_scans | remove"),
		"label":   strProp("name of the node (action=add)"),
		"host":    strProp("IP or host name (action=add)"),
		"port":    intProp("SSH port, default 22 (action=add)"),
		"user":    strProp("SSH user that may use Docker (action=add; default: as described above)"),
		"ssh_key": strProp("SSH private key without a passphrase (action=add; stored encrypted; leave it out to use the key of the node added last)"),
		"id":      intProp("node id (enable, disable, check, full_scans, remove)"),
		"count":   intProp("full scans at once, 1 to 4 (action=full_scans)"),
	}, "action")}

func init() {
	mcpTools = append(mcpTools, mcpScanNodesTool)
	mcpRoleTools["scan_nodes"] = mcpScanNodesRole
}

func mcpScanNodesRole(role, actor, base string, args map[string]any) map[string]any {
	action := strings.TrimSpace(argStr(args, "action"))
	switch action {
	case "list":
		rows, err := scanNodeRows()
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(rows))
	case "add":
		id, err := addScanNode(actor, argStr(args, "label"), argStr(args, "host"), argInt(args, "port", 0), argStr(args, "user"), argStr(args, "ssh_key"))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("node added (id %d). It is being checked and gets AutoAR's image now, which takes some minutes: see action=list.", id))
	case "enable", "disable", "check", "full_scans", "remove":
	default:
		return mcpErr(errors.New("scan_nodes: action must be one of list | add | enable | disable | check | full_scans | remove"))
	}

	id := argInt(args, "id", 0)
	if id == 0 {
		return mcpErr(errors.New("id is required"))
	}
	node, err := db.GetScanNode(int64(id))
	if err != nil {
		return mcpErr(errors.New("node not found"))
	}
	switch action {
	case "check":
		utils.SafeGo("scan-nodes:check", func() { checkScanNode(node) })
		return mcpText(fmt.Sprintf("checking %q: see action=list for the result", node.Label))
	case "full_scans":
		err = setScanNodeFullScans(actor, node, argInt(args, "count", 0))
	case "remove":
		err = removeScanNode(actor, node)
	default:
		err = setScanNodeEnabled(actor, node, action == "enable")
	}
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(fmt.Sprintf("node %q: %s done", node.Label, action))
}
