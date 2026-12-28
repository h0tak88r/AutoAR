package api

import (
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

var mcpScanNodesTool = mcpTool{Name: "scan_nodes",
	Description: "Remote VPSes that run nuclei and heavy scans, so the main server stays clean. Admin only. action=list (all nodes with health status) | add (label + host + ssh_key; port default 22, user default root) | enable | disable (id) | check (id; runs async health check) | remove (id).",
	InputSchema: obj(map[string]any{
		"action":  strProp("list | add | enable | disable | check | remove"),
		"label":   strProp("friendly name (action=add)"),
		"host":    strProp("IP or hostname (action=add)"),
		"port":    intProp("SSH port, default 22 (action=add)"),
		"user":    strProp("SSH user, default root (action=add)"),
		"ssh_key": strProp("SSH private key (action=add; sealed)"),
		"id":      intProp("node id (enable, disable, check, remove)"),
	}, "action")}

func init() {
	mcpTools = append(mcpTools, mcpScanNodesTool)
	mcpRoleTools["scan_nodes"] = mcpScanNodesRole
}

func mcpScanNodesRole(role, actor, base string, args map[string]any) map[string]any {
	action := strings.TrimSpace(argStr(args, "action"))

	switch action {
	case "list":
		nodes, err := db.ListScanNodes()
		if err != nil {
			return mcpErr(err)
		}
		type row struct {
			ID             int64  `json:"id"`
			Label          string `json:"label"`
			Host           string `json:"host"`
			Port           int    `json:"port"`
			User           string `json:"user"`
			Enabled        bool   `json:"enabled"`
			Healthy        bool   `json:"healthy"`
			NucleiVersion  string `json:"nuclei_version,omitempty"`
			LastCheckAt    string `json:"last_check_at,omitempty"`
			LastCheckError string `json:"last_check_error,omitempty"`
		}
		out := make([]row, 0, len(nodes))
		for _, n := range nodes {
			r := row{ID: n.ID, Label: n.Label, Host: n.Host, Port: n.Port, User: n.User,
				Enabled: n.Enabled, Healthy: n.Healthy, NucleiVersion: n.NucleiVersion,
				LastCheckError: n.LastCheckError}
			if n.LastCheckAt != nil {
				r.LastCheckAt = n.LastCheckAt.Format("2006-01-02T15:04:05Z")
			}
			out = append(out, r)
		}
		return mcpText(mcpJSON(out))

	case "add":
		label := strings.TrimSpace(argStr(args, "label"))
		host := strings.TrimSpace(argStr(args, "host"))
		sshKey := strings.TrimSpace(argStr(args, "ssh_key"))
		if label == "" || host == "" || sshKey == "" {
			return mcpErr(fmt.Errorf("label, host and ssh_key are required"))
		}
		port := argInt(args, "port", 22)
		user := strings.TrimSpace(argStr(args, "user"))
		if user == "" {
			user = "root"
		}
		ks, err := huntengine.Keys()
		if err != nil {
			return mcpErr(fmt.Errorf("SSH keys are stored encrypted, and that needs %s with at least 32 characters", huntengine.SecretEnv))
		}
		sealed, err := ks.Seal("scan_node:"+label, sshKey)
		if err != nil {
			return mcpErr(err)
		}
		id, err := db.InsertScanNode(db.ScanNode{Label: label, Host: host, Port: port, User: user, SSHKey: sealed, Enabled: true})
		if err != nil {
			if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "unique") {
				return mcpErr(fmt.Errorf("a node called %q already exists", label))
			}
			return mcpErr(err)
		}
		auditActor(actor, "scan_node.add", label, "")
		return mcpText(fmt.Sprintf("node %q added (id %d). Run action=check to verify connectivity.", label, id))

	case "enable", "disable":
		id := int64(argInt(args, "id", 0))
		if id == 0 {
			return mcpErr(fmt.Errorf("id is required"))
		}
		n, err := db.GetScanNode(id)
		if err != nil || n == nil {
			return mcpErr(fmt.Errorf("node not found"))
		}
		enabled := action == "enable"
		if err := db.SetScanNodeEnabled(id, enabled); err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("node %q %sd", n.Label, action))

	case "check":
		id := int64(argInt(args, "id", 0))
		if id == 0 {
			return mcpErr(fmt.Errorf("id is required"))
		}
		n, err := db.GetScanNode(id)
		if err != nil || n == nil {
			return mcpErr(fmt.Errorf("node not found"))
		}
		go checkScanNodeHealth(n)
		return mcpText(fmt.Sprintf("health check started for %q. Use action=list to see the result.", n.Label))

	case "remove":
		id := int64(argInt(args, "id", 0))
		if id == 0 {
			return mcpErr(fmt.Errorf("id is required"))
		}
		n, err := db.GetScanNode(id)
		if err != nil || n == nil {
			return mcpErr(fmt.Errorf("node not found"))
		}
		if err := db.DeleteScanNode(id); err != nil {
			return mcpErr(err)
		}
		auditActor(actor, "scan_node.remove", n.Label, "")
		return mcpText(fmt.Sprintf("node %q removed", n.Label))
	}
	return mcpErr(fmt.Errorf("scan_nodes: action must be one of list | add | enable | disable | check | remove"))
}
