package api

import (
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

var mcpClaudePlansTool = mcpTool{Name: "claude_plans",
	Description: "Claude subscription accounts whose plan hunts can use. Members add their own, admin sees all. action=list (id, label, owner, enabled, last_used_at; member sees only theirs) | add (label + token from `claude setup-token`; sealed) | enable | disable (id) | remove (id; member can only remove their own).",
	InputSchema: obj(map[string]any{
		"action": strProp("list | add | enable | disable | remove"),
		"label":  strProp("friendly name (action=add)"),
		"token":  strProp("the token from `claude setup-token` (action=add)"),
		"id":     intProp("plan id (enable, disable, remove)"),
	}, "action")}

func init() {
	mcpTools = append(mcpTools, mcpClaudePlansTool)
	mcpRoleTools["claude_plans"] = mcpClaudePlansRole
}

func mcpClaudePlansRole(role, actor, base string, args map[string]any) map[string]any {
	action := strings.TrimSpace(argStr(args, "action"))
	user := actor
	if strings.HasPrefix(actor, "mcp-member:") {
		user = strings.TrimPrefix(actor, "mcp-member:")
	}
	admin := role == mcpRoleAdmin
	if admin && user == "mcp-admin" {
		user = "admin"
	}

	switch action {
	case "list":
		var plans []db.ClaudePlan
		var err error
		if admin {
			plans, err = db.ListClaudePlans()
		} else {
			plans, err = db.ListClaudePlansOf(user)
		}
		if err != nil {
			return mcpErr(err)
		}
		type row struct {
			ID       int64  `json:"id"`
			Label    string `json:"label"`
			Owner    string `json:"owner"`
			Enabled  bool   `json:"enabled"`
			LastUsed string `json:"last_used_at,omitempty"`
		}
		out := make([]row, 0, len(plans))
		for _, p := range plans {
			r := row{ID: p.ID, Label: p.Label, Owner: p.Owner, Enabled: p.Enabled}
			if p.LastUsedAt != nil {
				r.LastUsed = p.LastUsedAt.Format("2006-01-02T15:04:05Z")
			}
			out = append(out, r)
		}
		return mcpText(mcpJSON(out))

	case "add":
		label := strings.TrimSpace(argStr(args, "label"))
		token := strings.TrimSpace(argStr(args, "token"))
		if label == "" || token == "" {
			return mcpErr(fmt.Errorf("label and token are required"))
		}
		keys, err := huntengine.Keys()
		if err != nil {
			return mcpErr(fmt.Errorf("Claude plan tokens are stored encrypted, and that needs %s with at least 32 characters", huntengine.SecretEnv))
		}
		sealed, err := keys.Seal("claude_plan:"+user+":"+label, token)
		if err != nil {
			return mcpErr(err)
		}
		id, err := db.InsertClaudePlan(db.ClaudePlan{Label: label, Token: sealed, Owner: user, Enabled: true})
		if err != nil {
			if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "unique") {
				return mcpErr(fmt.Errorf("you already have a plan called %s", label))
			}
			return mcpErr(err)
		}
		brain.ReloadClaudePlanPool()
		auditActor(actor, "claude_plan.add", label, "")
		return mcpText(fmt.Sprintf("plan %q added (id %d)", label, id))

	case "enable", "disable":
		id := int64(argInt(args, "id", 0))
		p, err := db.GetClaudePlan(id)
		if err != nil || p == nil {
			return mcpErr(fmt.Errorf("plan not found"))
		}
		if !admin && p.Owner != user {
			return mcpErr(fmt.Errorf("not yours"))
		}
		enabled := action == "enable"
		if err := db.SetClaudePlanEnabled(id, enabled); err != nil {
			return mcpErr(err)
		}
		brain.ReloadClaudePlanPool()
		return mcpText(fmt.Sprintf("plan %q %sd", p.Label, action))

	case "remove":
		id := int64(argInt(args, "id", 0))
		p, err := db.GetClaudePlan(id)
		if err != nil || p == nil {
			return mcpErr(fmt.Errorf("plan not found"))
		}
		if !admin && p.Owner != user {
			return mcpErr(fmt.Errorf("not yours"))
		}
		if err := db.DeleteClaudePlan(id); err != nil {
			return mcpErr(err)
		}
		brain.ReloadClaudePlanPool()
		auditActor(actor, "claude_plan.remove", p.Label, "")
		return mcpText(fmt.Sprintf("plan %q removed", p.Label))
	}
	return mcpErr(fmt.Errorf("claude_plans: action must be one of list | add | enable | disable | remove"))
}
