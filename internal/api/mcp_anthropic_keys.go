package api

import (
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

var mcpAnthropicKeysTool = mcpTool{Name: "anthropic_keys",
	Description: "Anthropic API keys that the provider pool can use. Members add their own, admin sees all. action=list (id, label, owner, enabled, last_used_at; member sees only theirs) | add (label + key; sealed) | enable | disable (id) | remove (id; member can only remove their own).",
	InputSchema: obj(map[string]any{
		"action": strProp("list | add | enable | disable | remove"),
		"label":  strProp("friendly name (action=add)"),
		"key":    strProp("Anthropic API key starting with sk-ant- (action=add)"),
		"id":     intProp("key id (enable, disable, remove)"),
	}, "action")}

func init() {
	mcpTools = append(mcpTools, mcpAnthropicKeysTool)
	mcpRoleTools["anthropic_keys"] = mcpAnthropicKeysRole
}

func mcpAnthropicKeysRole(role, actor, base string, args map[string]any) map[string]any {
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
		var keys []db.AnthropicKey
		var err error
		if admin {
			keys, err = db.ListAnthropicKeys()
		} else {
			keys, err = db.ListAnthropicKeysOf(user)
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
		out := make([]row, 0, len(keys))
		for _, k := range keys {
			r := row{ID: k.ID, Label: k.Label, Owner: k.Owner, Enabled: k.Enabled}
			if k.LastUsedAt != nil {
				r.LastUsed = k.LastUsedAt.Format("2006-01-02T15:04:05Z")
			}
			out = append(out, r)
		}
		return mcpText(mcpJSON(out))

	case "add":
		label := strings.TrimSpace(argStr(args, "label"))
		key := strings.TrimSpace(argStr(args, "key"))
		if label == "" || key == "" {
			return mcpErr(fmt.Errorf("label and key are required"))
		}
		ks, err := huntengine.Keys()
		if err != nil {
			return mcpErr(fmt.Errorf("Anthropic keys are stored encrypted, and that needs %s with at least 32 characters", huntengine.SecretEnv))
		}
		sealed, err := ks.Seal("anthropic_key:"+user+":"+label, key)
		if err != nil {
			return mcpErr(err)
		}
		id, err := db.InsertAnthropicKey(db.AnthropicKey{Label: label, Key: sealed, Owner: user, Enabled: true})
		if err != nil {
			if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "unique") {
				return mcpErr(fmt.Errorf("you already have a key called %s", label))
			}
			return mcpErr(err)
		}
		brain.ReloadAnthropicPool()
		auditActor(actor, "anthropic_key.add", label, "")
		return mcpText(fmt.Sprintf("key %q added (id %d)", label, id))

	case "enable", "disable":
		id := int64(argInt(args, "id", 0))
		k, err := db.GetAnthropicKey(id)
		if err != nil || k == nil {
			return mcpErr(fmt.Errorf("key not found"))
		}
		if !admin && k.Owner != user {
			return mcpErr(fmt.Errorf("not yours"))
		}
		enabled := action == "enable"
		if err := db.SetAnthropicKeyEnabled(id, enabled); err != nil {
			return mcpErr(err)
		}
		brain.ReloadAnthropicPool()
		return mcpText(fmt.Sprintf("key %q %sd", k.Label, action))

	case "remove":
		id := int64(argInt(args, "id", 0))
		k, err := db.GetAnthropicKey(id)
		if err != nil || k == nil {
			return mcpErr(fmt.Errorf("key not found"))
		}
		if !admin && k.Owner != user {
			return mcpErr(fmt.Errorf("not yours"))
		}
		if err := db.DeleteAnthropicKey(id); err != nil {
			return mcpErr(err)
		}
		brain.ReloadAnthropicPool()
		auditActor(actor, "anthropic_key.remove", k.Label, "")
		return mcpText(fmt.Sprintf("key %q removed", k.Label))
	}
	return mcpErr(fmt.Errorf("anthropic_keys: action must be one of list | add | enable | disable | remove"))
}
