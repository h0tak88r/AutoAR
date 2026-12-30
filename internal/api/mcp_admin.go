package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/dbbackup"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// The `admin` MCP umbrella: platform operations an admin runs to control the
// whole ASM instance — database backups, the bounty digest, AI providers,
// runtime metrics and the MCP member tokens themselves. A member token gets the
// actions that belong to pages members have (mcpMemberClosed). It never touches
// money, dashboard auth or the stored API keys (those stay on the settings tool);
// of keys, proxies and the mailbox it only says whether they work (mcp_admin_checks.go).
var mcpAdminTool = mcpTool{Name: "admin",
	Description: "Platform admin ops. backup_*, keys_*, pd_keys_check, activity_log and tokens_* need an admin token. action=backup_status | backup_list | backup_run (dump to R2 now) | backup_restore (key, confirm=RESTORE — overwrites the whole DB from a backup; only when the operator asked for it) | digest_preview | digest_send (push the bounty digest to the Reports channel on Discord now) | ai_providers (configured AI providers) | ai_active (the active provider/model) | ai_usage (tokens and cost: today, 7 and 30 days, by feature and model) | ai_quota (what is left for each key of a provider) | ai_test (does the provider answer) | ai_models (what a provider offers) | ai_free (the free models and which is in use) | health (database, disk, memory, warnings) | activity_log (who did what, newest first; actor and event narrow it) | keys_status (what is known about the keys of the subdomain sources) | keys_check (try them now, all or those of sources; up to 90 s) | pd_keys_check (the ProjectDiscovery keys) | signup_mail (is a Gmail mailbox for sign-ups connected, and does it work) | proxy_list | proxy_test (id) | proxy_add (url, label, region) | proxy_edit (id, and what changes) | proxy_delete (id, and the same once more in confirm; the login in a proxy's url is never shown) | system_metrics (runtime: goroutines, memory, uptime) | tokens_status (MCP token state) | tokens_list (MCP member tokens, no secrets) | tokens_create (label — issues a member token, shown once) | tokens_revoke (id) | tokens_rotate (mint a NEW admin MCP token, shown once).",
	InputSchema: obj(map[string]any{
		"action":   strProp("backup_status | backup_list | backup_run | backup_restore | digest_preview | digest_send | ai_providers | ai_active | ai_usage | ai_quota | ai_test | ai_models | ai_free | health | activity_log | keys_status | keys_check | pd_keys_check | signup_mail | proxy_list | proxy_test | proxy_add | proxy_edit | proxy_delete | system_metrics | tokens_status | tokens_list | tokens_create | tokens_revoke | tokens_rotate"),
		"key":      strProp("backup key to restore (action=backup_restore)"),
		"confirm":  strProp("RESTORE, for action=backup_restore: it replaces the whole database; the proxy's id once more for action=proxy_delete"),
		"label":    strProp("who/what uses the token (action=tokens_create) or the proxy's name (action=proxy_add, proxy_edit)"),
		"id":       strProp("member token id (action=tokens_revoke) or proxy id (action=proxy_test, proxy_edit, proxy_delete)"),
		"url":      strProp("the proxy's address, such as http://proxy.example.com:8080 (action=proxy_add, proxy_edit)"),
		"region":   strProp("two letters of the country the proxy is in (action=proxy_add, proxy_edit)"),
		"enabled":  boolProp("scans use it, default true (action=proxy_add, proxy_edit)"),
		"all":      boolProp("list backups for every database, not just this one (action=backup_list)"),
		"provider": strProp("AI provider id, as in ai_providers; empty: the active one (action=ai_quota, ai_test, ai_models)"),
		"refresh":  boolProp("ask the provider again instead of the last minute's answer (action=ai_quota)"),
		"tz":       strProp("time zone of the days, such as Europe/Berlin (action=ai_usage)"),
		"sources":  strArrProp("source names as in keys_status, e.g. securitytrails (action=keys_check)"),
		"actor":    strProp("only this user's entries (action=activity_log)"),
		"event":    strProp("only this kind of entry, e.g. scan.launch (action=activity_log)"),
		"limit":    intProp("entries, default 50, at most 1000 (action=activity_log)"),
	}, "action")}

func init() { mcpTools = append(mcpTools, mcpAdminTool) }

var mcpBootTime = time.Now()

func mcpAdmin(role, action string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	if answer, ok := mcpAdminCheck(action, args); ok {
		return answer
	}
	switch action {
	// ── backups ───────────────────────────────────────────────────────────
	case "backup_status":
		cfg := dbbackup.LoadConfig()
		out := map[string]any{"enabled": cfg.Enabled, "bucket": cfg.Bucket, "keep": cfg.Keep,
			"interval_hours": int(cfg.Interval.Hours()), "auto_restore": cfg.AutoRestore}
		if svc, err := dbbackup.NewService(cfg.Bucket); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if latest, lerr := svc.Latest(ctx); lerr == nil {
				out["latest"] = latest
			}
		}
		return mcpText(mcpJSON(out))
	case "backup_list":
		cfg := dbbackup.LoadConfig()
		svc, err := dbbackup.NewService(cfg.Bucket)
		if err != nil {
			return mcpErr(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		all, _ := args["all"].(bool)
		rows, err := svc.List(ctx, all)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(rows))
	case "backup_run":
		cfg := dbbackup.LoadConfig()
		svc, err := dbbackup.NewService(cfg.Bucket)
		if err != nil {
			return mcpErr(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		man, err := svc.BackupNow(ctx)
		if err != nil {
			return mcpErr(err)
		}
		mcpAudit("backup_run", man.Key, "")
		return mcpText(mcpJSON(man))
	case "backup_restore":
		key := getStr("key")
		if key == "" {
			return mcpErr(fmt.Errorf("key is required (admin backup_restore): a backup key from backup_list"))
		}
		if getStr("confirm") != restoreConfirmPhrase {
			return mcpErr(fmt.Errorf("restoring replaces the whole database; send confirm=%q when the operator asked for it", restoreConfirmPhrase))
		}
		cfg := dbbackup.LoadConfig()
		svc, err := dbbackup.NewService(cfg.Bucket)
		if err != nil {
			return mcpErr(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if err := svc.Restore(ctx, key); err != nil {
			return mcpErr(err)
		}
		mcpAudit("backup_restore", key, "DB overwritten from backup")
		return mcpText("database restored from backup: " + key)

	// ── bounty digest ─────────────────────────────────────────────────────
	case "digest_preview":
		return mcpText(buildBountyDigest(role != mcpRoleAdmin))
	case "digest_send":
		msg := buildBountyDigest(false)
		utils.SendDiscordText("reports_digests", msg)
		_ = db.SetSetting(digestLastSentKey, fmt.Sprintf("%d", time.Now().UTC().Unix()))
		mcpAudit("digest_send", "", "")
		return mcpText("digest sent to the channel for digests on Discord")

	// ── AI ────────────────────────────────────────────────────────────────
	case "ai_providers":
		return mcpText(mcpJSON(brain.Providers()))
	case "ai_active":
		return mcpText(mcpJSON(brain.Active()))

	// ── runtime ─────────────────────────────────────────────────────────────
	case "system_metrics":
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return mcpText(mcpJSON(map[string]any{
			"goroutines":     runtime.NumGoroutine(),
			"heap_alloc_mb":  m.Alloc / (1 << 20),
			"sys_mb":         m.Sys / (1 << 20),
			"num_gc":         m.NumGC,
			"cpus":           runtime.NumCPU(),
			"uptime_seconds": int64(time.Since(mcpBootTime).Seconds()),
			"go_version":     runtime.Version(),
		}))

	// ── MCP tokens ──────────────────────────────────────────────────────────
	case "tokens_status":
		tok, _ := db.GetSetting(mcpTokenKey)
		return mcpText(mcpJSON(map[string]any{
			"admin_token_set":  tok != "",
			"member_tokens":    len(loadMCPMemberTokens()),
			"advertised_tools": len(mcpTools),
			"member_tools":     len(mcpToolsFor(mcpRoleMember)),
		}))
	case "tokens_list":
		list := loadMCPMemberTokens()
		out := make([]map[string]any, 0, len(list))
		for _, m := range list {
			out = append(out, map[string]any{"id": m.ID, "label": m.Label,
				"created": m.Created, "created_by": m.CreatedBy, "last_used": m.LastUsed})
		}
		return mcpText(mcpJSON(out))
	case "tokens_create":
		label := strings.Join(strings.Fields(getStr("label")), " ")
		if label == "" {
			return mcpErr(fmt.Errorf("label is required (admin tokens_create): who or what uses this token"))
		}
		if r := []rune(label); len(r) > mcpMemberLabelMax {
			label = string(r[:mcpMemberLabelMax])
		}
		raw := make([]byte, 24)
		idRaw := make([]byte, 6)
		if _, err := rand.Read(raw); err != nil {
			return mcpErr(err)
		}
		if _, err := rand.Read(idRaw); err != nil {
			return mcpErr(err)
		}
		tok := mcpMemberTokenPrefix + hex.EncodeToString(raw)
		rec := mcpMemberToken{ID: hex.EncodeToString(idRaw), Label: label, Hash: mcpHashToken(tok),
			Created: time.Now().UTC().Unix(), CreatedBy: "mcp-admin"}
		mcpMemberMu.Lock()
		list := loadMCPMemberTokens()
		if len(list) >= mcpMemberTokenMax {
			mcpMemberMu.Unlock()
			return mcpErr(fmt.Errorf("at most %d member tokens; revoke one first", mcpMemberTokenMax))
		}
		list = append(list, rec)
		err := saveMCPMemberTokens(list)
		mcpMemberMu.Unlock()
		if err != nil {
			return mcpErr(err)
		}
		mcpAudit("member_token_create", rec.ID, label)
		return mcpText(mcpJSON(map[string]any{"id": rec.ID, "label": label, "token": tok,
			"note": "shown once. Member tokens cannot reach settings, secrets, credentials, accounts, money or admin."}))
	case "tokens_revoke":
		id := getStr("id")
		if id == "" {
			return mcpErr(fmt.Errorf("id is required (admin tokens_revoke)"))
		}
		mcpMemberMu.Lock()
		list := loadMCPMemberTokens()
		kept := list[:0]
		found := false
		for i := range list {
			if list[i].ID == id && !found {
				found = true
				continue
			}
			kept = append(kept, list[i])
		}
		var err error
		if found {
			err = saveMCPMemberTokens(kept)
		}
		mcpMemberMu.Unlock()
		if !found {
			return mcpErr(fmt.Errorf("no such member token: %s", id))
		}
		if err != nil {
			return mcpErr(err)
		}
		mcpAudit("member_token_revoke", id, "")
		return mcpText("member token revoked: " + id)
	case "tokens_rotate":
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			return mcpErr(err)
		}
		tok := "mcp_" + hex.EncodeToString(raw)
		if err := db.SetSetting(mcpTokenKey, tok); err != nil {
			return mcpErr(err)
		}
		mcpAudit("admin_token_rotate", "", "")
		return mcpText(mcpJSON(map[string]any{"token": tok,
			"note": "the NEW admin MCP token, shown once. Update your client's Authorization: Bearer header."}))
	}
	return mcpErr(fmt.Errorf("admin: unknown action %q", action))
}
