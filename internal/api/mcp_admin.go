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
// runtime metrics and the MCP member tokens themselves. Admin-only: it is NOT
// in mcpMemberTools, so a member token can neither list nor call it. It never
// touches money, dashboard auth or the stored API keys (those stay on the
// settings tool, also admin-only).
var mcpAdminTool = mcpTool{Name: "admin",
	Description: "Platform admin ops (admin token only). action=backup_status | backup_list | backup_run (dump to R2 now) | backup_restore (key — overwrites the DB from a backup) | digest_preview | digest_send (push the bounty digest to the Reports channel on Discord now) | ai_providers (configured AI providers) | ai_active (the active provider/model) | system_metrics (runtime: goroutines, memory, uptime) | tokens_status (MCP token state) | tokens_list (MCP member tokens, no secrets) | tokens_create (label — issues a member token, shown once) | tokens_revoke (id) | tokens_rotate (mint a NEW admin MCP token, shown once).",
	InputSchema: obj(map[string]any{
		"action": strProp("backup_status | backup_list | backup_run | backup_restore | digest_preview | digest_send | ai_providers | ai_active | system_metrics | tokens_status | tokens_list | tokens_create | tokens_revoke | tokens_rotate"),
		"key":    strProp("backup key to restore (action=backup_restore)"),
		"label":  strProp("who/what uses the token (action=tokens_create)"),
		"id":     strProp("member token id (action=tokens_revoke)"),
		"all":    boolProp("list backups for every database, not just this one (action=backup_list)"),
	}, "action")}

func init() { mcpTools = append(mcpTools, mcpAdminTool) }

var mcpBootTime = time.Now()

func mcpAdmin(action string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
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
		return mcpText(buildBountyDigest(false))
	case "digest_send":
		msg := buildBountyDigest(false)
		utils.SendDiscordText("reports", msg)
		_ = db.SetSetting(digestLastSentKey, fmt.Sprintf("%d", time.Now().UTC().Unix()))
		mcpAudit("digest_send", "", "")
		return mcpText("digest sent to the Reports channel on Discord")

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
