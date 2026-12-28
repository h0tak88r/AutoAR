package api

// MCP credential + secret access. list_settings/get_setting mask secret-shaped
// values so tokens don't dump into an AI context on every broad call; these
// tools are the explicit, audited counterpart — the same reveal surface the
// Settings UI already offers (apiRevealEnvSecret / apiRevealBBPAccount /
// apiRevealCredential), exposed to the operator's own MCP so a hunting agent
// can actually read the tokens and log into programs with the claimed test
// credentials. Always on (the MCP bearer is admin-authority already); the auth
// JWT secret and the MCP token itself stay un-revealable, and every reveal is
// written to the audit log.

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/apikeys"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// mcpAudit records an MCP-originated activity-log entry (no gin.Context here,
// so the actor is the MCP itself).
func mcpAudit(action, target, detail string) {
	_ = db.InsertAuditEvent(db.AuditEvent{Actor: "mcp", Action: action, Target: target, Detail: detail})
}

// mcpRevealSetting returns one setting's unmasked value, allowlisted exactly
// like the Settings reveal endpoint: persisted keys only, never the JWT secret
// or the MCP token.
func mcpRevealSetting(role, key string) map[string]any {
	key = strings.ToUpper(strings.TrimSpace(key))
	if key == "" {
		return mcpErr(fmt.Errorf("key is required"))
	}
	if role != mcpRoleAdmin && memberClosedSetting(key) {
		return mcpErr(fmt.Errorf("%s is not available to this MCP token (member access)", key))
	}
	if mcpDeniedSettings[strings.ToLower(key)] {
		return mcpErr(fmt.Errorf("%s is not revealable over MCP", key))
	}
	if !revealableEnvKey(key) {
		return mcpErr(fmt.Errorf("%s is unknown or non-revealable (persisted secret keys only)", key))
	}
	value := strings.TrimSpace(os.Getenv(key))
	if subfinderProviderKeySet[key] {
		if list := apikeys.All(key); len(list) > 0 {
			value = strings.Join(list, ",")
		}
	} else if value == "" {
		if v, err := db.GetSetting(key); err == nil {
			value = strings.TrimSpace(v)
		}
	}
	if value == "" {
		return mcpText(key + " is not set")
	}
	mcpAudit("secret.reveal", key, "via MCP") // key NAME only — never the value
	return mcpText(value)
}

// mcpListAccounts lists stored platform accounts with no secrets.
func mcpListAccounts(platform string) map[string]any {
	rows, err := db.ListBBPAccounts(accounts.Canonical(platform))
	if err != nil {
		return mcpErr(err)
	}
	type acct struct {
		ID       int64  `json:"id"`
		Platform string `json:"platform"`
		Label    string `json:"label"`
		Username string `json:"username"`
		Email    string `json:"email"`
		Enabled  bool   `json:"enabled"`
	}
	out := make([]acct, 0, len(rows))
	for _, a := range rows {
		out = append(out, acct{ID: a.ID, Platform: a.Platform, Label: a.Label, Username: a.Username, Email: a.Email, Enabled: a.Enabled})
	}
	return mcpText(mcpJSON(out))
}

// mcpRevealAccount returns one account's full credentials by id.
func mcpRevealAccount(id int64) map[string]any {
	if id <= 0 {
		return mcpErr(fmt.Errorf("id is required"))
	}
	a, err := mcpAccount(id)
	if err != nil {
		return mcpErr(err)
	}
	mcpAudit("account.reveal", a.Platform+"/"+a.Label, "fields: username,email,token,password,totp_secret")
	return mcpText(mcpJSON(map[string]any{
		"id": a.ID, "platform": a.Platform, "label": a.Label,
		"username": a.Username, "email": a.Email, "token": a.Token,
		"password": a.Password, "totp_secret": a.TOTPSecret,
	}))
}

// mcpAccount is a stored account by its id.
func mcpAccount(id int64) (db.BBPAccount, error) {
	rows, err := db.ListBBPAccounts("")
	if err != nil {
		return db.BBPAccount{}, err
	}
	for _, a := range rows {
		if a.ID == id {
			return a, nil
		}
	}
	return db.BBPAccount{}, fmt.Errorf("account %d not found: action=list shows the ids", id)
}

// mcpCheckAccount asks the platform whether it takes an account's login. What a platform
// answers can quote it.
func mcpCheckAccount(id int64) map[string]any {
	a, err := mcpAccount(id)
	if err != nil {
		return mcpErr(err)
	}
	out, err := mcpPage(mcpRoleAdmin, apiCheckBBPAccount, mcpPageCall{ID: strconv.FormatInt(id, 10), Query: url.Values{"force": {"1"}}})
	if err != nil {
		return mcpErr(err)
	}
	detail := mcpStrArg(out["detail"])
	for _, s := range []string{a.Token, a.Password, a.TOTPSecret} {
		if s != "" {
			detail = strings.ReplaceAll(detail, s, "[redacted]")
		}
	}
	out["detail"] = detail
	return mcpText(mcpJSON(out))
}

func mcpSwitchAccount(id int64, on bool) map[string]any {
	a, err := mcpAccount(id)
	if err != nil {
		return mcpErr(err)
	}
	if _, err := mcpPage(mcpRoleAdmin, apiToggleBBPAccount, mcpPageCall{ID: strconv.FormatInt(id, 10), Body: map[string]any{"enabled": on}}); err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(map[string]any{"id": id, "platform": a.Platform, "label": a.Label, "enabled": on}))
}

// mcpAccountShare sets how much of what a platform account earns counts as the operator's.
func mcpAccountShare(id int64, args map[string]any) map[string]any {
	a, err := mcpAccount(id)
	if err != nil {
		return mcpErr(err)
	}
	if _, err := mcpPage(mcpRoleAdmin, apiSetBBPAccountMoneyShare, mcpPageCall{ID: strconv.FormatInt(id, 10), Body: map[string]any{"money_share": args["money_share"]}}); err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(map[string]any{"id": id, "platform": a.Platform, "label": a.Label, "money_share": args["money_share"]}))
}

// mcpWatchCredentials sets whether a program's credentials are claimed by themselves, and
// lists the programs that have a choice.
func mcpWatchCredentials(platform, program string, args map[string]any) map[string]any {
	if program != "" {
		on, given := args["auto_claim"].(bool)
		if _, err := mcpPage(mcpRoleAdmin, apiSetCredentialWatch, mcpPageCall{Body: map[string]any{
			"platform": accounts.Canonical(platform), "program_slug": program, "auto_claim": on || !given}}); err != nil {
			return mcpErr(err)
		}
	}
	watched, err := db.ListCredentialWatches()
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(map[string]any{"programs": append([]db.CredentialWatch{}, watched...)}))
}

// mcpListCredentials lists claimed per-program test credentials, redacted.
func mcpListCredentials(platform, program string) map[string]any {
	rows, err := db.ListProgramCredentials(accounts.Canonical(platform))
	if err != nil {
		return mcpErr(err)
	}
	program = strings.ToLower(strings.TrimSpace(program))
	type credRow struct {
		ID           int64  `json:"id"`
		Platform     string `json:"platform"`
		ProgramSlug  string `json:"program_slug"`
		ProgramTitle string `json:"program_title,omitempty"`
		AccountLabel string `json:"account_label,omitempty"`
		Status       string `json:"status"`
		HasSecret    bool   `json:"has_secret"`
	}
	out := make([]credRow, 0, len(rows))
	for _, pc := range rows {
		if program != "" && !strings.Contains(strings.ToLower(pc.ProgramSlug), program) && !strings.Contains(strings.ToLower(pc.ProgramTitle), program) {
			continue
		}
		out = append(out, credRow{
			ID: pc.ID, Platform: pc.Platform, ProgramSlug: pc.ProgramSlug, ProgramTitle: pc.ProgramTitle,
			AccountLabel: pc.AccountLabel, Status: pc.Status, HasSecret: pc.Login != "" || pc.Secret != "",
		})
	}
	return mcpText(mcpJSON(out))
}

// mcpRevealCredential returns a claimed test credential's login+secret, by row
// id or resolved from a program slug/handle.
func mcpRevealCredential(id int64, platform, program string) map[string]any {
	var row *db.ProgramCredential
	if id > 0 {
		pc, err := db.GetProgramCredential(id)
		if err != nil {
			return mcpErr(err)
		}
		row = pc
	} else {
		program = strings.ToLower(strings.TrimSpace(program))
		if program == "" {
			return mcpErr(fmt.Errorf("give an id or a program"))
		}
		rows, err := db.ListProgramCredentials(accounts.Canonical(platform))
		if err != nil {
			return mcpErr(err)
		}
		// Prefer a row that actually holds a secret, then any slug/title match.
		var fallback *db.ProgramCredential
		for i := range rows {
			pc := rows[i]
			if !strings.Contains(strings.ToLower(pc.ProgramSlug), program) && !strings.Contains(strings.ToLower(pc.ProgramTitle), program) {
				continue
			}
			if pc.Login != "" || pc.Secret != "" {
				row = &rows[i]
				break
			}
			if fallback == nil {
				fallback = &rows[i]
			}
		}
		if row == nil {
			row = fallback
		}
	}
	if row == nil {
		return mcpErr(fmt.Errorf("no claimed credential found for that program"))
	}
	if row.Login == "" && row.Secret == "" {
		return mcpText(fmt.Sprintf("credential row %d (%s/%s) is status %q and holds no secret yet", row.ID, row.Platform, row.ProgramSlug, row.Status))
	}
	mcpAudit("credentials.reveal", row.Platform+"/"+row.ProgramSlug+"/"+row.AccountLabel, "fields: login,secret")
	return mcpText(mcpJSON(map[string]any{
		"id": row.ID, "platform": row.Platform, "program_slug": row.ProgramSlug,
		"program_title": row.ProgramTitle, "account_label": row.AccountLabel, "status": row.Status,
		"login": row.Login, "secret": row.Secret, "raw_json": row.RawJSON,
	}))
}
