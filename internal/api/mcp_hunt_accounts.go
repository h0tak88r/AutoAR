package api

// MCP tool test_accounts: the logins a hunting agent registers (or is handed)
// on a target host — attacker, victim, admin — kept per host so the next
// agent or session signs in with them instead of registering again. See
// internal/db/hunt_accounts.go for how this differs from `credentials`
// (platform-issued program logins) and `found_secrets` (keys the target
// leaked). Passwords are never listed or echoed; reveal is by id and audited.

import (
	"fmt"

	"github.com/h0tak88r/AutoAR/internal/db"
)

type testAccountRow struct {
	ID        int64  `json:"id"`
	Host      string `json:"host"`
	Program   string `json:"program,omitempty"`
	Platform  string `json:"platform,omitempty"`
	Role      string `json:"role"`
	Login     string `json:"login"`
	HasSecret bool   `json:"has_password"`
	LoginURL  string `json:"login_url,omitempty"`
	Note      string `json:"note,omitempty"`
	Agent     string `json:"agent,omitempty"`
	UpdatedAt int64  `json:"updated_at"`

	SignIns []testSignInRow `json:"sign_ins,omitempty"`
}

func redactTestAccount(a *db.TargetTestAccount) testAccountRow {
	return testAccountRow{
		ID: a.ID, Host: a.Host, Program: a.Program, Platform: a.Platform, Role: a.Role, Login: a.Login,
		HasSecret: a.Secret != "" || a.Locked, LoginURL: a.LoginURL, Note: a.Note, Agent: a.Agent, UpdatedAt: a.Updated,
	}
}

func testAccountAuditTarget(a *db.TargetTestAccount) string {
	return a.Host + "/" + a.Role + "/" + a.Login
}

func mcpAddTestAccount(args map[string]any) map[string]any {
	in := db.TargetTestAccount{
		Host: argStr(args, "host"), Program: argStr(args, "program"), Platform: argStr(args, "platform"),
		Role: argStr(args, "role"), Login: argStr(args, "login"), Secret: argStr(args, "secret"),
		LoginURL: argStr(args, "login_url"), Note: argStr(args, "note"), Source: argStr(args, "source"),
		Agent: argStr(args, "agent"), Session: argStr(args, "session"),
	}
	if in.Source == "" {
		in.Source = "mcp"
	}
	if in.Program == "" {
		host := db.HostOf(in.Host)
		if host == "" {
			host = db.HostOf(in.LoginURL)
		}
		if host != "" {
			if hp := resolveHostProgramCached(host); hp.Program != "" {
				in.Program, in.Platform = hp.Program, hp.Platform
			}
		}
	}
	id, created, err := db.SaveTargetTestAccount(in)
	if err != nil {
		return mcpErr(err)
	}
	a, err := db.GetTargetTestAccount(id)
	if err != nil {
		return mcpErr(err)
	}
	verb, action := "stored", "test_account.add"
	if !created {
		verb, action = "updated", "test_account.update"
	}
	mcpAudit(action, testAccountAuditTarget(a), "via MCP") // never the password
	password := "none"
	if a.Secret != "" {
		password = "saved"
	}
	msg := fmt.Sprintf("%s test account #%d: %s on %s (role %s, password %s). Read it back with test_accounts action=reveal id=%d",
		verb, id, a.Login, a.Host, a.Role, password, id)
	if a.Program == "" {
		msg += ". No program matched this host: save it again with program=<handle> to link it"
	} else {
		msg += fmt.Sprintf(" (program %s)", a.Program)
	}
	return mcpText(msg)
}

func mcpListTestAccounts(args map[string]any) map[string]any {
	rows, total, err := db.ListTargetTestAccounts(db.TestAccountFilter{
		Target: argStr(args, "target"), Program: argStr(args, "program"), Role: argStr(args, "role"),
		Limit: argInt(args, "limit", 0), Offset: argInt(args, "offset", 0),
	})
	if err != nil {
		return mcpErr(err)
	}
	signIns, err := testSignInRows(rows)
	if err != nil {
		return mcpErr(err)
	}
	out := make([]testAccountRow, 0, len(rows))
	for _, a := range rows {
		row := redactTestAccount(a)
		row.SignIns = signIns[a.ID]
		out = append(out, row)
	}
	return mcpText(fmt.Sprintf("%d test account(s) (total %d), passwords hidden — reveal one by id:\n%s", len(out), total, mcpJSON(out)))
}

func mcpRevealTestAccount(id int64) map[string]any {
	if id <= 0 {
		return mcpErr(fmt.Errorf("id is required"))
	}
	a, err := db.GetTargetTestAccount(id)
	if err != nil {
		return mcpErr(err)
	}
	if a.Locked {
		return mcpErr(db.ErrTestAccountLocked)
	}
	mcpAudit("test_account.reveal", testAccountAuditTarget(a), "fields: login,secret")
	return mcpText(mcpJSON(a))
}

func mcpDeleteTestAccount(args map[string]any) map[string]any {
	id := int64(argInt(args, "id", 0))
	if id <= 0 {
		return mcpErr(fmt.Errorf("id is required"))
	}
	a, err := db.GetTargetTestAccount(id)
	if err != nil {
		return mcpErr(err)
	}
	if err := mcpSaidTwice(args, fmt.Sprint(id), "deleting a test account"); err != nil {
		return mcpErr(err)
	}
	if err := db.DeleteTargetTestAccount(id); err != nil {
		return mcpErr(err)
	}
	mcpAudit("test_account.delete", testAccountAuditTarget(a), "via MCP")
	return mcpText(fmt.Sprintf("deleted test account #%d (%s on %s)", id, a.Login, a.Host))
}

func mcpForgetSignIn(args map[string]any) map[string]any {
	a, err := db.GetTargetTestAccount(int64(argInt(args, "id", 0)))
	if err != nil {
		return mcpErr(err)
	}
	site := argStr(args, "site")
	if err := forgetSignIn(a, site); err != nil {
		return mcpErr(err)
	}
	mcpAudit("test_account.sign_in.delete", testAccountAuditTarget(a), site)
	return mcpText(fmt.Sprintf("removed the saved sign-in of %s for %s. The account stays, and so does its session on the site", a.Login, site))
}
