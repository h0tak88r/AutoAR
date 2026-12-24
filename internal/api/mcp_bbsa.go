package api

// MCP tools for bugbounty.sa and for hand-entered credentials.
//
// sa_refresh_programs re-imports the operator's Notion program database, which
// is the only source bugbounty.sa has. set_credential stores a credential the
// operator was given rather than one a platform API handed out — the row it
// writes is the same program_credentials row the claim sweep writes, so
// list_credentials and reveal_credential see it immediately.

import (
	"context"
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bbsa"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// mcpRefreshBBSA re-imports bugbounty.sa programs from Notion.
func mcpRefreshBBSA() map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), bbsaRefreshTimeout)
	defer cancel()
	res, err := refreshBBSAPrograms(ctx)
	if err != nil {
		return mcpErr(err)
	}
	mcpAudit("programs.sa.refresh", bbsa.PlatformName, "")
	out := bbsaRefreshPayload(res)
	// Name the programs, so the agent that just refreshed can hunt one without
	// a second call.
	if rows, e := db.CatalogProgramsOfSource(bbsa.CatalogSource); e == nil {
		list := make([]map[string]any, 0, len(rows))
		for _, r := range rows {
			list = append(list, map[string]any{
				"handle": r.Handle, "company": r.Company, "url": r.URL, "scope_hosts": r.Domains,
			})
		}
		out["program_list"] = list
	}
	return mcpText(mcpJSON(out))
}

// mcpSetCredential stores a hand-entered program credential.
func mcpSetCredential(in manualCredentialInput) map[string]any {
	id, label, err := upsertManualCredential(in)
	if err != nil {
		return mcpErr(err)
	}
	platform := accounts.Canonical(in.Platform)
	slug := strings.TrimSpace(in.ProgramSlug)
	mcpAudit("credentials.manual.set", platform+"/"+slug+"/"+label, "fields: login,secret")
	out := map[string]any{
		"stored":        true,
		"id":            id,
		"platform":      platform,
		"program_slug":  slug,
		"account_label": label,
		"note":          "reveal it with credentials action=reveal and this id; the value is never echoed here",
	}
	// Tell the operator when the credential names a program the catalog does
	// not know, because then a finding on its hosts will still show no
	// program — that is add_program's job, not this tool's.
	if rows, e := db.CatalogProgramsNamed(slug); e == nil && len(rows) == 0 {
		out["warning"] = fmt.Sprintf("no program %q is in the catalog — the credential is stored, but findings on its hosts stay unattributed until the program is added (programs action=add, or programs action=refresh_sa for a %s program)", slug, bbsa.PlatformName)
	}
	return mcpText(mcpJSON(out))
}
