package api

import (
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/bbsa"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// saCatalogRows is the bugbounty.sa catalog entry/entries for a handle.
func saCatalogRows(handle string) []db.CatalogProgramRow {
	rows, err := db.CatalogProgramsNamed(handle)
	if err != nil {
		return nil
	}
	var out []db.CatalogProgramRow
	for _, r := range rows {
		if r.Source == bbsa.CatalogSource {
			out = append(out, r)
		}
	}
	return out
}

// errProgramRefRequired names the arguments that identify a program.
var errProgramRefRequired = fmt.Errorf(`a program is named by platform (h1 | bc | ywh | it | sa) + handle, e.g. platform="h1" handle="security", ` +
	`or by program="h1 security"; the handle alone is enough when one platform has it (accounts also takes finding_id); scope_check(host) tells which program a host belongs to`)

// mcpProgramRef resolves the program arguments: platform+handle, or program
// as "h1 <handle>" (the label findings show), or a bare handle, whose platform
// may be left out when only one platform has a program of that name.
func mcpProgramRef(platform, handle, program string) (string, string) {
	platform, handle = mcpProgramNamed(platform, handle, program)
	if platform != "" || handle == "" {
		return platform, handle
	}
	rows, err := db.CatalogProgramsNamed(handle)
	if err != nil {
		return "", handle
	}
	for _, r := range rows {
		switch pl, _ := catalogPlatform(r.Source, r.Handle, r.URL); {
		case pl == "other" || pl == platform:
		case platform != "":
			return "", handle // the name is taken twice: the caller must say which
		default:
			platform = pl
		}
	}
	return platform, handle
}

func mcpProgramNamed(platform, handle, program string) (string, string) {
	platform, handle, program = strings.TrimSpace(platform), strings.TrimSpace(handle), strings.TrimSpace(program)
	if handle != "" || program == "" {
		return platform, handle
	}
	if pl, h := db.ProgramOf(program); pl != "" && pl != "other" && h != "" {
		if platform == "" {
			platform = pl
		}
		return platform, strings.TrimSpace(h)
	}
	return platform, program
}

// mcpProgramInfo returns everything a hunting agent needs about one program:
// scope assets, discovered corpus subdomains, recent findings, Hall-of-Fame
// intel/labels, this operator's test credentials for it (REDACTED — secrets come
// from credentials action=reveal), and the live program policy/rules text. Mirrors the
// program-detail + program-policy endpoints, formatted for an agent.
func mcpProgramInfo(platform, handle string) map[string]any {
	return mcpProgramInfoView(platform, handle, false)
}

// mcpProgramInfoView is mcpProgramInfo; hidePrivate leaves out findings from
// private scans (a member's view).
func mcpProgramInfoView(platform, handle string, hidePrivate bool) map[string]any {
	platform = strings.ToLower(strings.TrimSpace(platform))
	handle = strings.TrimSpace(handle)
	if platform == "" || !validProgramHandle(handle) {
		return mcpErr(errProgramRefRequired)
	}
	out := map[string]any{"platform": platform, "handle": handle}

	// Scope assets (in-scope domains/wildcards).
	assets, webAssets := programScopeAssets(platform, handle)
	if assets == nil {
		assets = []string{}
	}
	out["scope_assets"] = assets
	out["scope_targets"] = len(assets)
	if list, err := db.ListProgramOutOfScopeAssets(platform, handle); err == nil && len(list) > 0 {
		excluded := make([]string, 0, len(list))
		for _, a := range list {
			excluded = append(excluded, a.Asset)
		}
		out["out_of_scope"] = excluded
	}

	// Discovered subdomains from the corpus, under this program's scope roots.
	total := 0
	roots := []map[string]any{}
	sample := []string{}
	for _, root := range programScopeRoots(webAssets) {
		n, err := db.CountSubdomains(root)
		if err != nil || n == 0 {
			continue
		}
		total += n
		roots = append(roots, map[string]any{"domain": root, "count": n})
		if len(sample) < 40 && n <= 5000 {
			if subs, err := db.ListSubdomains(root); err == nil {
				for _, s := range subs {
					if len(sample) >= 40 {
						break
					}
					if s != "" {
						sample = append(sample, s)
					}
				}
			}
		}
	}
	out["discovered_subdomains"] = map[string]any{"total": total, "roots": roots, "sample": sample}

	// Recent findings for this program.
	if list, cnt, err := db.ListFindings(db.FindingFilter{Program: handle, Limit: 10, ExcludePrivate: hidePrivate}); err == nil && cnt > 0 {
		recent := make([]map[string]any, 0, len(list))
		for _, f := range list {
			recent = append(recent, map[string]any{"id": f.ID, "title": f.Title, "severity": f.Severity, "status": f.Status})
		}
		out["findings"] = map[string]any{"count": cnt, "recent": recent}
	} else {
		out["findings"] = map[string]any{"count": 0, "recent": []any{}}
	}

	// Hall-of-Fame intel (labels / notes / evidence), when the program is labeled.
	if intel, _ := db.GetProgramIntel(platform, handle); intel != nil {
		out["intel"] = intel
	}

	// Test credentials for this program — REDACTED (reveal_credential for secrets).
	if rows, err := db.ListProgramCredentials(platform); err == nil {
		creds := []map[string]any{}
		for _, pc := range rows {
			if !strings.EqualFold(pc.ProgramSlug, handle) {
				continue
			}
			creds = append(creds, map[string]any{
				"id": pc.ID, "account_label": pc.AccountLabel, "pool_name": pc.PoolName,
				"status": pc.Status, "has_secret": pc.Login != "" || pc.Secret != "",
			})
		}
		out["credentials"] = creds
	}

	// Live policy/rules text (best-effort; falls back to the platform policy link).
	switch platform {
	case "h1":
		out["policy_url"] = "https://hackerone.com/" + handle + "/policy"
		if sess := firstH1PolicySession(); sess != nil {
			if txt, err := h1GetPolicy(sess, handle); err == nil && strings.TrimSpace(txt) != "" {
				out["policy"] = txt
			}
		}
	case "ywh":
		out["policy_url"] = "https://yeswehack.com/programs/" + handle
		if txt := ywhFirstProgramRules(handle); txt != "" {
			out["policy"] = txt
		}
	case bbsa.Platform:
		// bugbounty.sa program pages are behind the portal login and the
		// platform publishes no policy API, so there is no rules text to
		// fetch. The link is the one the operator recorded on the Notion row —
		// never a constructed one, since the URL carries a numeric program id
		// the handle does not contain.
		for _, r := range saCatalogRows(handle) {
			if r.URL != "" {
				out["policy_url"] = r.URL
			}
			out["company"] = r.Company
		}
		out["policy_note"] = "bugbounty.sa publishes no policy API — read the rules on the program page (sign in to the portal)"
	}

	mcpAudit("program_info", platform+"/"+handle, "")
	return mcpText(mcpJSON(out))
}
