package api

import (
	"fmt"
	"net/url"
	"strings"
	"time"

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
// from credentials action=reveal), and the policy text. Mirrors the
// program-detail + program-policy endpoints, formatted for an agent.
func mcpProgramInfo(platform, handle string) map[string]any {
	return mcpProgramInfoView(platform, handle, false)
}

// mcpProgramInfoView is mcpProgramInfo; hidePrivate leaves out findings from
// private scans (a member's view).
func mcpProgramInfoView(platform, handle string, hidePrivate bool) map[string]any {
	platform = strings.ToLower(strings.TrimSpace(platform))
	handle = strings.TrimSpace(handle)
	if !validProgramRef(platform, handle) {
		return mcpErr(errProgramRefRequired)
	}
	out := map[string]any{"platform": platform, "handle": handle}

	// Scope assets (in-scope domains/wildcards).
	assets, webAssets, excluded := programScopeShown(platform, handle)
	if assets == nil {
		assets = []string{}
	}
	out["scope_assets"] = assets
	out["scope_targets"] = len(assets)
	if len(excluded) > 0 {
		out["out_of_scope"] = excluded
	}
	if platform == externalPlatform {
		out["note"] = "An external program: this is what a public list wrote down of it. scope_check, scans and hunts do not know it. Read its page (policy_url), then add it with program_import."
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

	if platform == bbsa.Platform {
		for _, r := range saCatalogRows(handle) {
			out["company"] = r.Company
		}
	}
	mcpAddPolicy(out, platform, handle, 0)

	mcpAudit("program_info", platform+"/"+handle, "")
	return mcpText(mcpJSON(out))
}

// mcpPolicyPart is how much of a policy one answer carries: clients cut answers of
// more than about 25,000 tokens, and a few policies alone are nearly that long.
const mcpPolicyPart = 40000

// mcpProgramPolicy is programs action=policy: the policy text alone, from offset on.
func mcpProgramPolicy(platform, handle string, offset int) map[string]any {
	platform, handle = strings.ToLower(strings.TrimSpace(platform)), strings.TrimSpace(handle)
	if !validProgramRef(platform, handle) {
		return mcpErr(errProgramRefRequired)
	}
	out := map[string]any{"platform": platform, "handle": handle}
	mcpAddPolicy(out, platform, handle, offset)
	mcpAudit("program_policy", platform+"/"+handle, "")
	return mcpText(mcpJSON(out))
}

// mcpPoliciesMax is how many programs one answer of mcpSearchPolicies names: a common word
// is in thousands of policies.
const mcpPoliciesMax = 200

// mcpSearchPolicies names the programs whose stored policy holds every word of q.
func mcpSearchPolicies(role, q string, offset int) map[string]any {
	out, err := mcpPage(role, apiProgramPolicySearch, mcpPageCall{Query: url.Values{"q": {q}}})
	if err != nil {
		return mcpErr(err)
	}
	keys, _ := out["keys"].([]any)
	from, to, next := mcpPart(len(keys), offset, mcpPoliciesMax)
	out["keys"] = keys[from:to]
	if next > 0 {
		out["next_offset"] = next
	}
	return mcpAnswer(role, out)
}

func mcpAddPolicy(out map[string]any, platform, handle string, offset int) {
	pol := programPolicyOf(platform, handle)
	if pol.URL != "" {
		out["policy_url"] = pol.URL
	}
	if pol.Text == "" {
		out["policy_note"] = pol.Note
		return
	}
	text := []rune(pol.Text)
	from := min(max(offset, 0), len(text))
	to := min(from+mcpPolicyPart, len(text))
	out["policy"] = string(text[from:to])
	out["policy_updated_at"] = time.Unix(pol.UpdatedAt, 0).UTC().Format(time.RFC3339)
	if to < len(text) {
		out["policy_next_offset"] = to
		out["policy_note"] = fmt.Sprintf("characters %d to %d of %d: read on with action=policy offset=%d", from, to, len(text), to)
	}
}
