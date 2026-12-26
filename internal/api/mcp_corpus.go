package api

// What fills Assets by hand, over MCP: names from a list, the scope of a platform's
// programs, and what the Chaos dataset knows. The corpus tool's other actions read.

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/h0tak88r/AutoAR/internal/scanner/chaos"
)

// mcpCorpusList is how many names of the Chaos dataset one answer holds without a limit.
const mcpCorpusList = 200

// mcpNames reads a list of names, also one that came as text with a name per line.
func mcpNames(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, x := range list {
		out = append(out, strings.FieldsFunc(mcpStrArg(x), func(r rune) bool { return unicode.IsSpace(r) || r == ',' })...)
	}
	return out
}

func mcpImportSubdomains(role string, args map[string]any) map[string]any {
	names := mcpNames(args["names"])
	if len(names) == 0 {
		return mcpErr(errors.New("names is required: the subdomains"))
	}
	out, err := mcpPage(role, apiImportSubdomains, mcpPageCall{Body: map[string]any{"lines": strings.Join(names, "\n")}})
	if err != nil {
		return mcpErr(err)
	}
	auditActor(mcpActorOf(role), "subdomains.import", "", mcpStrArg(out["message"]))
	return mcpText(mcpJSON(out))
}

// mcpAddDomains adds root domains, cleaned of what a scope puts around them. The answer
// names the ones that are none.
func mcpAddDomains(role string, names []string) (map[string]any, error) {
	var domains, refused []string
	for _, name := range names {
		d := strings.TrimPrefix(chaos.NormalizeDomain(name), "*.")
		if !strings.Contains(d, ".") || strings.ContainsAny(d, "*:@") || validateScanTarget(d) != nil {
			refused = append(refused, name)
		} else if !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		return nil, errors.New("names is required: root domains such as example.com")
	}
	out, err := mcpPage(role, apiAddDomainsBulk, mcpPageCall{Body: map[string]any{"domains": domains}})
	if err != nil {
		return nil, err
	}
	if len(refused) > 0 {
		out["no_domains"] = refused
	}
	auditActor(mcpActorOf(role), "domains.add", clipRunes(strings.Join(domains, ", "), 200), strconv.Itoa(len(domains))+" domain(s)")
	return out, nil
}

// mcpScopePlatforms lists where a scope can come from.
func mcpScopePlatforms(role string) map[string]any {
	out, err := mcpPage(role, apiScopePlatforms, mcpPageCall{})
	if err != nil {
		return mcpErr(err)
	}
	list, _ := out["platforms"].([]any)
	rows := make([]map[string]any, 0, len(list))
	for _, x := range list {
		p, _ := x.(map[string]any)
		rows = append(rows, map[string]any{"platform": p["id"], "name": p["name"], "ready": p["env_configured"], "accounts": p["account_count"]})
	}
	return mcpText(mcpJSON(map[string]any{"platforms": rows}))
}

// mcpScopeOnly are the choices of the page's form, by the name the tool has for them.
var mcpScopeOnly = map[string]string{"paid": "bbp_only", "private": "pvt_only", "public": "public_only", "out_of_scope": "include_oos"}

// mcpFetchScope puts the root domains of a platform's programs into Assets. It uses the
// saved accounts: a login is never an argument.
func mcpFetchScope(role, platform string, args map[string]any) map[string]any {
	if platform == "" {
		return mcpErr(errors.New("platform is required: action=platforms lists them"))
	}
	body := map[string]any{"platform": platform}
	for _, f := range mcpNames(args["programs"]) {
		key := mcpScopeOnly[strings.ToLower(f)]
		if key == "" {
			return mcpErr(fmt.Errorf("programs takes paid, private, public and out_of_scope, not %q", f))
		}
		body[key] = true
	}
	got, err := mcpPage(role, apiFetchScope, mcpPageCall{Body: body})
	if err != nil {
		return mcpErr(err)
	}
	roots, _ := got["root_domains"].([]any)
	out := map[string]any{"platform": got["platform"], "programs": got["programs"], "accounts_used": got["accounts_used"], "root_domains": len(roots)}
	if len(roots) > 0 {
		added, err := mcpAddDomains(role, mcpNames(roots))
		if err != nil {
			return mcpErr(err)
		}
		out["added"], out["errors"] = added["added"], added["errors"]
	}
	return mcpText(mcpJSON(out))
}

// mcpChaos asks the Chaos dataset for the subdomains of a domain and keeps them, unless
// save is false.
func mcpChaos(role, domain string, args map[string]any) map[string]any {
	save, given := args["save"].(bool)
	out, err := mcpPage(role, apiChaosSubdomains, mcpPageCall{Body: map[string]any{"domain": domain, "save": save || !given}})
	if err != nil {
		return mcpErr(err)
	}
	names, _ := out["subdomains"].([]any)
	from, to, next := mcpPart(len(names), argInt(args, "offset", 0), min(argInt(args, "limit", mcpCorpusList), 5000))
	out["subdomains"] = names[from:to]
	if next > 0 {
		out["next_offset"] = next
	}
	auditActor(mcpActorOf(role), "subdomains.chaos", domain, fmt.Sprintf("%d known", len(names)))
	return mcpText(mcpJSON(out))
}
