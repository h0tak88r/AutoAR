package api

import (
	"fmt"
	urlpkg "net/url"
	"regexp"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// add_program: put a bug-bounty program into the catalog by hand so findings
// on its hosts stop showing no program.
//
// The catalog is built by syncing HackerOne / Bugcrowd / YesWeHack / Intigriti
// and an aggregator. Anything those APIs do not return — a private invitation,
// a self-hosted VDP, a host a program runs but never listed — resolves to no
// program at all, and the finding sits in the list unattributed. This is the
// way to fix that from the MCP, without the dashboard.

// maxProgramRelink caps how many findings one add_program call re-resolves per
// scope entry. Adding a wildcard over a heavily scanned domain could otherwise
// walk thousands of rows inside a single tool call.
const maxProgramRelink = 2000

// addProgramInput is the parsed tool call.
type addProgramInput struct {
	Handle       string
	Platform     string
	Company      string
	URL          string
	Scope        []string
	OutOfScope   []string
	FindingID    int64
	OffersBounty bool
	Member       bool // is told nothing of the findings of private scans
}

// normalizeScopeEntry reduces a scope line as a program writes it — a URL, a
// host:port, "*.acme.com", mixed case — to the form the catalog keys on.
//
// The leading "*." is KEPT. The catalog treats "acme.com" and "*.acme.com" as
// two different entries: the first covers the apex, the second covers
// subdomains, and neither implies the other (db.catalogMatchKind). Expanding
// one into the other here would invent scope the program never published,
// which is the kind of mistake that gets a report closed as out of scope.
func normalizeScopeEntry(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	wild := scopeEntryWild.MatchString(s)
	// NormalizeCatalogHost rejects anything still carrying a '*'. The catalog has no
	// form for "api-*.acme.com": without the star it would be another domain.
	h := db.NormalizeCatalogHost(scopeEntryWild.ReplaceAllString(s, "$1"))
	if h == "" {
		return ""
	}
	if wild {
		return "*." + h
	}
	return h
}

var scopeEntryWild = regexp.MustCompile(`^([a-z]+://)?(?:\*\.)+`)

// scopeBase is the domain a scope entry concerns, wildcard or not — what to
// look for findings under.
func scopeBase(entry string) string { return strings.TrimPrefix(entry, "*.") }

func mcpAddProgram(in addProgramInput) map[string]any {
	handle := strings.TrimSpace(in.Handle)
	platform := strings.ToLower(strings.TrimSpace(in.Platform))
	// "h1 acme" is the label form the dashboard and list_findings use.
	if strings.Contains(handle, " ") {
		if pl, pr := db.ProgramOf(handle); pl != "other" && pr != "" {
			handle = pr
			if platform == "" {
				platform = pl
			}
		}
	}
	if handle == "" {
		return mcpErr(fmt.Errorf("handle is required (the program's slug, e.g. acme or acme-vdp)"))
	}

	// Scope entries, deduped, in-scope first so a domain listed in both ends
	// up out of scope (the safer reading, and what the resolver does).
	seen := map[string]bool{}
	var domains []db.CatalogDomain
	var inScopeEntries []string
	addEntry := func(raw string, inScope bool) {
		e := normalizeScopeEntry(raw)
		if e == "" || seen[e] {
			return
		}
		seen[e] = true
		domains = append(domains, db.CatalogDomain{Domain: e, InScope: inScope})
		if inScope {
			inScopeEntries = append(inScopeEntries, e)
		}
	}
	for _, s := range in.Scope {
		addEntry(s, true)
	}
	// A finding's own host is the common case: "this finding has no program,
	// the program is X" — so the host it was found on joins the scope.
	if in.FindingID > 0 {
		f, err := db.GetFinding(in.FindingID)
		if err != nil || f == nil {
			return mcpErr(fmt.Errorf("finding %d not found", in.FindingID))
		}
		addEntry(f.Host, true)
	}
	for _, s := range in.OutOfScope {
		addEntry(s, false)
	}

	existing, err := db.CatalogProgramsNamed(handle)
	if err != nil {
		return mcpErr(err)
	}
	// Already in the catalog and nothing new to say about it: report, do not
	// write. "if not already there" is the whole contract of this tool.
	if len(existing) > 0 && len(domains) == 0 && in.Company == "" && in.URL == "" {
		return mcpText(mcpJSON(map[string]any{
			"action":   "exists",
			"handle":   handle,
			"programs": existing,
			"note":     "already in the catalog — pass scope to add hosts to it, or a different handle",
		}))
	}

	// A program that a sync owns is never written to: the next refresh of that
	// platform replaces its source wholesale and the edit would vanish. The
	// hand-added row lives alongside it under its own source.
	source := db.ManualCatalogSourceFor(platform)
	had := false
	for _, e := range existing {
		if e.Source == source {
			had = true
			break
		}
	}

	url := strings.TrimSpace(in.URL)
	if url == "" {
		// Only where the handle really is the URL slug. Bugcrowd and Intigriti
		// are absent from that map on purpose; a guessed link would be wrong,
		// and the platform is carried by the source anyway.
		if tpl := programPageURL[platform]; tpl != "" {
			url = fmt.Sprintf(tpl, urlpkg.PathEscape(handle))
		}
	}
	// Company and URL are deliberately NOT defaulted here: left empty they tell
	// the db layer to keep whatever an earlier call stored, so "add one more
	// host" does not blank the program's name.
	prog := db.CatalogProgram{
		Company:      strings.TrimSpace(in.Company),
		Handle:       handle,
		URL:          url,
		OffersBounty: in.OffersBounty,
	}
	id, added, err := db.AddManualCatalogProgram(platform, prog, domains)
	if err != nil {
		return mcpErr(err)
	}

	// The resolver memoizes host -> program for 30 minutes; without this the
	// program just added stays invisible for that long.
	invalidateHostProgramCache()

	linked, hosts := relinkFindingsForScope(inScopeEntries, in.Member)

	total, _ := db.CatalogDomainsOf(id)
	action := "created"
	if had {
		action = "updated"
	}
	// Echo what is STORED, not what was passed: after a merge they differ,
	// and the company the operator gave last week is the right answer.
	company := prog.Company
	stored, _ := db.CatalogProgramsNamed(handle)
	for _, r := range stored {
		if r.Source == source {
			company, url = r.Company, r.URL
		}
	}
	resolved, _ := catalogPlatform(source, handle, url)
	out := map[string]any{
		"action":          action,
		"program_id":      id,
		"source":          source,
		"platform":        resolved,
		"handle":          handle,
		"company":         company,
		"url":             url,
		"scope_added":     added,
		"scope_total":     len(total),
		"findings_linked": linked,
	}
	if len(hosts) > 0 {
		out["hosts_linked"] = hosts
	}
	if len(existing) > 0 {
		out["also_in_catalog"] = existing
		out["note"] = "the same handle exists under a synced source; this entry is the manual one, which a sync never overwrites"
	}
	// Warn on what the PROGRAM now covers, not on what this call happened to
	// pass: adding only a url or a company to a program that already has scope
	// is not a program that matches nothing.
	if len(total) == 0 {
		out["warning"] = "no in-scope entries — the program is in the catalog but will not match any host until scope is added"
	}
	return mcpText(mcpJSON(out))
}

// relinkFindingsForScope fills in the program of findings that have none and
// sit under one of the scope entries just added. Only findings with no program
// are touched — db.SetFindingProgram will not overwrite one set by hand. For a
// member, a finding of a private scan is linked too but neither counted nor named.
func relinkFindingsForScope(entries []string, member bool) (int, []string) {
	done := map[int64]bool{}
	hosts := map[string]bool{}
	linked := 0
	for _, e := range entries {
		base := scopeBase(e)
		rows, err := db.FindingsMissingProgramUnder(base, maxProgramRelink)
		if err != nil {
			continue
		}
		for _, g := range rows {
			if done[g.ID] {
				continue
			}
			done[g.ID] = true
			hp := resolveHostProgramCached(g.Host)
			if hp.Match == "" || hp.Program == "" {
				continue
			}
			if db.SetFindingProgram(g.ID, hp.Platform, hp.Program, hp.Match) == nil && !(member && db.FindingIsPrivate(g.ID)) {
				linked++
				hosts[g.Host] = true
			}
		}
	}
	out := make([]string, 0, len(hosts))
	for h := range hosts {
		out = append(out, h)
		if len(out) == 20 {
			break
		}
	}
	return linked, out
}
