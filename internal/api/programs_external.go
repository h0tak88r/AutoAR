package api

import (
	"fmt"
	"log"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// External programs: paying programs that no platform here has, mostly of companies that
// run their own. They come from the public list bug-bounties.as93.net, which has a name, a
// link and for some a scope that its readers wrote down. So they are shown, and nothing
// follows them by itself: no scan, no hunt and no scope_check takes their hosts until
// somebody has read the program's page and added it as a program of our own.
const externalPlatform = "ext"

// externalOf names the platforms of the list that no source here reads fully.
var externalOf = map[string]string{"immunefi.com": "Immunefi", "hackenproof.com": "HackenProof", "cantina.xyz": "Cantina"}

// ownSourceHosts are the platforms whose programs come from the platform itself.
var ownSourceHosts = []string{"hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com", "bi.zone", "bugbounty.sa"}

var (
	programNameNoise = regexp.MustCompile(`\b(bug ?bounty|public|private|managed|vdp|programme|program|inc|ltd|llc|gmbh)\b`)
	programNameSigns = regexp.MustCompile(`[^\p{L}\p{N}]+`)
)

// plainProgramName is a name as two lists of programs would both write it.
func plainProgramName(s string) string {
	return programNameSigns.ReplaceAllString(programNameNoise.ReplaceAllString(strings.ToLower(s), " "), "")
}

// plainProgramLink is a link without what does not tell two pages apart.
func plainProgramLink(link string) string {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.") + strings.TrimRight(u.Path, "/")
}

// hostUnder is the domain of the list that a host is, or is under.
func hostUnder(host string, domains []string) string {
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return d
		}
	}
	return ""
}

// fetchExternalPrograms lists the external programs that are not in have, nor in the
// catalog of a platform.
func fetchExternalPrograms(have []ProgramSummary) ([]ProgramSummary, error) {
	list, err := bbcatalog.As93Programs()
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, p := range have {
		names[plainProgramName(p.Name)] = true
	}
	for _, source := range []string{"h1", "bc", "it", "ywh", "bizone", "sa"} {
		rows, err := db.CatalogProgramsOfSource(source)
		if err != nil {
			log.Printf("[PROGRAMS] external programs, the catalog of %s: %v", source, err)
		}
		for _, r := range rows {
			names[plainProgramName(r.Company)], names[plainProgramName(r.Handle)] = true, true
		}
	}
	delete(names, "")
	return externalSummaries(list, names), nil
}

func externalSummaries(list []bbcatalog.As93Program, have map[string]bool) []ProgramSummary {
	var out []ProgramSummary
	seen := map[string]bool{}
	for _, p := range list {
		u, err := url.Parse(strings.TrimSpace(p.URL))
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || !validProgramHandle(p.Slug) || seen[p.Slug] {
			continue
		}
		host := strings.ToLower(u.Hostname())
		// The list gives a platform's programs the company's own link here and there: "managed" tells.
		if p.Managed != nil || hostUnder(host, ownSourceHosts) != "" || have[plainProgramName(p.Company)] || have[plainProgramName(p.Slug)] {
			continue
		}
		seen[p.Slug] = true
		at := "Self-hosted"
		for d, name := range externalOf {
			if hostUnder(host, []string{d}) != "" {
				at = name
			}
		}
		s := ProgramSummary{ID: externalPlatform + ":" + p.Slug, Platform: externalPlatform, Handle: p.Slug, Name: firstNonEmptyStr(strings.TrimSpace(p.Company), p.Slug),
			URL: u.String(), State: "public_mode", SubmissionState: "open", OffersBounties: true, Currency: strings.ToUpper(p.Currency),
			SafeHarbor: p.SafeHarbor == "full" || p.SafeHarbor == "yes", ScopeTargets: len(externalScope(p.Domains)), ExternalPlatform: at}
		if p.MaxPayout > 0 {
			s.Metrics = &db.ProgramMetrics{Platform: externalPlatform, Handle: p.Slug, Source: "as93", Currency: externalCurrency(p.Currency), BountyMin: p.MinPayout, BountyMax: p.MaxPayout}
		}
		out = append(out, s)
	}
	return out
}

func externalCurrency(s string) string {
	return firstNonEmptyStr(strings.ToUpper(strings.TrimSpace(s)), "USD")
}

// withoutAddedExternals leaves out the external programs that are among our own by now.
func withoutAddedExternals(programs, own []ProgramSummary) []ProgramSummary {
	names, links := map[string]bool{}, map[string]bool{}
	for _, p := range own {
		names[plainProgramName(p.Name)], links[plainProgramLink(p.URL)] = true, true
	}
	delete(names, "")
	delete(links, "")
	return slices.DeleteFunc(programs, func(p ProgramSummary) bool {
		return p.Platform == externalPlatform && (names[plainProgramName(p.Name)] || links[plainProgramLink(p.URL)])
	})
}

var (
	externalWildcard = regexp.MustCompile(`(?i)(?:^|[\s(])(\*\.[a-z0-9.-]+\.[a-z]{2,})(?:[\s),]|$)`)
	externalLimits   = regexp.MustCompile(`(?i)\b(except|exclud|without|but|not|other than)`)
)

// externalScope makes assets of what readers wrote: "All subdomains (*.acme.com)" is
// *.acme.com, unless the line limits it. Other sentences stay as they are.
func externalScope(lines []string) []string {
	out := []string{}
	for _, line := range lines {
		if m := externalWildcard.FindAllStringSubmatch(line, -1); len(m) == 1 && ownHost(m[0][1]) && !externalLimits.MatchString(line) {
			line = m[0][1]
		}
		for _, a := range ownScopeLines(line, true) {
			if !slices.Contains(out, a.Asset) {
				out = append(out, a.Asset)
			}
		}
	}
	return out
}

// externalProgram is a program of the list with what the list's site knows of it. Without
// its details, the entry of the list has to do.
func externalProgram(handle string) (bbcatalog.As93Program, bbcatalog.As93Detail, bool) {
	list, err := bbcatalog.As93Programs()
	if err != nil {
		log.Printf("[PROGRAMS] external program %s: %v", handle, err)
	}
	i := slices.IndexFunc(list, func(p bbcatalog.As93Program) bool { return strings.EqualFold(p.Slug, handle) })
	if i < 0 {
		return bbcatalog.As93Program{}, bbcatalog.As93Detail{}, false
	}
	p := list[i]
	d, err := bbcatalog.As93ProgramDetail(p.Slug)
	if err != nil {
		log.Printf("[PROGRAMS] details of the external program %s: %v", handle, err)
		d = bbcatalog.As93Detail{InScope: p.Domains, SafeHarbor: p.SafeHarbor, MinPayout: p.MinPayout, MaxPayout: p.MaxPayout, Currency: p.Currency}
	}
	return p, d, true
}

// programScopeShown is what a program's panel and its MCP answer show: its assets, the web
// ones among them, and what is out of scope. An external program's are only shown there:
// programScopeAssets, which scans read, does not have them.
func programScopeShown(platform, handle string) (all, web, out []string) {
	if platform != externalPlatform {
		all, web = programScopeAssets(platform, handle)
		excluded, _ := db.ListProgramOutOfScopeAssets(platform, handle)
		return all, web, huntAssetNames(excluded)
	}
	_, d, ok := externalProgram(handle)
	if !ok {
		return nil, nil, nil
	}
	all = externalScope(d.InScope)
	for _, a := range all {
		if t := ownAssetType(a); t == "URL" || t == "WILDCARD" {
			web = append(web, a)
		}
	}
	return all, web, d.OutOfScope
}

func externalMetrics(handle string) *db.ProgramMetrics {
	_, d, ok := externalProgram(handle)
	if !ok || d.MaxPayout <= 0 && len(d.Payout) == 0 {
		return nil
	}
	m := &db.ProgramMetrics{Platform: externalPlatform, Handle: handle, Source: "as93", Currency: externalCurrency(d.Currency), BountyMin: d.MinPayout, BountyMax: d.MaxPayout}
	if t := d.Payout; len(t) > 0 {
		m.BountyTable = &db.BountyTable{Low: t["low"], Medium: t["medium"], High: t["high"], Critical: t["critical"]}
	}
	return m
}

// externalPolicy writes the rules of an external program down as a text, the way a hunt
// reads them once the program was added.
func externalPolicy(handle string) programPolicy {
	p, d, ok := externalProgram(handle)
	if !ok {
		return programPolicy{Note: "This program is no longer in the list of external programs."}
	}
	var lines []string
	add := func(name, value string) {
		if value != "" {
			lines = append(lines, name+": "+value)
		}
	}
	if len(d.ExcludedMethods) > 0 {
		methods := make([]string, len(d.ExcludedMethods))
		for i, m := range d.ExcludedMethods {
			methods[i] = strings.ReplaceAll(m, "_", " ")
		}
		add("Not allowed", strings.Join(methods, ", "))
	}
	if d.Paused {
		add("State", "paused, it takes no reports now")
	}
	if d.RequiresAccount {
		add("Account", "testing needs an account of the target")
	}
	switch {
	case d.Disclosure == "false":
		add("Disclosure", "not allowed")
	case d.DisclosureDays > 0:
		add("Disclosure", fmt.Sprintf("after %d days", d.DisclosureDays))
	case d.Disclosure == "true":
		add("Disclosure", "allowed")
	}
	if d.SafeHarbor != "" {
		add("Safe harbour", d.SafeHarbor)
	}
	add("Report to", d.Contact)
	if d.RulesURL != p.URL {
		add("Rules", d.RulesURL)
	}
	if d.Description != "" {
		lines = append([]string{d.Description, ""}, lines...)
	}
	pol := programPolicy{Text: strings.TrimSpace(strings.Join(lines, "\n")), Source: "live", URL: p.URL}
	if at, kept := bbcatalog.As93DetailAt(p.Slug); kept {
		pol.UpdatedAt = at.Unix()
	}
	if pol.Text == "" {
		pol.Note = "The list of external programs has only its link. Read the rules on the program's page."
	}
	return pol
}
