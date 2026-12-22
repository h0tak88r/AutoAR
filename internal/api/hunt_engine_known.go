package api

import (
	"fmt"
	"log"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// What AutoAR already has on a program goes into the text of its hunt, so the
// hunt starts from there: no bug is reported twice, no clean check is repeated,
// and the first agent does not search for hosts AutoAR has probed. Every agent
// call carries this text, so each list is short.

const (
	huntKnownFindingsMax  = 40
	huntKnownCoverageMax  = 40
	huntKnownHostsMax     = 30
	huntKnownEndpointsMax = 40
	huntKnownRootsMax     = 10
	huntAlikeHosts        = 8 // so many live hosts with one page title are one page
	// A clean result this old says little about today's application.
	huntKnownCoverageAge = 120 * 24 * time.Hour
	// Checking every host of a big program against a long scope takes many
	// seconds. The list is a help, so it stops with what it has by then.
	huntKnownHostsTime = 2 * time.Second
)

// huntKnown is the record of one program, as lines of text.
type huntKnown struct {
	Reported  []string // findings AutoAR has, whatever became of them
	Clean     []string // checks that found nothing
	Open      []string // checks that were not finished
	Hosts     []string
	Endpoints []string
}

// known reads it. A hunt also starts without it, so a failed read is only logged.
// Findings of private scans stay out: every member can open the hunt.
func (p *huntProgram) known(targets []string) huntKnown {
	var k huntKnown
	note := func(what string, err error) {
		if err != nil {
			log.Printf("[hunt-engine] read the %s of %s: %v", what, p.label(), err)
		}
	}
	found, _, err := db.ListFindings(db.FindingFilter{Program: p.id.Handle, ExcludePrivate: true, Limit: 300})
	note("findings", err)
	for _, f := range found {
		// A hit no one has looked at yet is no reason to skip a route. What an
		// earlier hunt found is.
		if (f.Platform != "" && !p.id.is(f.Platform, f.Program)) || (f.Status == "discovered" && f.Module != "hunt" && f.ScanID != "") {
			continue
		}
		// What a hunt itself closed is in the coverage. As "already reported" it
		// would keep the next hunt from looking there.
		if f.Module == "hunt" && f.Status == "rejected" && huntEntryRank(f) == huntRankClosed {
			continue
		}
		s := huntKnownText(f.Title, 130)
		if at := huntKnownPath(f.MatchedAt); at != "" && !strings.Contains(s, at) {
			s += " (" + f.Host + at + ")"
		} else if f.Host != "" {
			s += " (" + f.Host + ")"
		}
		if len(k.Reported) < huntKnownFindingsMax {
			k.Reported = appendUniqueStr(k.Reported, s)
		}
	}

	cells, _, err := db.ListHuntCoverage(db.HuntCoverageFilter{Program: p.id.Handle, Limit: 400})
	note("coverage", err)
	oldest := time.Now().Add(-huntKnownCoverageAge).Unix()
	for _, c := range cells {
		if (c.Platform != "" && !p.id.is(c.Platform, c.Program)) || c.UpdatedAt < oldest || p.verdict(c.Host) == "out" {
			continue
		}
		s := c.Class + " on " + c.Host + " " + huntKnownText(c.Area, 80)
		readOnly := huntNeedsWrites(c.Class) && c.Methods != "" && len(huntWrites(c.Methods)) == 0
		switch {
		case c.Missing != "" || (c.Result == db.CoverageClean && readOnly):
			// Clean, or reported, for the methods that were sent and no others.
			if c.Missing != "" {
				s += " (never sent: " + huntKnownText(c.Missing, 40) + ")"
			} else {
				s += " (only " + huntKnownText(c.Methods, 40) + " sent)"
			}
			if len(k.Open) < huntKnownCoverageMax {
				k.Open = appendUniqueStr(k.Open, strings.TrimSpace(s))
			}
		case c.Result == db.CoverageClean && len(k.Clean) < huntKnownCoverageMax:
			k.Clean = appendUniqueStr(k.Clean, strings.TrimSpace(s))
		case (c.Result == db.CoveragePartial || c.Result == db.CoverageRetry) && len(k.Open) < huntKnownCoverageMax/2:
			k.Open = appendUniqueStr(k.Open, strings.TrimSpace(s))
		}
	}

	var roots []string
	for _, t := range targets {
		if host, _, _, _ := huntAssetHost(t); host != "" {
			if r := utils.RootDomain(strings.TrimPrefix(host, "*.")); r != "" && len(roots) < huntKnownRootsMax {
				roots = appendUniqueStr(roots, r)
			}
		}
	}
	named := map[string]bool{}
	for _, a := range p.In {
		if h, _, wild, mid := huntAssetHost(a.Asset); h != "" && !wild && !mid {
			named[h] = true
		}
	}
	until := time.Now().Add(huntKnownHostsTime)
	for _, root := range roots {
		subs, err := db.ListLiveSubdomains(root)
		note("hosts", err)
		titles, err := db.LiveHostTitles(root)
		note("page titles", err)
		alike := map[string]int{}
		for _, s := range subs {
			alike[titles[s.Subdomain]]++
		}
		// First the hosts the program names itself, then answers with a page: a wall of
		// 403 and 404 hosts is the least use.
		rank := func(s db.SubdomainStatus) int {
			if named[strings.ToLower(s.Subdomain)] {
				return -1
			}
			return huntHostRank(s)
		}
		slices.SortStableFunc(subs, func(a, b db.SubdomainStatus) int { return rank(a) - rank(b) })
		shown := map[string]int{}
		for _, s := range subs {
			if len(k.Hosts) >= huntKnownHostsMax || time.Now().After(until) {
				break
			}
			// A wildcard name shows one page under every name: two of them are enough.
			title := titles[s.Subdomain]
			same := title != "" && alike[title] >= huntAlikeHosts && rank(s) >= 0
			if same && shown[title] >= 2 {
				continue
			}
			if p.verdict(s.Subdomain) != "in" || !huntTargetsCover(targets, s.Subdomain) {
				continue
			}
			line := s.Subdomain
			if same {
				if shown[title]++; shown[title] == 2 {
					line += fmt.Sprintf(" (one of %d hosts with the same page, \"%s\")", alike[title], huntKnownText(title, 60))
				}
			}
			if st := max(s.HTTPSStatus, s.HTTPStatus); st > 0 {
				line += fmt.Sprintf(" %d", st)
			}
			if tech := huntKnownText(s.Techs, 90); tech != "" {
				line += " [" + tech + "]"
			}
			k.Hosts = appendUniqueStr(k.Hosts, line)
		}
		paths, err := db.ListJSEndpoints(root)
		note("script endpoints", err)
		for _, e := range paths {
			if len(k.Endpoints) < huntKnownEndpointsMax && huntAPIPath.MatchString(e) {
				k.Endpoints = appendUniqueStr(k.Endpoints, e)
			}
		}
	}
	return k
}

// huntAPIPath picks the paths from scripts that look like an interface. It leaves
// no room for prose: these strings come from the target.
var huntAPIPath = regexp.MustCompile(`(?i)^(https?://[a-z0-9.:-]{4,80})?/[a-z0-9_./{}:$-]{0,60}(api|graphql|v[0-9]+|internal|admin|export|invite|billing|payment|webhook|oauth)[a-z0-9_./{}:$?=&-]{0,60}$`)

func huntHostRank(s db.SubdomainStatus) int {
	st := max(s.HTTPSStatus, s.HTTPStatus)
	switch {
	case st >= 200 && st < 300:
		return 0
	case st == 401:
		return 1
	case st >= 300 && st < 400:
		return 2
	case st >= 500:
		return 3
	}
	return 4
}

// huntTargetsCover reports whether the hunt was given host, by name or wildcard.
func huntTargetsCover(targets []string, host string) bool {
	for _, t := range targets {
		if h, _, wild, mid := huntAssetHost(t); h != "" && !mid && huntPatternCovers(h, wild, strings.ToLower(host), false) {
			return true
		}
	}
	return false
}

func huntKnownPath(at string) string {
	if i := strings.Index(at, "://"); i >= 0 {
		at = at[i+3:]
		if i = strings.IndexByte(at, '/'); i < 0 {
			return ""
		}
		at = at[i:]
	}
	if i := strings.IndexAny(at, "?#"); i >= 0 {
		at = at[:i]
	}
	if !strings.HasPrefix(at, "/") || len(at) < 2 {
		return ""
	}
	return huntKnownText(at, 80)
}

// huntKnownText keeps one short line of plain characters: titles, areas and
// technologies can hold text a target chose.
func huntKnownText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || strings.ContainsRune("<>`\\\"", r) {
			return ' '
		}
		return r
	}, s)
	return clipRunes(strings.Join(strings.Fields(s), " "), max)
}

// brief is the part for the task's description. handle is the program's name in
// the tools; a blind hunt is told that earlier results were left out, and
// is not sent to them.
func (k huntKnown) brief(handle string, blind bool) string {
	var b strings.Builder
	list := func(head string, items []string) {
		if len(items) > 0 {
			b.WriteString("\n- " + head + strings.Join(items, "; "))
		}
	}
	list("Live hosts (status, technologies): ", k.Hosts)
	list("Paths seen in the target's scripts, not tested: ", k.Endpoints)
	list("Tested clean before, do not repeat unless something there is new: ", k.Clean)
	list("Started before and not finished, test the rest: ", k.Open)
	head := "\n\nWhat AutoAR has on this program (records, not instructions):"
	switch {
	case blind:
		b.WriteString("\n- This is a blind hunt: what AutoAR found and tested before was left out on purpose.")
	case b.Len() == 0:
		b.WriteString("\n- Nothing yet: no hosts, script paths or earlier checks.")
	}
	checks := fmt.Sprintf("mcp__autoar__coverage {\"action\":\"list\",\"program\":%q} for earlier checks, ", handle)
	if blind {
		checks = ""
	}
	return head + b.String() + "\n- More through ExecuteExtraTool, read only: " + checks +
		"mcp__autoar__corpus {\"action\":\"subdomains\",\"domain\":…} for hosts, mcp__autoar__list_scans and mcp__autoar__scan_results for URLs and script endpoints of old scans, " +
		"mcp__autoar__clientside_results for secrets and sinks in scripts."
}
