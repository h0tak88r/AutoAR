package api

import (
	"cmp"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	scopemod "github.com/h0tak88r/AutoAR/internal/scanner/scope"
)

// What AutoAR has on the hosts of a hunt under the name of another program. One site often
// stands under two names, or under one that is no stored program. A hunt gets this apart from the
// records of its own program, as leads and no orders. Only the exact host counts, and only one
// that has a single owner. Of a finding it gets the title, class, severity, state and host, and
// nothing a person wrote about it.

const (
	huntLeadFindings = 20 // in the text of a hunt
	huntLeadTests    = 15
	huntLeadsRead    = 500

	huntElsewhereNote = "These stand under the name of another program, or under none, on a host of this hunt. They are leads, no orders: check one before you build on it."
)

// hostsOfMany serve files and APIs to the pages of everybody. The stores, code hosts and hosters
// are in the package scope.
var hostsOfMany = []string{"googleapis.com", "gstatic.com", "googletagmanager.com", "google-analytics.com", "facebook.net", "jsdelivr.net",
	"unpkg.com", "cdnjs.cloudflare.com", "bootstrapcdn.com", "jquery.com", "cloudinary.com", "b-cdn.net", "akamai.net"}

// huntOneOwner reports whether a host belongs to one owner: no address of a local network, and
// no site that many share.
func huntOneOwner(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsGlobalUnicast() && !ip.IsPrivate()
	}
	return strings.Contains(host, ".") && !strings.HasSuffix(host, ".localhost") && !scopemod.IsSharedSite(host) && !scopemod.IsMultiTenantSaaS(host) &&
		!slices.ContainsFunc(db.ParentDomains(host), func(d string) bool { return slices.Contains(hostsOfMany, d) })
}

// ownHosts returns a function that says whether a host, as a record has it, is one of a hunt on
// these targets, or without them one of the program.
func (p *huntProgram) ownHosts(targets []string) func(host string) bool {
	given, inScope := newHuntHosts(targets), p.inScope()
	return func(host string) bool {
		host = db.NormalizeTarget(host)
		return huntOneOwner(host) && (targets == nil || given.has(host)) && inScope(host)
	}
}

// huntElsewhere looks at the hosts of one hunt. asked is the one host of a look and what is
// below it, "" for all.
type huntElsewhere struct {
	own   func(host string) bool
	filed func(program, platform string) bool // under the hunt's own program
	asked string
}

func (p *huntProgram) elsewhere(targets, platforms []string, asked string) huntElsewhere {
	return huntElsewhere{own: p.ownHosts(targets), asked: asked,
		filed: func(program, platform string) bool {
			return strings.EqualFold(program, p.id.Handle) && huntHasFold(platforms, accounts.Canonical(platform))
		}}
}

// hosts picks those of the hunt from all that a table names.
func (e huntElsewhere) hosts(all []string, err error) ([]string, error) {
	return slices.DeleteFunc(all, func(h string) bool { return !huntRecordOn(db.NormalizeTarget(h), e.asked) || !e.own(h) }), err
}

// findings are those of other names, the newest first. A scan's hits that nobody judged are left out.
func (e huntElsewhere) findings() ([]*db.Finding, error) {
	hosts, err := e.hosts(db.FindingHosts())
	if err != nil || len(hosts) == 0 {
		return nil, err
	}
	list, err := findingPages(db.FindingFilter{Hosts: hosts, Judged: true, ExcludePrivate: true, Sort: "-added", Limit: huntLeadsRead}, huntKnownFindingsRead)
	return slices.DeleteFunc(list, func(f *db.Finding) bool { return e.filed(f.Program, f.Platform) }), err
}

// tests are the cells of other names, the newest first.
func (e huntElsewhere) tests() ([]*db.HuntCoverage, error) {
	hosts, err := e.hosts(db.HuntCoverageHosts())
	if err != nil || len(hosts) == 0 {
		return nil, err
	}
	list, _, err := db.ListHuntCoverage(db.HuntCoverageFilter{Hosts: hosts, Limit: huntLeadsRead})
	return slices.DeleteFunc(list, func(c *db.HuntCoverage) bool { return e.filed(c.Program, c.Platform) }), err
}

// facts are the observations and facts of all engagements on the hunt's hosts, as members read them.
func (e huntElsewhere) facts() ([]db.EngagementFact, error) {
	hosts, err := e.hosts(db.EngagementFactHosts())
	if err != nil {
		return nil, err
	}
	list, err := db.EngagementFactsOn(hosts)
	return engagementFactsFor(false, list), err
}

// leads tells a new hunt what stands elsewhere. It also starts without it.
func (p *huntProgram) leads(targets, known []string) []string {
	platforms, err := p.id.recordPlatforms()
	var out []string
	if err == nil {
		out, err = p.elsewhere(targets, platforms, "").lines(known)
	}
	if err != nil {
		log.Printf("[hunt-engine] read what other programs have on the hosts of %s: %v", p.label(), err)
	}
	return out
}

// lines are all this in the text of a hunt. What its own list already has, known, is left
// out. With an error the lines that could be read are there.
func (e huntElsewhere) lines(known []string) (out []string, failed error) {
	hide, err := huntAccountMask()
	if err != nil {
		return nil, err // nobody can tell what would have to be hidden
	}
	most := func(lines []string, max int) {
		if n := len(lines) - max; n > 0 {
			lines = append(lines[:max], fmt.Sprintf("%d more", n))
		}
		out = append(out, lines...)
	}
	findings, err := e.findings()
	failed = cmp.Or(failed, err)
	attachCollabs(findings...)
	var lines []string
	for _, f := range findings {
		open := f.BugStatus == "confirmed" || f.BugStatus == "pending"
		title := huntKnownText(huntTitle(hide, f.Title), 130)
		if !open && !huntFiled(f) || slices.ContainsFunc(known, func(k string) bool { return strings.HasPrefix(k, title+" ") && strings.Contains(k, f.Host) }) {
			continue
		}
		said, _ := huntOutcome(f)
		lines = appendUniqueStr(lines, title+" ("+strings.TrimPrefix(huntFindingClass(f)+", ", ", ")+huntKnownText(f.Host, 100)+") ["+said+"]")
	}
	most(lines, huntLeadFindings)

	cells, err := e.tests()
	failed = cmp.Or(failed, err)
	lines = nil
	oldest := time.Now().Add(-huntKnownCoverageAge).Unix()
	for _, c := range cells {
		if said := map[string]string{db.CoverageClean: "tested clean", db.CoveragePartial: "tested only in part", db.CoverageRetry: "tested only in part"}[c.Result]; said != "" && c.UpdatedAt >= oldest {
			lines = appendUniqueStr(lines, strings.TrimSpace(said+": "+c.Class+" on "+c.Host+" "+huntKnownText(c.Area, 80)))
		}
	}
	most(lines, huntLeadTests)
	return out, failed
}

// huntFindingClass is the class of a finding when its template, module or title says one, else "".
func huntFindingClass(f *db.Finding) string {
	for _, s := range []string{f.TemplateID, f.Module, f.Title} {
		class := huntClass(strings.ReplaceAll(s, "-", " "))
		for _, c := range huntClasses {
			if c.class == class {
				return class
			}
		}
	}
	return ""
}

// ── In the answers of autoar_records ─────────────────────────────────────────

type huntRecordLeadFinding struct {
	ID       int64  `json:"id"`
	Title    string `json:"title"`
	Class    string `json:"class,omitempty"`
	Host     string `json:"host"`
	Severity string `json:"severity,omitempty"`
	Status   string `json:"status"`
	Report   string `json:"report,omitempty"`
}

func (b *huntRecordBook) leadRow(f *db.Finding) huntRecordLeadFinding {
	r := huntRecordLeadFinding{ID: f.ID, Title: b.name(f.Title, 200), Class: huntFindingClass(f), Host: b.line(f.Host, 253), Severity: huntRecordSeverity(f), Status: huntRecordStatus(f)}
	if f.ReportState != "none" {
		r.Report = f.ReportState
	}
	return r
}

// elsewhere is for a look at the host asked, "" for all.
func (b *huntRecordBook) elsewhere(asked string) (huntElsewhere, error) {
	p, err := loadHuntProgram(b.task.Platform, b.task.Handle)
	if errors.Is(err, errHuntNoProgram) { // it was taken away: nothing says which hosts are the hunt's
		return huntElsewhere{own: func(string) bool { return false }}, nil
	}
	if err != nil {
		return huntElsewhere{}, err
	}
	return p.elsewhere(b.task.Targets, b.platforms, asked), nil
}

// addElsewhere puts the rows of other names beside those of the program, on the first page.
func addElsewhere[T any](out gin.H, rows []T) {
	if len(rows) > 0 {
		out["other_programs"] = gin.H{"rows": rows[:min(len(rows), huntRecordRows)], "total": len(rows), "note": huntElsewhereNote}
	}
}
