package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// The other actions of the agents' tool autoar_records: notes, policy, cves, leads, changes,
// reports and accounts. The rules are those of hunt_records.go. Amounts of money are left out of what AutoAR
// and its people wrote; the policy stands as the program wrote it.

const (
	huntRecordPolicy = 12000 // characters of one part
	huntRecordAssets = 100   // of the policy's single assets
	huntRecordScans  = 30    // client-side scans that are read for one look
	huntRecordPlaces = 8     // in one script
	huntRecordSince  = 30 * 24 * time.Hour
)

// huntRecordScope is where the hunt may work: the hosts of its targets that the program has in
// scope, and for a scan those that a person opened for it.
type huntRecordScope struct {
	p        *huntProgram
	given    *huntHosts
	opened   *huntHosts // nil but for a scan
	inScope  func(host string) bool
	excluded *huntHosts
	roots    []string
	asked    string // the one host of a look, "" for all
}

func (b *huntRecordBook) scope(asked string) (*huntRecordScope, error) {
	p, err := loadHuntProgram(b.task.Platform, b.task.Handle)
	if err != nil {
		return nil, err
	}
	return b.scopeOf(p, asked), nil
}

func (b *huntRecordBook) scopeOf(p *huntProgram, asked string) *huntRecordScope {
	return &huntRecordScope{p: p, given: newHuntHosts(b.task.Targets), inScope: p.inScope(), excluded: p.excluded(), roots: huntTargetRoots(b.task.Targets), asked: asked}
}

func (s *huntRecordScope) has(host string) bool {
	host = strings.ToLower(host)
	return host != "" && huntRecordOn(host, s.asked) && (s.given.has(host) && s.inScope(host) || s.opened != nil && s.opened.has(host) && !s.excluded.has(host))
}

// huntRecordOn says whether host is the asked one or below it.
func huntRecordOn(host, asked string) bool {
	return asked == "" || host == asked || strings.HasSuffix(host, "."+asked)
}

// huntRecordHost is the host a look is about, "" when it names none.
func huntRecordHost(s string) (string, *huntError) {
	host := db.NormalizeTarget(hitText(s))
	if host == "" && strings.TrimSpace(s) != "" {
		return "", huntRefuse(http.StatusBadRequest, "Name one host, such as app.example.com.")
	}
	return host, nil
}

// huntRecordWords tells whether every word of text is in one of the values.
func huntRecordWords(text string, values ...string) bool {
	all := strings.ToLower(strings.Join(values, "\n"))
	for _, w := range strings.Fields(strings.ToLower(text)) {
		if !strings.Contains(all, w) {
			return false
		}
	}
	return true
}

// huntRecordPart is one page of rows that are all there.
func huntRecordPart[T any](name string, rows []T, offset int) gin.H {
	from := min(offset, len(rows))
	part := rows[from:min(from+huntRecordRows, len(rows))]
	if part == nil {
		part = []T{}
	}
	return huntRecordPage(name, part, len(part), from, len(rows))
}

// ── notes ────────────────────────────────────────────────────────────────────

var huntRecordMoney = regexp.MustCompile(`(?i)(?:[$€£]|\b(?:usd|eur|gbp)\s?)\s?\d[\d.,]*(?:\s?[km]\b)?|\b\d[\d.,]*\s?k?\s?(?:[$€£]|(?:usd|eur|gbp|dollars?|euros?)\b)`)

type huntRecordNoted struct {
	Kind     string  `json:"kind"` // fact, observation, note, program note or decision
	Text     string  `json:"text"`
	Host     string  `json:"host,omitempty"`
	Date     string  `json:"date,omitempty"`
	Findings []int64 `json:"findings,omitempty"`
	at       int64
}

// notes is what AutoAR's Tasks hold on the program, and what its people wrote about it.
func (b *huntRecordBook) notes(in huntRecordAsk) (gin.H, *huntError, error) {
	host, refused := huntRecordHost(in.Host)
	if refused != nil {
		return nil, refused, nil
	}
	tasksMu.Lock()
	list, err := loadTasks()
	tasksMu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	programs, err := db.ListProgramIntel()
	if err != nil {
		return nil, nil, err
	}
	decisions, err := db.ListAllProgramDecisions()
	if err != nil {
		return nil, nil, err
	}
	var rows []huntRecordNoted
	add := func(r huntRecordNoted) {
		if r.Text != "" && (host == "" || r.Host != "" && huntRecordOn(strings.ToLower(r.Host), host)) && huntRecordWords(in.Text, r.Kind, r.Text, r.Host) {
			r.Date = huntRecordDate(r.at)
			rows = append(rows, r)
		}
	}
	written := func(s string) string { return b.text(huntRecordMoney.ReplaceAllString(s, "(amount)"), huntRecordText) }
	facts, cards := map[int64]bool{}, map[string]bool{}
	for _, plat := range b.id.platforms {
		card, platform, program, err := engagementRef(list, plat+"|"+b.id.Handle)
		if err != nil {
			return nil, nil, err
		}
		at := db.EngagementScope{Platform: platform, Program: program}
		if card != nil {
			at.Card = card.ID
		}
		found, err := db.ListEngagementFacts(at, "")
		if err != nil {
			return nil, nil, err
		}
		for _, f := range engagementFactsFor(false, found) {
			if !facts[f.ID] {
				facts[f.ID] = true
				add(huntRecordNoted{Kind: f.Kind, Text: b.text(f.Text, huntRecordText), Host: b.line(f.Host, 253), Findings: f.Findings, at: max(f.UpdatedAt, f.CreatedAt)})
			}
		}
		if card != nil && !cards[card.ID] {
			cards[card.ID] = true
			for _, e := range card.Entries {
				if e.Kind == "note" {
					when, _ := time.Parse(time.RFC3339, e.At)
					add(huntRecordNoted{Kind: "note", Text: written(e.Text), at: max(when.Unix(), 0)})
				}
			}
		}
	}
	for _, p := range programs {
		if b.id.is(p.Platform, p.Program) {
			text := p.Note
			if len(p.Labels) > 0 {
				text = "Labels: " + strings.Join(p.Labels, ", ") + "\n" + text
			}
			add(huntRecordNoted{Kind: "program note", Text: written(text), at: p.UpdatedAt})
		}
	}
	for _, d := range decisions {
		if b.id.is(d.Platform, d.Program) {
			text := d.Decision + ": " + firstNonEmptyStr(d.Reason, strings.ReplaceAll(d.ReasonCode, "_", " "))
			if d.Outcome != "" {
				text += "\nOutcome: " + d.Outcome
			}
			add(huntRecordNoted{Kind: "decision", Text: written(text), at: d.DecidedAt})
		}
	}
	slices.SortStableFunc(rows, func(x, y huntRecordNoted) int { return cmp.Compare(y.at, x.at) })
	out := huntRecordPart("notes", rows, in.Offset)
	if in.Offset > 0 {
		return out, nil, nil
	}
	at, err := b.elsewhere(host)
	if err != nil {
		return nil, nil, err
	}
	others, err := at.facts()
	if err != nil {
		return nil, nil, err
	}
	rows = nil
	for _, f := range others {
		if !facts[f.ID] {
			add(huntRecordNoted{Kind: f.Kind, Text: b.text(f.Text, huntRecordText), Host: b.line(f.Host, 253), at: max(f.UpdatedAt, f.CreatedAt)})
		}
	}
	addElsewhere(out, rows)
	return out, nil, nil
}

// ── policy ───────────────────────────────────────────────────────────────────

type huntRecordAsset struct {
	Asset string `json:"asset"`
	Type  string `json:"type,omitempty"`
	Pays  string `json:"pays,omitempty"` // yes or no
	Max   string `json:"max_severity,omitempty"`
}

// policy is the program's policy in parts, the first with what the platform says in fields:
// what pays, what is not accepted, and the terms of single assets.
func (b *huntRecordBook) policy(in huntRecordAsk) (gin.H, *huntError, error) {
	host, refused := huntRecordHost(in.Host)
	if refused != nil {
		return nil, refused, nil
	}
	pol := programPolicyOf(cmp.Or(b.id.own(), b.id.Platform), b.id.Handle)
	for _, plat := range b.id.platforms { // the copy that a person gave
		if pol.Text != "" {
			break
		}
		p, ok, err := db.GetProgramPolicy(plat, b.id.Handle)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			pol.Text, pol.UpdatedAt = strings.TrimSpace(p.Policy), p.UpdatedAt
		}
	}
	out := gin.H{}
	if pol.URL != "" {
		out["policy_url"] = pol.URL
	}
	if pol.Text == "" {
		out["policy_missing"] = "AutoAR has no text of this program's policy."
	} else {
		// A policy speaks of passwords and tokens in sentences, so only what signs in is hidden.
		text := []rune(hitBody(huntTitle(b.accounts, pol.Text)))
		from := min(in.Offset, len(text))
		to := min(from+huntRecordPolicy, len(text))
		out["policy"], out["policy_read"], out["policy_length"] = string(text[from:to]), huntRecordDate(pol.UpdatedAt), len(text)
		if to < len(text) {
			out["next_offset"] = to
		}
	}
	if in.Offset > 0 {
		return out, nil, nil
	}
	var pays []string
	var accepted, refusedHere []string
	assets := []huntRecordAsset{}
	total := 0
	for _, plat := range b.id.platforms {
		m, ok, err := db.GetProgramMetrics(plat, b.id.Handle)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			if t := m.BountyTable; t != nil {
				for _, s := range []struct {
					name string
					pays float64
				}{{"low", t.Low}, {"medium", t.Medium}, {"high", t.High}, {"critical", t.Critical}} {
					if s.pays > 0 {
						pays = appendUniqueStr(pays, s.name)
					}
				}
			}
			for _, s := range m.Qualifying {
				accepted = appendUniqueStr(accepted, b.name(s, 200))
			}
			for _, s := range m.NonQualifying {
				refusedHere = appendUniqueStr(refusedHere, b.name(s, 200))
			}
		}
		terms, err := db.ListProgramAssetTerms(plat, b.id.Handle)
		if err != nil {
			return nil, nil, err
		}
		for _, t := range terms {
			name, _, wild, _ := huntAssetHost(t.Asset)
			if host != "" && !huntRecordOn(name, host) && !(wild && huntRecordOn(host, name)) {
				continue
			}
			if total++; len(assets) < huntRecordAssets {
				assets = append(assets, huntRecordAsset{Asset: b.name(t.Asset, 253), Type: b.name(t.AssetType, 60), Pays: map[int]string{0: "no", 1: "yes"}[t.Eligible], Max: b.name(t.MaxSeverity, 20)})
			}
		}
	}
	if len(pays) > 0 {
		out["severities_that_pay"] = pays
	}
	if len(accepted) > 0 {
		out["accepted"] = accepted
	}
	if len(refusedHere) > 0 {
		out["not_accepted"] = refusedHere
	}
	if total > 0 {
		out["assets"], out["assets_total"] = assets, total
	}
	return out, nil, nil
}

// ── cves ─────────────────────────────────────────────────────────────────────

var (
	// Said of so many programs that only a description that begins with one is about it.
	cveLanguages = map[string]bool{"php": true, "java": true, "python": true, "ruby": true, "perl": true, "node.js": true, "go": true, "javascript": true, "typescript": true}
	// What others add to these has CVEs of its own, which a host with only the base does not have.
	cveBases = map[string]bool{"wordpress": true, "drupal": true, "joomla": true, "magento": true, "jenkins": true, "moodle": true, "typo3": true, "prestashop": true, "opencart": true, "shopify": true, "jquery": true}
	cveAddOn = regexp.MustCompile(`(?i)\b(?:plugin|theme|extension|module|add-?on)s?\b`)
)

// huntRecordTech is one technology of the hunt's hosts.
type huntRecordTech struct {
	name  string // as the scan wrote it
	seen  []string
	hosts []string
}

// techs reads what the scans saw on the hunt's hosts, by the lower-case name.
func (s *huntRecordScope) techs() (map[string]*huntRecordTech, error) {
	out := map[string]*huntRecordTech{}
	err := db.HostsUnder(s.roots, func(h db.KnownHost) {
		if h.Techs == "" || !s.has(h.Subdomain) {
			return
		}
		for _, t := range huntList(h.Techs) {
			name, version, _ := strings.Cut(t, ":")
			key := strings.ToLower(strings.TrimSpace(name))
			if len(key) < 3 && !cveLanguages[key] {
				continue
			}
			if out[key] == nil {
				out[key] = &huntRecordTech{name: strings.TrimSpace(name)}
			}
			out[key].seen = appendUniqueStr(out[key].seen, strings.TrimSpace(out[key].name+" "+version))
			out[key].hosts = appendUniqueStr(out[key].hosts, h.Subdomain)
		}
	})
	return out, err
}

// cveNames lists which of the technologies a CVE's description is about.
func cveNames(description string, techs map[string]*huntRecordTech) (names []string) {
	text := strings.ToLower(description)
	head := strings.TrimPrefix(text, "in ")
	addOn := cveAddOn.MatchString(text)
	for name := range techs {
		if cveLanguages[name] {
			if rest, ok := strings.CutPrefix(head, name); !ok || rest != "" && !strings.ContainsAny(rest[:1], " ,.") {
				continue
			}
		} else if addOn && cveBases[name] || !hasName(text, name) {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// hasName finds name in text where it is not part of a longer word, a path or a host.
func hasName(text, name string) bool {
	part := func(r byte) bool { return r >= utf8.RuneSelf || unicode.IsLetter(rune(r)) || unicode.IsDigit(rune(r)) }
	for from := 0; ; {
		i := strings.Index(text[from:], name)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(name)
		before := start == 0 || !part(text[start-1]) && !strings.ContainsRune("./_-@", rune(text[start-1]))
		after := end == len(text) || !part(text[end]) && text[end] != '_' && text[end] != '-' && !(text[end] == '.' && end+1 < len(text) && part(text[end+1]) && !unicode.IsDigit(rune(text[end+1])))
		if before && after {
			return true
		}
		from = end
	}
}

type huntRecordCVE struct {
	CVE          string   `json:"cve"`
	Severity     string   `json:"severity,omitempty"`
	Score        float64  `json:"score,omitempty"`
	Published    string   `json:"published,omitempty"`
	About        string   `json:"about"`
	Technologies []string `json:"technologies,omitempty"` // with the versions seen on the hosts
	Hosts        []string `json:"hosts,omitempty"`
	HostsTotal   int      `json:"hosts_total,omitempty"`
	PoC          string   `json:"poc"`
	Template     string   `json:"template"`
}

var huntRecordPoCs = map[string]string{
	"exploit": "real: it exploits the bug", "detect": "real: it detects the bug by its behaviour", "version-only": "only compares versions",
	"writeup": "only a text", "": "published, not checked", cveRadarPoCUnreviewed: "published, not checked",
}

func (b *huntRecordBook) cve(rec *db.CVERecord, saved string, techs map[string]*huntRecordTech, about int) huntRecordCVE {
	r := huntRecordCVE{CVE: rec.CVEID, Severity: b.name(rec.Severity, 20), Score: rec.CVSSScore, Published: b.name(clipStr(rec.PublishedAt, 10), 10),
		About: b.text(rec.Description, about), PoC: "none known", Template: "none"}
	if rec.PoCPublished {
		r.PoC = firstNonEmptyStr(huntRecordPoCs[rec.PoCKind], huntRecordPoCs[""])
	}
	switch {
	case saved != "":
		r.Template = "saved in AutoAR"
	case rec.TemplateStatus == "merged":
		r.Template = "in nuclei-templates"
	case rec.TemplateStatus == "pr":
		r.Template = "proposed for nuclei-templates"
	}
	for _, name := range cveNames(rec.Description, techs) {
		t := techs[name]
		for _, seen := range t.seen[:min(len(t.seen), 5)] {
			r.Technologies = append(r.Technologies, b.name(seen, 80))
		}
		for _, h := range t.hosts {
			r.Hosts = appendUniqueStr(r.Hosts, h)
		}
	}
	r.HostsTotal = len(r.Hosts)
	r.Hosts = r.Hosts[:min(len(r.Hosts), 5)]
	return r
}

// source is a template as it is written: its indentation counts, and a "password:" in it is a
// field of the target's form.
func (b *huntRecordBook) source(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(b.accounts.Replace(strings.ReplaceAll(s, "\t", "  ")), ""))
}

// cves are those of CVE Radar that name a technology of the hunt's hosts, those with a real
// proof first; or the one that text names, with its template.
func (b *huntRecordBook) cves(in huntRecordAsk) (gin.H, *huntError, error) {
	host, refused := huntRecordHost(in.Host)
	if refused != nil {
		return nil, refused, nil
	}
	at, err := b.scope(host)
	if err != nil {
		return nil, nil, err
	}
	techs, err := at.techs()
	if err != nil {
		return nil, nil, err
	}
	if id := strings.ToUpper(strings.TrimSpace(in.Text)); cveIDRE.MatchString(id) {
		d, err := cveDetailOf(id, func(s *string) { *s = "" })
		if err != nil && !errors.Is(err, db.ErrCVENotFound) && !errors.Is(err, db.ErrCVERemoved) {
			return nil, nil, err
		}
		if err != nil || d.Flag != nil {
			return nil, huntRefuse(http.StatusNotFound, "CVE Radar does not have %s, or someone deleted it.", id), nil
		}
		out := gin.H{"cve": b.cve(d.CVERecord, d.SavedTemplate, techs, huntRecordText)}
		if d.Template != "" {
			out["template_text"], out["template_cut"] = b.source(d.Template), d.TemplateCut
		}
		return out, nil, nil
	}
	list, err := db.CVEsNaming(slices.Sorted(maps.Keys(techs)))
	if err != nil {
		return nil, nil, err
	}
	kept, ids := list[:0], []string{}
	for _, rec := range list {
		cveRadarFilterProofs(rec)
		if names := cveNames(rec.Description, techs); len(names) > 0 && huntRecordWords(in.Text, rec.CVEID, rec.Description, strings.Join(names, " ")) {
			kept, ids = append(kept, rec), append(ids, rec.CVEID)
		}
	}
	saved, err := db.CVETemplateSources(ids)
	if err != nil {
		return nil, nil, err
	}
	rank := func(r *db.CVERecord) (n int) {
		if r.PoCPublished {
			n = 2 * pocKindRank[r.PoCKind]
		}
		if saved[r.CVEID] != "" || r.TemplateStatus == "merged" {
			n++
		}
		return n
	}
	slices.SortFunc(kept, func(x, y *db.CVERecord) int {
		return cmp.Or(rank(y)-rank(x), cmp.Compare(y.CVSSScore, x.CVSSScore), strings.Compare(y.CVEID, x.CVEID))
	})
	out := huntRecordPart("cves", kept, in.Offset)
	part := out["cves"].([]*db.CVERecord)
	rows := make([]huntRecordCVE, len(part))
	for i, rec := range part {
		rows[i] = b.cve(rec, saved[rec.CVEID], techs, 400)
	}
	out["cves"], out["technologies_known"] = rows, len(techs)
	return out, nil, nil
}

// ── leads ────────────────────────────────────────────────────────────────────

type huntRecordPlace struct {
	Class string `json:"class"`
	Place string `json:"place,omitempty"`
}

type huntRecordLead struct {
	Script  string            `json:"script"`
	Found   []huntRecordPlace `json:"candidates"`
	Total   int               `json:"candidates_total"`
	Both    bool              `json:"source_and_sink,omitempty"`
	Library bool              `json:"library,omitempty"`      // of a framework, rarely the bug
	Page    string            `json:"loaded_from,omitempty"`  // the scanned host, for a script on another one
	Builds  int               `json:"other_builds,omitempty"` // of the same script
	Date    string            `json:"date,omitempty"`
	score   int
	at      int64
}

// clientSideClasses are the classes an agent gets: a leak or a stored credential is none of them.
var clientSideClasses = []string{"DOM XSS", "Open Redirect", "postMessage", "Prototype Pollution"}

// leads are the scripts in which a client-side scan of the hunt's hosts saw a candidate, a
// source together with a sink first.
func (b *huntRecordBook) leads(in huntRecordAsk) (gin.H, *huntError, error) {
	host, refused := huntRecordHost(in.Host)
	if refused != nil {
		return nil, refused, nil
	}
	at, err := b.scope(host)
	if err != nil {
		return nil, nil, err
	}
	const file = "js-clientside-vulnerabilities.json"
	scans, err := db.ScansWithFile(file)
	if err != nil {
		return nil, nil, err
	}
	private, err := db.PrivateScanIDs()
	if err != nil {
		return nil, nil, err
	}
	if host != "" { // its own scans are read first
		rank := func(s db.ScanWithFile) int {
			if page := db.NormalizeTarget(s.Target); huntRecordOn(page, host) || huntRecordOn(host, page) {
				return 0
			}
			return 1
		}
		slices.SortStableFunc(scans, func(x, y db.ScanWithFile) int { return rank(x) - rank(y) })
	}
	read, byScript := map[string]bool{}, map[string]*huntRecordLead{}
	for _, scan := range scans { // the newest of each target
		page := db.NormalizeTarget(scan.Target)
		if private[scan.ScanID] || read[page] || !slices.Contains(at.roots, utils.RootDomain(page)) {
			continue
		}
		if read[page] = true; len(read) > huntRecordScans {
			break
		}
		content, _, err := loadFileContentMax(scan.ScanID, file, 20<<20)
		if err != nil {
			log.Printf("[hunt-records] leads of scan %s: %v", scan.ScanID, err)
			continue
		}
		b.addLeads(byScript, clientSideRows(content), page, scan.At, at)
	}
	// One for all builds of a script, the best of them.
	all := make([]*huntRecordLead, 0, len(byScript))
	for _, l := range byScript {
		if huntRecordWords(in.Text, l.Script, fmt.Sprint(l.Found)) {
			all = append(all, l)
		}
	}
	slices.SortFunc(all, func(x, y *huntRecordLead) int {
		return cmp.Or(y.score-x.score, cmp.Compare(y.at, x.at), strings.Compare(x.Script, y.Script))
	})
	first, rows := map[string]*huntRecordLead{}, []*huntRecordLead{}
	for _, l := range all {
		if key := clientSideFileKey(l.Script); first[key] != nil {
			first[key].Builds++
		} else {
			first[key], rows = l, append(rows, l)
		}
	}
	out := huntRecordPart("leads", rows, in.Offset)
	for _, l := range out["leads"].([]*huntRecordLead) {
		l.Script, l.Total = b.line(l.Script, 500), len(l.Found)
		l.Found = l.Found[:min(len(l.Found), huntRecordPlaces)]
	}
	return out, nil, nil
}

// addLeads sorts the hits of one scan by their script. page is the host that was scanned.
func (b *huntRecordBook) addLeads(byScript map[string]*huntRecordLead, hits []clientSideRow, page string, when int64, at *huntRecordScope) {
	sides := map[string]map[string]bool{}
	for _, r := range hits {
		if !slices.ContainsFunc(clientSideClasses, func(c string) bool { return strings.HasPrefix(r.PatternType, c) }) {
			continue
		}
		on := utils.HostOf(r.File)
		foreign := !at.has(on)
		if foreign && (!at.has(page) || at.given.has(on) || slices.Contains(at.roots, utils.RootDomain(on))) {
			continue // not of a host of the hunt, or one the program has out of scope
		}
		l := byScript[r.File]
		if l == nil {
			l = &huntRecordLead{Script: r.File, Library: clientSideRuntimeChunk(r.File), Date: huntRecordDate(when), at: when}
			if l.Library {
				l.score -= 4
			}
			if foreign {
				l.Page = page
				l.score -= 2
			}
			byScript[r.File] = l
		}
		if l.at != when {
			continue // of an older scan
		}
		found := huntRecordPlace{Class: b.name(r.PatternType, 100), Place: clipRunes(hitText(b.hide(r.Match)), 200)}
		if slices.Contains(l.Found, found) {
			continue
		}
		l.Found = append(l.Found, found)
		if sides[r.File] == nil {
			sides[r.File] = map[string]bool{}
		}
		weight, side := clientSideWeight(r.PatternType)
		if !sides[r.File][r.PatternType] {
			l.score += weight
		}
		sides[r.File][r.PatternType], sides[r.File][side] = true, true
		if !l.Both && sides[r.File]["source"] && sides[r.File]["sink"] {
			l.Both = true
			l.score += 3
		}
	}
}

// ── changes ──────────────────────────────────────────────────────────────────

type huntRecordChange struct {
	Date   string `json:"date"`
	Host   string `json:"host"`
	Change string `json:"change"`
	Detail string `json:"detail,omitempty"`
}

// changes is what the monitors saw on the hunt's hosts in the last 30 days.
func (b *huntRecordBook) changes(in huntRecordAsk) (gin.H, *huntError, error) {
	host, refused := huntRecordHost(in.Host)
	if refused != nil {
		return nil, refused, nil
	}
	at, err := b.scope(host)
	if err != nil {
		return nil, nil, err
	}
	list, err := db.MonitorChangesUnder(at.roots, time.Now().Add(-huntRecordSince).Unix())
	if err != nil {
		return nil, nil, err
	}
	var rows []huntRecordChange
	for _, m := range list {
		on, detail := huntRecordChanged(m)
		r := huntRecordChange{Date: huntRecordDate(m.DetectedAt.Unix()), Host: on, Change: b.name(strings.ReplaceAll(m.ChangeType, "_", " "), 60), Detail: clipRunes(hitText(b.hide(detail)), 400)}
		if at.has(on) && huntRecordWords(in.Text, r.Host, r.Change, r.Detail) {
			rows = append(rows, r)
		}
	}
	out := huntRecordPart("changes", rows, in.Offset)
	out["days"] = int(huntRecordSince.Hours() / 24)
	return out, nil, nil
}

// huntRecordChanged is the host of a change and what changed there. The monitors of names, of
// pages and of ports each write their own form.
func huntRecordChanged(m db.MonitorChange) (host, detail string) {
	var d struct {
		Subdomain string `json:"subdomain"`
		OldHTTP   int    `json:"old_http_status"`
		NewHTTP   int    `json:"new_http_status"`
		OldHTTPS  int    `json:"old_https_status"`
		NewHTTPS  int    `json:"new_https_status"`
		Endpoint  string `json:"endpoint"`
		SourceJS  string `json:"source_js"`
		Port      int    `json:"port"`
		Service   string `json:"service"`
		OldMatch  string `json:"old_match"`
		NewMatch  string `json:"new_match"`
	}
	_ = json.Unmarshal([]byte(m.Detail), &d)
	switch {
	case d.Endpoint != "":
		host = utils.HostOf(d.SourceJS)
		if strings.Contains(d.Endpoint, "://") || host == "" {
			host = utils.HostOf(d.Endpoint)
		}
		return firstNonEmptyStr(host, utils.HostOf(m.Domain)), strings.TrimSpace(d.Endpoint + " in " + d.SourceJS)
	case d.Port > 0:
		return utils.HostOf(m.Domain), strings.TrimSpace(fmt.Sprintf("port %d %s", d.Port, d.Service))
	case d.Subdomain != "":
		if d.OldHTTP != d.NewHTTP {
			detail = fmt.Sprintf("http %d to %d", d.OldHTTP, d.NewHTTP)
		}
		if d.OldHTTPS != d.NewHTTPS {
			detail = strings.TrimSpace(fmt.Sprintf("%s https %d to %d", detail, d.OldHTTPS, d.NewHTTPS))
		}
		return strings.ToLower(d.Subdomain), detail
	}
	detail = m.Domain
	if d.OldMatch+d.NewMatch != "" {
		detail += ": " + clipRunes(d.OldMatch, 120) + " to " + clipRunes(d.NewMatch, 120)
	}
	return utils.HostOf(m.Domain), detail
}

// ── reports ──────────────────────────────────────────────────────────────────

type huntRecordReported struct {
	From     string `json:"from"` // own or disclosed
	Title    string `json:"title"`
	State    string `json:"state,omitempty"`
	Severity string `json:"severity,omitempty"`
	Class    string `json:"class,omitempty"`
	Paid     bool   `json:"paid,omitempty"`
	Date     string `json:"date,omitempty"`
}

// reports are the titles of what the team sent to the program, and of what the program
// disclosed. The disclosed ones are read from HackerOne: no other platform lists them.
func (b *huntRecordBook) reports(ctx context.Context, in huntRecordAsk) (gin.H, *huntError, error) {
	list, err := db.ListPlatformSubmissions()
	if err != nil {
		return nil, nil, err
	}
	platform := accounts.Canonical(b.id.own())
	var rows []huntRecordReported
	add := func(r huntRecordReported) {
		if r.Title != "" && huntRecordWords(in.Text, r.Title, r.Class, r.State) {
			rows = append(rows, r)
		}
	}
	for _, s := range list {
		// By the name only without a handle: it can be the handle of another program.
		if accounts.Canonical(s.Platform) == platform && strings.EqualFold(firstNonEmptyStr(s.ProgramHandle, s.Program), b.id.Handle) {
			add(huntRecordReported{From: "own", Title: b.name(s.Title, 200), State: b.name(firstNonEmptyStr(s.State, s.Status), 40), Severity: b.name(s.Severity, 20),
				Class: b.name(s.Weakness, 100), Paid: s.AwardedAt > 0 || s.Bounty > 0, Date: huntRecordDate(s.SubmittedAt)})
		}
	}
	missing := ""
	if platform == "h1" {
		disclosed, err := h1Disclosed(ctx, b.id.Handle)
		if err != nil {
			log.Printf("[hunt-records] disclosed reports of %s: %v", b.id.Handle, err)
			missing = "HackerOne did not give the disclosed reports just now, so only the own ones are here."
			if isH1Partly(err) {
				missing = "HackerOne did not give all disclosed reports just now, so some can be missing here."
			}
		}
		for _, d := range disclosed {
			add(huntRecordReported{From: "disclosed", Title: b.name(d.Title, 200), State: b.name(firstNonEmptyStr(d.State, "disclosed"), 40), Class: b.name(d.Weakness, 100)})
		}
	}
	out := huntRecordPart("reports", rows, in.Offset)
	if missing != "" {
		out["missing"] = missing
	}
	return out, nil, nil
}

type huntRecordAccount struct {
	Host  string `json:"host"`
	Login string `json:"login"`
	Role  string `json:"role"`
}

// moreAccounts are the test accounts for the program that the hunt was not given.
func (b *huntRecordBook) moreAccounts(ctx context.Context, in huntRecordAsk) (gin.H, *huntError, error) {
	p, list, refused := huntTaskAccountsLeft(ctx, strconv.FormatInt(b.task.TaskID, 10))
	if refused != nil {
		return nil, refused, nil
	}
	rows := []huntRecordAccount{}
	for _, a := range list {
		r := huntRecordAccount{Host: b.line(a.Host, 253), Login: b.line(accountLogin(a, b.accounts), 200), Role: a.Role}
		if p.fits(a) && !a.Locked && huntRecordWords(in.Text, r.Host, r.Login, r.Role) {
			rows = append(rows, r)
		}
	}
	return huntRecordPart("accounts", rows, in.Offset), nil, nil
}
