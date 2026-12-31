package api

import (
	"errors"
	"log"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/db"
	scopemod "github.com/h0tak88r/AutoAR/internal/scanner/scope"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// The program side of the hunt engine: what one program allows, read from the
// same scope inventory and catalog scope_check and the Programs page use, and
// its translation into the engine's own scope and block rules.

// huntProgramID is one program under every name AutoAR stores it by: an imported
// or hand-added copy of a HackerOne program is the same program as "h1".
type huntProgramID struct {
	Platform  string
	Handle    string
	platforms []string
	linked    string // the platform that the link of a program added by hand is on, see home
}

func huntProgramIDOf(platform, handle string) huntProgramID {
	platform, handle = strings.ToLower(strings.TrimSpace(platform)), strings.ToLower(strings.TrimSpace(handle))
	id := huntProgramID{Platform: platform, Handle: handle, platforms: []string{platform}}
	code := ""
	for _, p := range loadImportedPrograms() {
		if strings.EqualFold(p.Handle, handle) {
			code = importedCatalogPlatform(p.Platform)
			// "other" is how the catalog lists an import without a known platform.
			if platform == importedPlatform || code == platform || (code == "" && platform == "other") {
				id.platforms = appendUniqueStr(id.platforms, importedPlatform)
				id.linked = linkedPlatform(p.URL)
			}
			break
		}
	}
	if platform == importedPlatform {
		id.platforms = appendUniqueStr(id.platforms, importedPlatform+":"+code)
		if code != "" {
			id.platforms = appendUniqueStr(id.platforms, code)
		}
	} else {
		id.platforms = appendUniqueStr(id.platforms, importedPlatform+":"+platform)
	}
	return id
}

// own is the platform among the names, not a copy made by hand; "" for none.
func (id huntProgramID) own() string {
	for _, p := range id.platforms {
		if !strings.HasPrefix(p, importedPlatform) {
			return p
		}
	}
	return ""
}

// home is the platform where the hunter's name and researcher address for the program are:
// its own, else the one its link is on. Only these two go by the link. The program's handle
// can be another program's there, so the scope and the records must not.
func (id huntProgramID) home() string {
	if own := id.own(); own != "" && own != "other" {
		return own
	}
	return id.linked
}

func (id huntProgramID) is(platform, handle string) bool {
	return strings.EqualFold(handle, id.Handle) && huntHasFold(id.platforms, platform)
}

func huntHasFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// recordPlatforms are the platforms under which findings and tests of the program are filed.
// An import without a known platform has two of them: its hunts write "manual", its scans what
// the catalog makes of it. One that names none is the program's too. That is "", or "other"
// where no other program with this handle is filed under it.
func (id huntProgramID) recordPlatforms() ([]string, error) {
	names := append(slices.Clone(id.platforms), "")
	for _, p := range loadImportedPrograms() {
		if strings.EqualFold(p.Handle, id.Handle) {
			filed, _ := catalogPlatform(db.ManualCatalogSourceFor(importedCatalogPlatform(p.Platform)), p.Handle, p.URL)
			if id.is(importedPlatform, p.Handle) || id.is(filed, p.Handle) {
				names = appendUniqueStr(appendUniqueStr(names, importedPlatform), filed)
			}
			break
		}
	}
	rows, err := db.CatalogProgramsNamed(id.Handle)
	if err == nil && !slices.ContainsFunc(rows, func(r db.CatalogProgramRow) bool {
		filed, _ := catalogPlatform(r.Source, r.Handle, r.URL)
		return filed == "other"
	}) {
		names = appendUniqueStr(names, "other")
	}
	return names, err
}

// inactive returns "paused" or "closed" when the program takes no reports.
func (id huntProgramID) inactive(submissionState string) string {
	states := programPauseStates()
	for _, p := range id.platforms {
		switch st := states[strings.ToLower(p+"|"+id.Handle)]; st {
		case "paused", "closed":
			return st
		}
	}
	if st := pauseNormalize(submissionState); st == "paused" || st == "closed" {
		return st
	}
	return ""
}

// huntProgram is everything the engine needs to know about one program.
type huntProgram struct {
	id       huntProgramID
	Name     string
	URL      string
	Inactive string // "" | paused | closed
	In       []db.ProgramScopeAsset
	Out      []db.ProgramScopeAsset
	Notes    []string

	source    string          // the platform the scope is from, "" when it was added by hand
	readAt    time.Time       // when the complete scope was read there, zero when it never was
	seenBy    []string        // the accounts that see the program there
	pages     map[string]bool // hosts of which the program excludes a page only
	wrong     map[string]bool // domains the catalog made of "api-*.acme.com"
	removed   removedScope    // what the platform had in the program before
	policy    string          // the policy's text
	userAgent string          // the platform's own field for it
}

var errHuntNoProgram = errors.New("program not found")

// loadHuntProgram reads a program's scope and policy. It fails rather than
// return a scope whose exclusions could not be read.
func loadHuntProgram(platform, handle string) (*huntProgram, error) {
	if !validProgramRef(strings.ToLower(strings.TrimSpace(platform)), handle) {
		return nil, errHuntNoProgram
	}
	id := huntProgramIDOf(platform, handle)
	p := &huntProgram{id: id}
	state, listed := "", false
	for _, s := range huntProgramList() {
		if id.is(s.Platform, s.Handle) {
			listed = true
			p.Name, p.URL = firstNonEmptyStr(p.Name, s.Name), firstNonEmptyStr(p.URL, s.URL)
			state = firstNonEmptyStr(state, s.SubmissionState)
		}
	}
	p.Inactive = id.inactive(state)
	own, byHand := id.own(), huntHasFold(id.platforms, importedPlatform)
	var err error
	if p.removed, err = removedScopeOf(own, id.Handle); err != nil {
		return nil, err
	}
	// The platform's own entries first: they count where a copy has the same one.
	plats := slices.Clone(id.platforms)
	if i := slices.Index(plats, own); i > 0 {
		plats = slices.Insert(slices.Delete(plats, i, i+1), 0, own)
	}
	fromPlatform := func(list []db.ProgramScopeAsset) {
		for _, a := range list {
			if a.Platform != own {
				continue
			}
			p.source, p.seenBy = own, a.Accounts
			if at := time.Unix(a.LastSeenAt, 0); p.readAt.IsZero() || at.Before(p.readAt) {
				p.readAt = at
			}
		}
	}

	seenIn, seenOut := map[string]bool{}, map[string]bool{}
	add := func(list *[]db.ProgramScopeAsset, seen map[string]bool, a db.ProgramScopeAsset) {
		k := db.ProgramScopeAssetKey(a)
		if a.Asset == "" || seen[k] {
			return
		}
		seen[k] = true
		*list = append(*list, a)
	}
	var out []db.ProgramScopeAsset
	for _, plat := range plats {
		list, err := db.ListProgramOutOfScopeAssets(plat, id.Handle)
		if err != nil {
			return nil, err
		}
		out = append(out, list...)
	}
	fromPlatform(out)
	p.pages = map[string]bool{}
	patterns := map[string][]string{} // "*.acme.com", as a read has it in the catalog → "api-*.acme.com"
	for i := range out {
		out[i].TypeClass = db.ProgramAssetClass(out[i]) // rows of earlier versions have the platform's
		a := out[i]
		h, path, _, mid := huntAssetHost(a.Asset)
		if t, ok := scopemod.ParseTarget(a.Asset); ok && mid && a.Platform == own && huntAssetIsWeb(a) {
			patterns["*."+t.Host] = append(patterns["*."+t.Host], h)
		}
		if path != "" && huntAssetIsWeb(a) {
			p.pages[huntPageKey(a.Platform, a)] = true
		}
	}
	for _, a := range out {
		if p.miscopied(a) {
			continue
		}
		add(&p.Out, seenOut, a)
		p.Name, p.URL = firstNonEmptyStr(p.Name, a.ProgramName), firstNonEmptyStr(p.URL, a.ProgramURL)
	}
	rows, err := db.CatalogProgramsNamed(id.Handle)
	if err != nil {
		return nil, err
	}
	var catalogIn []db.ProgramScopeAsset
	read := !bbcatalog.CanRefresh(own)
	for _, r := range rows {
		plat, _ := catalogPlatform(r.Source, r.Handle, r.URL)
		if !id.is(plat, r.Handle) && !id.is(r.Source, r.Handle) {
			continue
		}
		listed = true
		if r.Source == own {
			p.source, read = own, read || r.Changed > 0
			if st := pauseNormalize(r.Status); p.Inactive == "" && (st == "paused" || st == "closed") {
				p.Inactive = st
			}
		}
		byHand = byHand || strings.HasPrefix(r.Source, db.ManualCatalogSource)
		p.Name, p.URL = firstNonEmptyStr(p.Name, r.Company), firstNonEmptyStr(p.URL, r.URL)
		doms, err := db.CatalogDomainsOf(r.ID)
		if err != nil {
			return nil, err
		}
		for _, d := range doms {
			a := db.ProgramScopeAsset{Platform: r.Source, Handle: r.Handle, Asset: d.Domain, AssetType: "url", TypeClass: db.ProgramAssetWeb,
				InScope: d.InScope, LastSeenAt: r.Changed}
			if d.InScope {
				catalogIn = append(catalogIn, a)
			} else if !p.pages[huntPageKey(r.Source, a)] && (r.Source != own || patterns[d.Domain] == nil) {
				add(&p.Out, seenOut, a)
			}
		}
	}
	var in []db.ProgramScopeAsset
	for _, plat := range plats {
		list, err := db.AllProgramInScopeAssets(plat, id.Handle)
		if err != nil {
			return nil, err
		}
		in = append(in, list...)
	}
	fromPlatform(in)
	if listed && !byHand {
		p.source = own
	}
	if !read {
		// A read stores the program in the catalog too. Without that its assets come from
		// the program watch, which notes what is in scope and nothing of what is excluded.
		p.readAt = time.Time{}
	}
	p.wrong = map[string]bool{}
	for _, a := range in {
		if s := strings.ToLower(strings.TrimSpace(a.Asset)); huntAssetIsWeb(a) && normalizeScopeEntry(s) == "" {
			p.wrong["*."+db.NormalizeCatalogHost(strings.ReplaceAll(s, "*.", ""))] = true
		}
	}
	for _, a := range in {
		if p.miscopied(a) {
			continue
		}
		// Listed both ways: out of scope wins, as in scope_check.
		if !seenOut[db.ProgramScopeAssetKey(a)] {
			add(&p.In, seenIn, a)
		}
		p.Name, p.URL = firstNonEmptyStr(p.Name, a.ProgramName), firstNonEmptyStr(p.URL, a.ProgramURL)
	}
	// The public catalog only fills in for a program the inventory lacks.
	if len(p.In) == 0 {
		for _, a := range catalogIn {
			if !p.miscopied(a) && !seenOut[db.ProgramScopeAssetKey(a)] {
				add(&p.In, seenIn, a)
			}
		}
	}
	if !listed && len(p.In) == 0 && len(p.Out) == 0 {
		return nil, errHuntNoProgram
	}
	for _, a := range p.reopened(own) {
		add(&p.Out, seenOut, a)
	}
	for _, domain := range slices.Sorted(maps.Keys(patterns)) {
		// What no rule can tell from the rest of the domain closes all of it.
		if slices.ContainsFunc(patterns[domain], func(h string) bool { return p.patternRule(h) == "" }) {
			add(&p.Out, seenOut, db.ProgramScopeAsset{Platform: own, Handle: id.Handle, Asset: domain, AssetType: "url", TypeClass: db.ProgramAssetWeb})
		}
	}
	p.Name = firstNonEmptyStr(p.Name, id.Handle)
	p.readPolicy()
	return p, nil
}

// miscopied tells a row of a copy that says something else than the program does: an
// asset the platform has removed since the copy was made, or an entry of the
// catalog's copy ("manual:h1") that the program has in full. The catalog knows hosts
// only: a page that is excluded became its whole host, a repository became all of
// GitHub, and "api-*.acme.com" once became "*.api-acme.com", which is somebody else's
// domain.
func (p *huntProgram) miscopied(a db.ProgramScopeAsset) bool {
	if p.removed.covers(a) {
		return true
	}
	if !strings.Contains(a.Platform, ":") {
		return false
	}
	host, path, _, _ := huntAssetHost(a.Asset)
	if a.InScope {
		return path == "" && scopemod.IsSharedSite(host) || p.wrong[strings.ToLower(strings.TrimSpace(a.Asset))]
	}
	return path == "" && p.pages[huntPageKey(a.Platform, a)]
}

// reopened are the hosts that the platform removed and a copy's wildcard covers. They
// stay closed, unless a wildcard of the platform's own covers them too.
func (p *huntProgram) reopened(own string) []db.ProgramScopeAsset {
	var out []db.ProgramScopeAsset
	for key := range p.removed.at {
		host, path, wild, mid := huntAssetHost(key)
		if host == "" || path != "" || mid {
			continue
		}
		closed := false
		for _, a := range p.In {
			if h, _, w, m := huntAssetHost(a.Asset); m || !huntAssetIsWeb(a) || !huntPatternCovers(h, w, host, wild) {
				continue
			}
			if a.Platform == own {
				closed = false
				break
			}
			closed = closed || p.removed.gone(key, a.LastSeenAt)
		}
		if closed {
			out = append(out, db.ProgramScopeAsset{Platform: own, Handle: p.id.Handle, Asset: key, AssetType: "url", TypeClass: db.ProgramAssetWeb})
		}
	}
	slices.SortFunc(out, func(a, b db.ProgramScopeAsset) int { return strings.Compare(a.Asset, b.Asset) })
	return out
}

func huntPageKey(source string, a db.ProgramScopeAsset) string {
	own, _, _ := strings.Cut(strings.ToLower(source), ":")
	a.InScope, a.AssetType = true, "url"
	return own + " " + db.ProgramScopeAssetKey(a)
}

func huntAssetNames(list []db.ProgramScopeAsset) []string {
	out := make([]string, 0, len(list))
	for _, a := range list {
		out = append(out, strings.TrimSpace(a.Asset))
	}
	return out
}

// huntProgramList is the Programs page's list plus the programs added by hand.
func huntProgramList() []ProgramSummary {
	payload, _ := loadProgramsCache()
	list := withImportedPrograms(append([]ProgramSummary(nil), payload.Programs...), "all")
	manual, err := db.ManualCatalogPrograms()
	if err != nil {
		log.Printf("[hunt-engine] list the programs added by hand: %v", err)
	}
	for _, m := range manual {
		platform, _ := catalogPlatform(m.Source, m.Handle, m.URL)
		id := huntProgramIDOf(platform, m.Handle)
		if slices.ContainsFunc(list, func(p ProgramSummary) bool { return id.is(p.Platform, p.Handle) }) {
			continue
		}
		list = append(list, ProgramSummary{Platform: platform, Handle: m.Handle, Name: m.Company, URL: m.URL, ScopeTargets: m.InScope})
	}
	return list
}

// searchHuntPrograms filters the Programs list; names that start with the text
// come first.
func searchHuntPrograms(q string, limit int) []map[string]any {
	q = strings.ToLower(strings.TrimSpace(q))
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	type hit struct {
		p    ProgramSummary
		rank int
	}
	var hits []hit
	for _, p := range huntProgramList() {
		name, handle := strings.ToLower(p.Name), strings.ToLower(p.Handle)
		switch {
		case !validProgramRef(p.Platform, p.Handle), p.Platform == externalPlatform: // to be added first
		case q == "":
			hits = append(hits, hit{p, 1})
		case handle == q || name == q:
			hits = append(hits, hit{p, 0})
		case strings.HasPrefix(handle, q) || strings.HasPrefix(name, q):
			hits = append(hits, hit{p, 1})
		case strings.Contains(handle, q) || strings.Contains(name, q):
			hits = append(hits, hit{p, 2})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].rank != hits[j].rank {
			return hits[i].rank < hits[j].rank
		}
		return strings.ToLower(hits[i].p.Name) < strings.ToLower(hits[j].p.Name)
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]map[string]any, 0, len(hits))
	for _, h := range hits {
		out = append(out, map[string]any{"platform": h.p.Platform, "handle": h.p.Handle, "name": firstNonEmptyStr(h.p.Name, h.p.Handle),
			"in_scope": h.p.ScopeTargets, "paused": huntProgramIDOf(h.p.Platform, h.p.Handle).inactive(h.p.SubmissionState) != ""})
	}
	return out
}

// readPolicy reads the program's own rules: what the platform publishes in fields,
// and the text of its policy.
func (p *huntProgram) readPolicy() {
	p.Notes = []string{}
	add := func(s string, max int) {
		s = strings.Join(strings.Fields(huntBareLine(s)), " ")
		if len(s) >= 8 && len(p.Notes) < huntNotesMax {
			p.Notes = appendUniqueStr(p.Notes, clipRunes(s, max))
		}
	}
	for _, plat := range p.id.platforms {
		if m, ok, err := db.GetProgramMetrics(plat, p.id.Handle); err == nil && ok {
			p.userAgent = firstNonEmptyStr(p.userAgent, strings.TrimSpace(m.UserAgent))
			if m.VPNRequired != nil && *m.VPNRequired {
				add("The program requires its VPN for testing", huntNoteLenMax)
			}
			if m.AccountAccess != "" {
				add("Accounts: "+m.AccountAccess, huntNoteLenMax)
			}
			if len(m.NonQualifying) > 0 {
				add("Not accepted: "+strings.Join(m.NonQualifying, "; "), huntListLenMax)
			}
		}
	}
	for _, plat := range p.id.platforms {
		if pol, ok, err := db.GetProgramPolicy(plat, p.id.Handle); err == nil && ok {
			p.policy += pol.Policy + "\n"
			for _, rule := range huntPolicyRules(pol.Policy) {
				add(rule, huntListLenMax+huntNoteLenMax)
			}
		}
	}
}

func clipRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// huntAssetIP reads an asset or target as an address or network.
func huntAssetIP(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		s = u.Hostname()
	} else if ap, err := netip.ParseAddrPort(s); err == nil {
		s = ap.Addr().String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// huntAssetRange reads an asset or target as the addresses from lo to hi: one
// address, a network, or a range such as "203.0.113.10-203.0.113.50" or
// "203.0.113.10-50".
func huntAssetRange(s string) (lo, hi netip.Addr, ok bool) {
	if p, ok := huntAssetIP(s); ok {
		return p.Addr(), huntLastAddr(p), true
	}
	from, to, cut := strings.Cut(strings.NewReplacer("–", "-", "—", "-").Replace(s), "-")
	from, to = strings.TrimSpace(from), strings.TrimSpace(to)
	lo, err := netip.ParseAddr(from)
	if !cut || err != nil {
		return lo, hi, false
	}
	if lo.Is4() && !strings.Contains(to, ".") {
		to = from[:strings.LastIndex(from, ".")+1] + to
	}
	hi, err = netip.ParseAddr(to)
	lo, hi = lo.Unmap(), hi.Unmap()
	if err != nil || lo.Zone()+hi.Zone() != "" || lo.BitLen() != hi.BitLen() || hi.Less(lo) {
		return lo, hi, false
	}
	return lo, hi, true
}

// huntLastAddr is the last address of p.
func huntLastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// huntRangeNets is the smallest list of networks that covers lo to hi and nothing
// else: at most 62 for IPv4 and 254 for IPv6.
func huntRangeNets(lo, hi netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for {
		p := netip.PrefixFrom(lo, lo.BitLen())
		for p.Bits() > 0 {
			up := netip.PrefixFrom(lo, p.Bits()-1)
			if up.Masked().Addr() != lo || hi.Less(huntLastAddr(up)) {
				break
			}
			p = up
		}
		out = append(out, p)
		last := huntLastAddr(p)
		if !last.Less(hi) {
			return out
		}
		lo = last.Next()
	}
}

// huntAssetHost splits an asset into its host part and path. mid is true when a
// wildcard sits anywhere but in front ("api-*.example.com").
func huntAssetHost(asset string) (host, path string, wild, mid bool) {
	s := strings.ToLower(strings.TrimSpace(asset))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s, path = s[:i], s[i:]
	}
	if strings.Trim(path, "/*") == "" {
		path = ""
	}
	if strings.Contains(strings.TrimPrefix(s, "*."), "*") {
		return s, path, false, true
	}
	wild = strings.HasPrefix(s, "*.")
	return db.NormalizeCatalogHost(s), path, wild, false
}

// huntAssetIsWeb reports whether the entry says which hosts a hunt may or may not reach.
// A page in scope on a site of many, such as a repository on GitHub, does not: the
// scope guard opens hosts, so all of GitHub would be open to the hunt.
func huntAssetIsWeb(a db.ProgramScopeAsset) bool {
	if a.TypeClass != db.ProgramAssetWeb && a.TypeClass != "" && a.TypeClass != db.ProgramAssetAPI {
		return false
	}
	host, path, _, mid := huntAssetHost(a.Asset)
	return !a.InScope || mid || path == "" || !scopemod.IsSharedSite(host)
}

// verdict is scope_check for one program: "in", "out" or "unknown". Only this
// program's own entries count, and an exclusion always wins.
func (p *huntProgram) verdict(target string) string { return p.judge(target, true) }

// allowed returns the program's own in-scope entries that no exclusion covers.
func (p *huntProgram) allowed() []string {
	// Reading the inventory for each of 3,000 hosts took 37 seconds. The
	// exclusions are already here; only one with a wildcard in the middle
	// ("api-*.example.com") is matched there.
	ask := slices.ContainsFunc(p.Out, func(a db.ProgramScopeAsset) bool {
		_, _, _, mid := huntAssetHost(a.Asset)
		return mid && huntAssetIsWeb(a)
	})
	var out []string
	for _, a := range p.In {
		if p.judge(a.Asset, ask) != "out" {
			out = append(out, strings.TrimSpace(a.Asset))
		}
	}
	return out
}

// reachable sorts entries of the scope: what a hunt can send a request to, what the
// program says in words, and the rest, which is apps, repositories and programs to
// install. A list with nothing to reach stays as it is.
func (p *huntProgram) reachable(entries []string) (reach, said, rest []string) {
	kind := map[string]db.ProgramScopeAsset{}
	for _, a := range p.In {
		kind[strings.TrimSpace(a.Asset)] = a
	}
	for _, e := range entries {
		a, listed := kind[e]
		host, path, wild, _ := huntAssetHost(e)
		_, _, isRange := huntAssetRange(e)
		web := !listed || huntAssetIsWeb(a)
		switch {
		case isRange || host != "" && web:
			reach = append(reach, e)
		case !web && a.TypeClass != db.ProgramAssetOther:
			rest = append(rest, e)
		case host != "" && path == "" && !strings.Contains(e, " ") && p.whole(host, wild):
			// Another spelling of an entry that is here already.
		default:
			said = append(said, e)
		}
	}
	if len(reach) == 0 {
		return entries, nil, nil
	}
	return reach, said, rest
}

// whole reports whether the scope lists all of host (all below it when wild), not
// only single addresses.
func (p *huntProgram) whole(host string, wild bool) bool {
	return slices.ContainsFunc(p.In, func(a db.ProgramScopeAsset) bool {
		h, path, w, mid := huntAssetHost(a.Asset)
		return !mid && h != "" && path == "" && huntAssetIsWeb(a) && huntPatternCovers(h, w, host, wild)
	})
}

var huntCoveringAssets = db.ProgramScopeAssetsCoveringHost // tests count the calls

// judge is verdict. Without inventory it only tells "out", and not for an
// exclusion with a wildcard in the middle.
func (p *huntProgram) judge(target string, inventory bool) string {
	raw := strings.ToLower(strings.TrimSpace(target))
	if raw == "" {
		return "unknown"
	}
	for _, a := range p.Out {
		if strings.ToLower(strings.TrimSpace(a.Asset)) == raw {
			return "out"
		}
	}
	if lo, hi, ok := huntAssetRange(raw); ok {
		covers := func(a db.ProgramScopeAsset) bool {
			from, to, ok := huntAssetRange(a.Asset)
			return ok && from.BitLen() == lo.BitLen() && !lo.Less(from) && !to.Less(hi)
		}
		// Excluded addresses inside a network do not exclude the rest of it. Their block
		// rules keep them closed, as with an excluded host below "*.example.com".
		if slices.ContainsFunc(p.Out, covers) {
			return "out"
		}
		if slices.ContainsFunc(p.In, covers) {
			return "in"
		}
		return "unknown"
	}
	host, path, wild, mid := huntAssetHost(raw)
	if mid || host == "" {
		// Not one host: only an entry the program lists word for word.
		for _, a := range p.In {
			if strings.ToLower(strings.TrimSpace(a.Asset)) == raw {
				return "in"
			}
		}
		return "unknown"
	}
	for _, a := range p.Out {
		h, exPath, w, m := huntAssetHost(a.Asset)
		if !huntAssetIsWeb(a) || h == "" {
			continue
		}
		switch {
		case m, exPath != "" && !huntPathUnder(path, exPath):
		case huntPatternCovers(h, w, host, wild):
			return "out"
		}
	}
	if !inventory {
		return "unknown"
	}
	var rows []db.ProgramScopeAsset
	if !wild {
		var err error
		if rows, err = huntCoveringAssets(host); err != nil {
			return "unknown"
		}
	}
	in := false
	for _, r := range rows {
		if !p.id.is(r.Platform, r.Handle) || p.miscopied(r) {
			continue
		}
		if !r.InScope {
			// An excluded path does not exclude the whole host.
			if _, exPath, _, _ := huntAssetHost(r.Asset); exPath == "" || huntPathUnder(path, exPath) {
				return "out"
			}
			continue
		}
		in = true
	}
	if in {
		return "in"
	}
	for _, a := range p.In {
		if strings.ToLower(strings.TrimSpace(a.Asset)) == raw {
			return "in" // an app or repository, listed word for word
		}
		h, inPath, w, m := huntAssetHost(a.Asset)
		if m || h == "" || !huntAssetIsWeb(a) {
			continue
		}
		if huntPatternCovers(h, w, host, wild) && (inPath == "" || path == "" || huntPathUnder(path, inPath)) {
			return "in"
		}
	}
	return "unknown"
}

// huntPathUnder reports whether path is prefix or below it.
func huntPathUnder(path, prefix string) bool {
	prefix = strings.TrimRight(strings.TrimSuffix(prefix, "*"), "/")
	return path == prefix || strings.HasPrefix(path, prefix+"/") || strings.HasPrefix(path, prefix+"?")
}

// huntPatternCovers reports whether pattern host h (a wildcard when w) covers
// host (itself a wildcard when hostWild). "*.x" does not cover x.
func huntPatternCovers(h string, w bool, host string, hostWild bool) bool {
	if w {
		return strings.HasSuffix(host, "."+h) || (hostWild && host == h)
	}
	return !hostWild && host == h
}

// huntRule is one of the engine's task-level intercept rules.
type huntRule struct {
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

// huntGrant is one engine scope row: traffic the task may send without asking.
type huntGrant struct { // comes back with a search too (huntRecordAsk.Scope)
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
	Use    string `json:"use,omitempty"` // of focusGrants; "" = both
}

const (
	huntReach = "reach" // may be reached, but is not part of what the hunt has to cover
	huntCount = "count" // is part of it, but opens nothing
)

// huntGranted starts the reason of what engineScope grants for the program.
const huntGranted = "in scope"

// engineScope translates the program's scope into the engine's rules. What the
// engine cannot express exactly is narrowed, never widened, and said in words.
func (p *huntProgram) engineScope() (rules []huntRule, grants []huntGrant, words []string) {
	seen := map[string]bool{}
	rule := func(action, kind, pattern, note string) {
		k := action + kind + pattern
		if !seen[k] {
			seen[k] = true
			rules = append(rules, huntRule{Enabled: true, Action: action, Kind: kind, Pattern: pattern, Note: note})
			return
		}
		// One rule can stand for several patterns, or for a wildcard that covers them. The
		// engine reads in the note which hosts are listed (listsHost in artex/server).
		i := slices.IndexFunc(rules, func(r huntRule) bool { return r.Action+r.Kind+r.Pattern == k })
		if was, ok := strings.CutSuffix(rules[i].Note, " (AutoAR)"); ok && strings.HasPrefix(was, "covers ") {
			if also, ok := strings.CutPrefix(note, "covers "); ok {
				note = was + ", " + also
			}
			rules[i].Note = note
		}
	}
	var hosts, wilds []string
	// noDomain leaves out a name that the engine refuses, and with it the hunt.
	noDomain := func(h string, a db.ProgramScopeAsset, note string) bool {
		last := h[strings.LastIndex(h, ".")+1:]
		if !strings.Contains(h, "..") && strings.Trim(last, "0123456789") != "" {
			return false
		}
		words = append(words, "No rule stands for this entry, which is "+note+": "+a.Asset)
		return true
	}
	// blockHost blocks the addresses in which h follows lead, "://" (h itself) or
	// "." (everything below h). The engine finds that text anywhere in an address,
	// so with acme.com.br in scope a rule for acme.com names what follows the host.
	blockHost := func(lead, h, note string) {
		longer := func(x string) bool {
			at := lead + x
			return strings.Contains(at, lead+h) && !strings.HasSuffix(at, lead+h)
		}
		if !slices.ContainsFunc(hosts, longer) && !(lead == "." && slices.ContainsFunc(wilds, longer)) {
			rule("block", "fuzzy_url", lead+h, note)
			return
		}
		rule("block", "fuzzy_url", lead+h+"/", note)
		rule("block", "fuzzy_url", lead+h+":", note)
	}
	for _, a := range p.In {
		const note = huntGranted + " (AutoAR)"
		if lo, hi, ok := huntAssetRange(a.Asset); ok {
			for _, ip := range huntRangeNets(lo, hi) {
				if ip.IsSingleIP() {
					rule("allow", "exact_ip", ip.Addr().String(), note)
					grants = append(grants, huntGrant{Kind: "ip", Value: ip.Addr().String(), Reason: note})
				} else {
					rule("allow", "cidr", ip.String(), note)
					grants = append(grants, huntGrant{Kind: "cidr", Value: ip.String(), Reason: note})
				}
			}
			continue
		}
		if !huntAssetIsWeb(a) {
			continue
		}
		h, path, w, m := huntAssetHost(a.Asset)
		if path != "" && !m && h != "" {
			if p.whole(h, w) {
				words = append(words, "All of "+h+" is in scope, not only "+a.Asset+", except what is listed as out of scope")
			} else {
				words = append(words, "On "+h+" only this address and what is below it is listed in scope: "+a.Asset)
			}
		}
		switch {
		case m:
			// No engine rule matches a wildcard in the middle, so nothing under it
			// is granted: the operator approves each host.
			if _, parent, ok := strings.Cut(h[strings.LastIndex(h, "*"):], "."); ok && db.NormalizeCatalogHost(parent) != "" {
				kind, pattern := "domain_suffix", db.NormalizeCatalogHost(parent)
				if p.lists(pattern) {
					// That rule would make the scope guard open all below a host
					// that is listed alone (buildScopePolicy in artex/server).
					kind, pattern = "fuzzy_domain", "."+pattern
				}
				rule("allow", kind, pattern, "covers "+h+" (AutoAR)")
			}
			words = append(words, "Of the hosts under this pattern only the ones that match it are in scope: "+h)
		case h == "", noDomain(h, a, note):
		case w:
			wilds = appendUniqueStr(wilds, h)
			rule("allow", "domain_suffix", h, note)
		default:
			hosts = appendUniqueStr(hosts, h)
			rule("allow", "exact_domain", h, note)
		}
	}
	under := func(h string, list []string) bool {
		for _, w := range list {
			if strings.HasSuffix(h, "."+w) {
				return true
			}
		}
		return false
	}
	for _, w := range wilds {
		kind := "subdomain"
		if root, _, ok := utils.ParseSubdomainAndRoot(w); ok && root == w {
			kind = "root_domain"
		}
		if !under(w, wilds) {
			grants = append(grants, huntGrant{Kind: kind, Value: w, Reason: huntGranted + ": *." + w})
		}
		if !huntHasFold(hosts, w) {
			words = append(words, w+" itself is not listed in scope, only its subdomains are")
			if !under(w, wilds) {
				// The engine's domain_suffix rule covers w too.
				blockHost("://", w, "only its subdomains are in scope (AutoAR)")
			}
		}
	}
	for _, h := range hosts {
		if !under(h, wilds) && !huntHasFold(wilds, h) {
			grants = append(grants, huntGrant{Kind: "subdomain", Value: h, Reason: huntGranted + ": " + h})
		}
	}

	for _, a := range p.Out {
		const note = "out of scope (AutoAR)"
		if lo, hi, ok := huntAssetRange(a.Asset); ok {
			for _, ip := range huntRangeNets(lo, hi) {
				if ip.IsSingleIP() {
					rule("block", "exact_ip", ip.Addr().String(), note)
				} else {
					rule("block", "cidr", ip.String(), note)
				}
			}
			continue
		}
		if !huntAssetIsWeb(a) {
			continue
		}
		h, path, w, m := huntAssetHost(a.Asset)
		switch {
		case m:
			// The constraint names the pattern either way.
			if text := p.patternRule(h); strings.HasPrefix(text, "://") {
				rule("block", "fuzzy_url", text, note)
			} else if text != "" {
				rule("block", "fuzzy_domain", text, note)
			}
		case h == "", noDomain(h, a, note):
		case path != "":
			rule("block", "fuzzy_url", h+strings.TrimRight(strings.TrimSuffix(path, "*"), "/"), note)
		case w && huntHasFold(hosts, h):
			// The host itself is in scope, everything below it is not.
			blockHost(".", h, note)
		case w:
			rule("block", "domain_suffix", h, note)
		case huntParentOf(h, hosts, wilds):
			// An exact block on a parent domain would also stop its in-scope
			// subdomains, so only addresses on the host itself are blocked.
			blockHost("://", h, note)
		default:
			rule("block", "exact_domain", h, note)
		}
	}
	return rules, grants, words
}

// focusGrants makes targets all that a hunt has to cover. What else the program's scope opens
// stays open, such as the API or the sign-in of a target. Nothing more opens: a target under
// none of the grants is only counted, and the operator approves its first request.
func (p *huntProgram) focusGrants(grants []huntGrant, targets []string) []huntGrant {
	var out []huntGrant
	add := func(kind, value string, open bool) {
		g := huntGrant{Kind: kind, Value: value, Reason: huntGranted + ": the target of this hunt"}
		if !open {
			g.Use = huntCount
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	granted := func(kind, value string) bool {
		return slices.ContainsFunc(grants, func(g huntGrant) bool { return g.Kind == kind && g.Value == value })
	}
	for _, t := range targets {
		if lo, hi, ok := huntAssetRange(t); ok {
			for _, ip := range huntRangeNets(lo, hi) {
				kind, value := "cidr", ip.String()
				if ip.IsSingleIP() {
					kind, value = "ip", ip.Addr().String()
				}
				add(kind, value, granted(kind, value) || slices.ContainsFunc(grants, func(g huntGrant) bool {
					net, err := netip.ParsePrefix(g.Value)
					return err == nil && net.Bits() <= ip.Bits() && net.Contains(ip.Addr())
				}))
			}
			continue
		}
		host, _, wild, mid := huntAssetHost(t)
		switch {
		case mid || host == "":
		case !wild:
			add("exact_host", host, p.whole(host, false) || p.lists(host))
		default:
			kind := "subdomain"
			if root, _, ok := utils.ParseSubdomainAndRoot(host); ok && root == host {
				kind = "root_domain"
			}
			add(kind, host, granted(kind, host) || p.whole(host, true))
		}
	}
	if len(out) == 0 {
		return grants // no target to count by itself
	}
	for _, g := range grants {
		if !slices.ContainsFunc(out, func(own huntGrant) bool { return own.Kind == g.Kind && own.Value == g.Value }) {
			g.Use = huntReach
			out = append(out, g)
		}
	}
	return out
}

// patternHostRules are rules for the single hosts of a pattern such as "api-*.agency.gov" next to
// "agency.gov": the targets, and what AutoAR knows. The engine's built-in rules close government
// and education sites, but for the names in a hunt's allow rules, and engineScope can give such a
// pattern no rule that names a host. The scope guard opens nothing for such a rule: the operator
// approves each host, as everywhere under a pattern.
func (p *huntProgram) patternHostRules(rules []huntRule, targets []string) []huntRule {
	var domains []string
	named := newHuntHosts(nil)
	for _, r := range rules {
		switch {
		case r.Action != "allow":
		case r.Kind == "fuzzy_domain":
			domains = appendUniqueStr(domains, utils.RootDomain(strings.TrimPrefix(r.Pattern, ".")))
		case r.Kind == "exact_domain":
			named.add(r.Pattern)
		case r.Kind == "domain_suffix":
			named.add("*." + r.Pattern)
		}
	}
	if len(domains) == 0 {
		return nil
	}
	inScope := p.inScope()
	var first, rest []huntRule
	add := func(host string, list *[]huntRule) {
		if (strings.Contains(host, ".gov") || strings.Contains(host, ".edu")) && !named.has(host) && inScope(host) {
			named.add(host)
			*list = append(*list, huntRule{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: host, Note: "in scope (AutoAR)"})
		}
	}
	for _, t := range targets {
		if host, _, wild, mid := huntAssetHost(t); !wild && !mid {
			add(host, &first)
		}
	}
	if err := db.HostsUnder(domains, func(h db.KnownHost) {
		if h.IsLive {
			add(h.Subdomain, &first)
		} else {
			add(h.Subdomain, &rest)
		}
	}); err != nil {
		log.Printf("[hunt-engine] read the hosts of %s: %v", p.label(), err)
	}
	first = append(first, rest...)
	return first[:min(len(first), huntPatternHostsMax)]
}

// patternRule is the text to block for an excluded pattern such as "api-*.acme.com": a
// fixed part of it, anywhere in a name, or else the part in front of the wildcard at the
// start of a name ("://api-"). "" when each would also stop what is listed.
func (p *huntProgram) patternRule(pattern string) string {
	hits := func(test func(host string, wild bool) bool) bool {
		return slices.ContainsFunc(p.In, func(a db.ProgramScopeAsset) bool {
			host, _, wild, mid := huntAssetHost(a.Asset)
			return host != "" && !mid && huntAssetIsWeb(a) && test(host, wild)
		})
	}
	parts := strings.Split(pattern, "*")
	for _, part := range parts {
		if len(part) >= 3 && !hits(func(host string, _ bool) bool { return strings.Contains("."+host, part) }) {
			return part
		}
	}
	if len(parts[0]) >= 3 && !hits(func(host string, wild bool) bool { return !wild && strings.HasPrefix(host, parts[0]) }) {
		return "://" + parts[0]
	}
	return ""
}

// huntParentOf reports whether an in-scope entry sits at or below h.
func huntParentOf(h string, hosts, wilds []string) bool {
	for _, x := range hosts {
		if strings.HasSuffix(x, "."+h) {
			return true
		}
	}
	for _, x := range wilds {
		if x == h || strings.HasSuffix(x, "."+h) {
			return true
		}
	}
	return false
}
