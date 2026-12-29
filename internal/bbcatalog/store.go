package bbcatalog

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/hackerone"
	"github.com/h0tak88r/AutoAR/internal/logger"
	scopemod "github.com/h0tak88r/AutoAR/internal/scanner/scope"
	bbscope "github.com/sw33tLie/bbscope/pkg/scope"
)

// noEntry are the marks bbscope left in the inventory for a program without a
// scope to read. They are not assets.
var noEntry = map[string]bool{"": true, "NO_IN_SCOPE_TABLE": true, "2FA_REQUIRED": true}

// StoreProgram stores one program's complete scope, in and out, in the catalog
// and the inventory. An answer without any entry for a program that has some is
// not a complete read: it is refused and the program keeps what it has.
func StoreProgram(code string, p Program) error {
	handle := p.handle()
	if handle == "" {
		return fmt.Errorf("no program in %q", p.Url)
	}
	entry := catalogEntry(code, p)
	p.OutOfScope = oneHostEach(p.OutOfScope)
	var assets []db.ProgramScopeAsset
	add := func(elements []bbscope.ScopeElement, inScope bool) {
		for _, el := range elements {
			target := strings.TrimSpace(el.Target)
			// Postgres indexes at most 2,700 bytes; what is longer is a sentence.
			target = strings.ToValidUTF8(target[:min(len(target), 2000)], "")
			if !noEntry[target] {
				assets = append(assets, db.ProgramScopeAsset{ProgramName: entry.Company, ProgramURL: entry.URL,
					Asset: target, AssetType: el.Category, InScope: inScope})
			}
		}
	}
	add(p.InScope, true)
	add(p.OutOfScope, false)
	if len(assets) == 0 {
		if had, err := hasScope(code, handle); err != nil {
			return err
		} else if had {
			return errors.New("the answer has no scope at all; the program keeps the scope of its last read")
		}
	}
	var domains []db.CatalogDomain
	for _, e := range scopemod.CatalogEntries(p.ProgramData) {
		domains = append(domains, db.CatalogDomain{Domain: e.Domain, InScope: e.InScope})
	}
	// The inventory first: it says what the hosts of the catalog leave out.
	if err := db.ReplaceProgramScopeFor(code, handle, assets); err != nil {
		return err
	}
	return db.SaveCatalogProgram(entry, domains)
}

// oneHostEach makes an entry of every host in one that lists several and says nothing
// else ("blog.acme.com, careers.acme.com"): no rule and no look-up takes such a list.
func oneHostEach(entries []bbscope.ScopeElement) []bbscope.ScopeElement {
	var out []bbscope.ScopeElement
	for _, e := range entries {
		names := strings.FieldsFunc(e.Target, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
		if slices.ContainsFunc(names, func(name string) bool {
			t, ok := scopemod.ParseTarget(strings.TrimRight(name, "/*"))
			return !ok || t.HasPath && !t.IsIP
		}) {
			names = []string{e.Target}
		}
		for _, name := range names {
			e.Target = name
			out = append(out, e)
		}
	}
	return out
}

// StoreHackerOne is StoreProgram for a scope the H1 sweep read.
func StoreHackerOne(handle string, assets []hackerone.Asset) error {
	p := programAt("https://hackerone.com/" + handle)
	p.setH1(assets)
	return StoreProgram("h1", p)
}

func (p *Program) setH1(assets []hackerone.Asset) {
	for _, a := range assets {
		el := bbscope.ScopeElement{Target: a.Identifier, Category: a.Type}
		if a.InScope {
			p.InScope = append(p.InScope, el)
		} else {
			p.OutOfScope = append(p.OutOfScope, el)
		}
	}
}

// hasScope reports whether anything of the program's scope is stored.
func hasScope(code, handle string) (bool, error) {
	in, err := db.AllProgramInScopeAssets(code, handle)
	if err != nil {
		return false, err
	}
	out, err := db.ListProgramOutOfScopeAssets(code, handle)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(append(in, out...), func(a db.ProgramScopeAsset) bool { return !noEntry[a.Asset] }) {
		return true, nil
	}
	rows, err := db.CatalogProgramsNamed(handle)
	for _, r := range rows {
		if r.Source != code {
			continue
		}
		if doms, err := db.CatalogDomainsOf(r.ID); err != nil || len(doms) > 0 {
			return len(doms) > 0, err
		}
	}
	return false, err
}

// Listed is one program with the accounts that see it.
type Listed struct {
	Handle string
	seenBy []sighting
}

type sighting struct {
	account *accounts.Account
	program Program
}

// ListPrograms asks every account of a platform which programs it sees and
// stores that: the account labels of each program, and a program that no account
// sees any more leaves the catalog and the current inventory. That needs the
// complete list of every account, and no fewer than half of the programs stored.
func ListPrograms(code string, res *SyncResult) []*Listed {
	accts := accounts.For(code)
	if len(accts) == 0 {
		return nil
	}
	var programs []*Listed
	byHandle, failed := map[string]*Listed{}, map[string]bool{}
	for i := range accts {
		a := &accts[i]
		list, err := platforms[code].list(a)
		if err == nil && len(list) == 0 {
			err = errors.New("the platform lists no program for this account")
		}
		if err != nil {
			failed[strings.ToLower(visibilityName(*a))] = true
			res.fail("%s/%s: the list of programs: %v", code, visibilityName(*a), err)
		}
		for _, p := range list {
			key := strings.ToLower(p.handle())
			if key == "" {
				continue
			}
			l := byHandle[key]
			if l == nil {
				l = &Listed{Handle: p.handle()}
				byHandle[key], programs = l, append(programs, l)
			}
			if len(l.seenBy) == 0 || l.seenBy[len(l.seenBy)-1].account != a { // once per account
				l.seenBy = append(l.seenBy, sighting{a, p})
			}
		}
	}
	if err := db.UpdateProgramAccounts(code, func(stored map[string][]string) {
		// An account whose list did not come back keeps the programs it had.
		for handle, labels := range stored {
			stored[handle] = slices.DeleteFunc(slices.Clone(labels), func(l string) bool { return !failed[strings.ToLower(l)] })
		}
		for _, l := range programs {
			for _, s := range l.seenBy {
				stored[l.Handle] = append(stored[l.Handle], visibilityName(*s.account))
			}
		}
	}); err != nil {
		res.fail("%s: storing which account sees which program: %v", code, err)
	}
	if err := noteListed(code, programs, res); err != nil {
		res.fail("%s: %v", code, err)
	}
	if len(failed) == 0 {
		if err := removeUnlisted(code, byHandle, res); err != nil {
			res.fail("%s: %v", code, err)
		}
	}
	return programs
}

// noteListed keeps the state of every listed program in the catalog, and the program
// itself when its scope cannot be read: the platforms hide that of many paused programs,
// and those are looked up by name all the same.
func noteListed(code string, programs []*Listed, res *SyncResult) error {
	catalog, err := db.CatalogProgramsBySource(code)
	if err != nil {
		return err
	}
	stored, err := db.ProgramScopeReads(code)
	if err != nil {
		return err
	}
	known := map[string]db.CatalogProgram{}
	for handle, p := range catalog {
		known[strings.ToLower(handle)] = p
	}
	for _, l := range programs {
		p, key := l.seenBy[0].program, strings.ToLower(l.Handle)
		was, ok := known[key]
		switch {
		case !ok:
			err = db.NoteCatalogProgram(catalogEntry(code, p))
		case p.Status != "" && p.Status != was.Status:
			err = db.SetCatalogProgramStatus(code, l.Handle, p.Status)
			if code == "it" { // the program watch tells it of the other platforms
				res.changed(code, was, stored[key], "went from "+was.Status+" to "+p.Status+".")
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// catalogEntry is a program's row in the catalog, without its hosts.
func catalogEntry(code string, p Program) db.CatalogProgram {
	return db.CatalogProgram{Source: code, Company: titleize(p.handle()), Handle: p.handle(),
		URL: scopemod.PublicProgramURL(p.Url), OffersBounty: true, Status: p.Status}
}

// removeUnlisted takes the programs that are in no account's list any more out of
// the catalog and marks their assets removed.
func removeUnlisted(code string, listed map[string]*Listed, res *SyncResult) error {
	stored, err := db.ProgramScopeReads(code)
	if err != nil {
		return err
	}
	catalog, err := db.CatalogProgramsBySource(code)
	if err != nil {
		return err
	}
	have := map[string]db.CatalogProgram{}
	for handle := range stored {
		have[handle] = db.CatalogProgram{Handle: handle, Company: handle}
	}
	for handle, p := range catalog {
		have[strings.ToLower(handle)] = p
	}
	if !replaceAllowed(len(have), len(listed)) {
		return fmt.Errorf("the accounts list %d program(s) and %d are stored; none was removed (CATALOG_SYNC_FORCE=true overrides)", len(listed), len(have))
	}
	for handle, p := range have {
		if listed[handle] != nil {
			continue
		}
		res.changed(code, p, stored[handle], "is gone, or none of your accounts sees it any more.")
		if err := db.ReplaceProgramScopeFor(code, handle, nil); err != nil {
			return err
		}
		if err := db.DeleteCatalogProgram(code, handle); err != nil {
			return err
		}
	}
	return nil
}

// syncPlatform reads every program of a platform, the one read longest ago first,
// and stores each as soon as it is read: a sync that is killed loses only what it
// did not get to, and that comes first the next time.
func syncPlatform(code string, res *SyncResult) {
	programs := ListPrograms(code, res)
	stored, err := db.ProgramScopeReads(code)
	if err != nil {
		res.fail("%s: %v", code, err)
		return
	}
	of := func(l *Listed) db.ProgramScopeRead { return stored[strings.ToLower(l.Handle)] }
	sort.SliceStable(programs, func(i, j int) bool { return of(programs[i]).ReadAt < of(programs[j]).ReadAt })

	fails := map[*accounts.Account]int{} // in a row; accountDone: not asked again in this sync
	failed, had, got := 0, 0, 0
	store := func(p Program) {
		if err := StoreProgram(code, p); err != nil {
			failed++
			logger.GetLogger().Warnf("[CATALOG-SYNC] %s %s: %v", code, p.handle(), err)
			return
		}
		res.Sources[code]++
		res.Programs++
		res.Domains += len(p.InScope) + len(p.OutOfScope)
	}
	var held []*Listed
	for _, l := range programs {
		p, ok := readListed(code, l, fails)
		if !ok {
			failed++
			continue
		}
		before, now := of(l).Assets, len(p.InScope)+len(oneHostEach(p.OutOfScope))
		had, got = had+before, got+now
		if now > 0 && !replaceAllowed(before, now) {
			held = append(held, l) // believed when the platform as a whole did not shrink like that
			continue
		}
		store(p)
	}
	if replaceAllowed(had, got) {
		for _, l := range held { // read again: a hunt may have stored a newer scope since
			if p, ok := readListed(code, l, fails); ok {
				store(p)
			} else {
				failed++
			}
		}
	} else if len(held) > 0 {
		failed += len(held)
		logger.GetLogger().Warnf("[CATALOG-SYNC] %s: %d assets read where %d are stored; %d program(s) that shrank keep what they had (CATALOG_SYNC_FORCE=true overrides)", code, got, had, len(held))
	}
	if failed > 0 {
		res.fail("%s: %d of %d programs could not be read and keep the scope of their last read (the log names them)", code, failed, len(programs))
	}
}

const accountDone = 5

// readListed reads a program's scope with the first account that can. Only a failure that
// the next program would meet as well counts against the account: programs that can never
// be read (terms to accept, a scope that is hidden) have the oldest scope of all and come
// first in every sync, so they must not keep it from the others.
func readListed(code string, l *Listed, fails map[*accounts.Account]int) (Program, bool) {
	for _, s := range l.seenBy {
		if fails[s.account] >= accountDone {
			continue
		}
		p := s.program
		err := platforms[code].scope(s.account, &p)
		if err == nil {
			fails[s.account] = 0
			return p, true
		}
		logger.GetLogger().Warnf("[CATALOG-SYNC] %s/%s %s: %v", code, visibilityName(*s.account), l.Handle, err)
		switch {
		case errors.Is(err, ErrToken) || errors.Is(err, bugcrowd.ErrWAF):
			fails[s.account] = accountDone
		case anyProgram(err):
			fails[s.account]++
		default:
			fails[s.account] = 0
		}
		if fails[s.account] >= accountDone {
			logger.GetLogger().Warnf("[CATALOG-SYNC] %s/%s: not asked again in this sync", code, visibilityName(*s.account))
		}
	}
	return Program{}, false
}

// AccountError is why an account could not read a program.
type AccountError struct {
	Account string
	Err     error
}

func (e *AccountError) Error() string { return e.Account + ": " + e.Err.Error() }
func (e *AccountError) Unwrap() error { return e.Err }

// CanRefresh reports whether AutoAR can read one program of this platform.
func CanRefresh(code string) bool { return platforms[code].scope != nil }

// RefreshProgram reads one program's scope from its platform now, with the first
// account that can, and stores it. ErrNotVisible means that the accounts which saw
// the program were told that it is not there, or all of them when none is known to
// have seen it; an *AccountError names the first account that got no such answer.
func RefreshProgram(code, handle string) error {
	accts := accounts.For(code)
	if len(accts) == 0 {
		return ErrNoAccount
	}
	rows, err := db.CatalogProgramsNamed(handle)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if r.Source == code {
			handle = r.Handle // the platform's own spelling
		}
	}
	// The accounts that see the program first.
	sees := programLabels(code, handle)
	if len(sees) == 0 { // in no list any more: those that saw it last
		if in, err := db.AllProgramInScopeAssets(code, handle); err != nil {
			return err
		} else if len(in) > 0 {
			sees = in[0].Accounts
		}
	}
	sort.SliceStable(accts, func(i, j int) bool {
		return slices.Contains(sees, visibilityName(accts[i])) && !slices.Contains(sees, visibilityName(accts[j]))
	})
	var failed *AccountError
	gone := false // for an account that saw it
	for i := range accts {
		a := &accts[i]
		p, err := platforms[code].find(a, handle)
		if err == nil {
			err = platforms[code].scope(a, &p)
		}
		if err == nil {
			err = StoreProgram(code, p)
		}
		if err == nil {
			return nil
		}
		logger.GetLogger().Warnf("[CATALOG-SYNC] %s/%s %s: %v", code, visibilityName(*a), handle, err)
		if errors.Is(err, ErrPaused) {
			if err := db.SetCatalogProgramStatus(code, handle, "paused"); err != nil {
				return err
			}
		}
		saw := slices.Contains(sees, visibilityName(*a))
		if errors.Is(err, ErrNotVisible) {
			gone = gone || saw
		} else if failed == nil && (saw || !gone) {
			failed = &AccountError{Account: visibilityName(*a), Err: err}
		}
	}
	if failed != nil {
		return failed
	}
	return ErrNotVisible
}

// replaceAllowed is the shrink guard: never replace a source with nothing,
// and never with fewer than half its current programs (partial fetch,
// expired account) unless CATALOG_SYNC_FORCE=true.
func replaceAllowed(prev, next int) bool {
	if next == 0 {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("CATALOG_SYNC_FORCE")), "true") {
		return true
	}
	return prev == 0 || next*2 >= prev
}

func replaceSource(code string, list []db.CatalogSourceProgram, res *SyncResult) bool {
	prev, err := db.CatalogSourceCount(code)
	if err != nil {
		res.fail("%s: count: %v", code, err)
		return false
	}
	if !replaceAllowed(prev, len(list)) {
		res.fail("%s: kept %d existing program(s) — new fetch had %d (empty or <50%% of previous; CATALOG_SYNC_FORCE=true overrides)", code, prev, len(list))
		return false
	}
	if err := db.ReplaceCatalogSource(code, list); err != nil {
		res.fail("%s: replace: %v", code, err)
		return false
	}
	res.Sources[code] = len(list)
	res.Programs += len(list)
	for _, p := range list {
		res.Domains += len(p.Domains)
	}
	return true
}

// handleFromURL derives a program handle from its platform URL: the last
// path segment, ignoring a trailing "detail" segment — Intigriti program URLs
// end in /programs/<company>/<handle>/detail, and taking "detail" collapsed
// every IT program into one catalog row.
func handleFromURL(u string) string {
	parsed, err := url.Parse(u)
	if err != nil {
		return ""
	}
	parts := strings.FieldsFunc(parsed.Path, func(r rune) bool { return r == '/' })
	if len(parts) > 1 && strings.EqualFold(parts[len(parts)-1], "detail") {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 {
		return strings.TrimPrefix(parsed.Host, "www.")
	}
	return parts[len(parts)-1]
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func titleize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
