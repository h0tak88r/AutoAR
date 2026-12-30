package codegraph

import (
	"cmp"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/codegraph/gitobj"
	"github.com/Autumn-27/artex/sourceintel"
)

// diffSide is a changed file on one side. The lists go by line, from 1.
type diffSide struct {
	ix      *Index
	f       *FileInfo // nil when the file is not there
	owner   []int     // the innermost function, -1 for none
	raw     []string
	code    []string     // without comments and the space around it; in Python the indentation stays
	handed  map[int]bool // see diffGraph.handed
	routes  map[int]bool // lines that declare one
	changed []bool
	imports map[int][]Import
	there   map[string]string // what the changed lines of the other side declare
}

// diffTouched is a function that has other code now. Of a removed one id is -1.
type diffTouched struct {
	DiffFunction
	id      int
	symbol  *Symbol
	code    string // of an added or removed one, to find it again elsewhere
	inner   string // of a removed one in another function: the file now, nothing else can call it
	callers []*Call
}

// diffLine is a changed line that can reach routes by its place.
type diffLine struct {
	side  *diffSide
	path  string // of the file now
	line  int
	at    int // the place in the new file
	guard bool
}

func newDiffSide(g *diffGraph, path string) diffSide {
	s := diffSide{ix: g.ix, f: g.ix.File(path)}
	if s.f == nil {
		return s
	}
	s.handed, s.routes = g.handed(s.f), map[int]bool{}
	for _, id := range g.byFile[path] {
		s.routes[g.routes[id].Line] = true
	}
	n := len(s.f.lines) + 1
	s.owner, s.changed, s.raw, s.code = make([]int, n), make([]bool, n), make([]string, n), make([]string, n)
	for i := range s.owner {
		s.owner[i] = -1
	}
	space := " \t\f"
	if s.f.Lang == "python" {
		space = ""
	}
	copy(s.raw[1:], strings.Split(s.f.Content, "\n"))
	for i, line := range strings.Split(sourceintel.Mask(s.f.Lang, s.f.Content, false), "\n") {
		if line = strings.TrimRight(line, " \t\f"); i+1 < n {
			s.code[i+1] = strings.TrimLeft(line, space)
		}
	}
	// As FuncAt: the shorter one is further in, of two equal ones the later.
	funcs := s.functions()
	slices.SortStableFunc(funcs, func(a, b *Symbol) int { return (b.EndLine - b.Decl) - (a.EndLine - a.Decl) })
	for _, sym := range funcs {
		for line := max(sym.Decl, 1); line <= min(sym.EndLine, n-1); line++ {
			s.owner[line] = sym.ID
		}
	}
	s.imports = map[int][]Import{}
	for _, im := range s.f.Imports {
		s.imports[im.Line] = append(s.imports[im.Line], im)
	}
	return s
}

// What two lines about the same check are compared by when not both have a text.
const (
	diffAnyText = "\n"  // a line, whatever its text is
	diffNoRoute = "\n-" // one that is about no route
)

var reDiffText = regexp.MustCompile("[\"'`]([^\"'`]*)")

// about returns the first text on a line, and whether that is the path of a route.
func (s *diffSide) about(line int) (text string, route bool) {
	if m := reDiffText.FindStringSubmatch(s.code[line]); m != nil {
		text = m[1]
	}
	return text, s.routes[line] || strings.HasPrefix(text, "/")
}

// declares returns the names that a line imports, or the type whose heading it is, each
// with what it stands for.
func (s *diffSide) declares(line int) [][2]string {
	var names [][2]string
	for _, im := range s.imports[line] {
		names = append(names, [2]string{cmp.Or(im.Alias, path.Base(im.Path)), im.Path + " " + im.Name})
	}
	code := strings.TrimSpace(s.code[line])
	if heading := reDiffType.FindString(code); heading != "" {
		names = append(names, [2]string{heading, code})
	}
	return names
}

func (s *diffSide) declared() map[string]string {
	all := map[string]string{}
	for line, changed := range s.changed {
		if changed {
			for _, name := range s.declares(line) {
				all[name[0]] = name[1]
			}
		}
	}
	return all
}

// altered returns the names that a changed line declares and that stand for something else
// on the other side. The others are new, gone, or only stand on another line.
func (s *diffSide) altered(line int) []string {
	var names []string
	for _, name := range s.declares(line) {
		if there, ok := s.there[name[0]]; ok && there != name[1] {
			names = append(names, name[0])
		}
	}
	return names
}

func (s *diffSide) functions() []*Symbol {
	if s.f == nil {
		return nil
	}
	var funcs []*Symbol
	for _, sym := range s.ix.Symbols[s.f.first:s.f.last] {
		if sym.callable() {
			funcs = append(funcs, sym)
		}
	}
	return funcs
}

// own returns the lines of a function that belong to no function in it: as they are, and
// their code without empty lines.
func (s *diffSide) own(sym *Symbol) (raw, code string) {
	var a, b strings.Builder
	for line := max(sym.Decl, 1); line <= min(sym.EndLine, len(s.owner)-1); line++ {
		if s.owner[line] != sym.ID {
			continue
		}
		a.WriteString(s.raw[line])
		a.WriteByte('\n')
		if s.code[line] != "" {
			b.WriteString(s.code[line])
			b.WriteByte('\n')
		}
	}
	return a.String(), b.String()
}

func (s *diffSide) test(line int) bool {
	return s.f.Test || s.owner[line] >= 0 && s.ix.Symbols[s.owner[line]].Test
}

// compare maps the changed lines to functions.
func (d *diffRun) compare() {
	for _, c := range d.files {
		if !c.code {
			continue
		}
		if d.stop() {
			return
		}
		c.was, c.is = newDiffSide(d.base, c.oldPath), newDiffSide(d.head, c.Path)
		// A file that a limit kept out of an index is noted there.
		if c.was.f == nil && c.old != "" || c.is.f == nil && c.now != "" {
			continue
		}
		for _, h := range c.hunks {
			for i := range h.OldLines {
				c.was.changed[h.OldStart+i] = true
			}
			for i := range h.NewLines {
				c.is.changed[h.NewStart+i] = true
			}
		}
		d.compareFile(c)
		if d.halted {
			return
		}
	}
	d.pairMoved()
	d.countFunctions()
	d.findSinks()
}

// innerFuncs reports which functions lie strictly inside another function of the same file.
func innerFuncs(funcs []*Symbol) map[int]bool {
	if len(funcs) < 2 {
		return nil
	}
	sorted := slices.Clone(funcs)
	slices.SortFunc(sorted, func(a, b *Symbol) int { return cmp.Compare(a.from, b.from) })
	var inner map[int]bool
	hasPrev := false
	var maxTo int32
	for i := 0; i < len(sorted); {
		from := sorted[i].from
		j := i + 1
		for j < len(sorted) && sorted[j].from == from {
			j++
		}
		if hasPrev {
			for _, old := range sorted[i:j] {
				if old.to < maxTo {
					if inner == nil {
						inner = map[int]bool{}
					}
					inner[old.ID] = true
				}
			}
		}
		for _, s := range sorted[i:j] {
			if !hasPrev || s.to > maxTo {
				maxTo = s.to
				hasPrev = true
			}
		}
		i = j
	}
	return inner
}

func (d *diffRun) compareFile(c *diffChange) {
	wasFuncs, isFuncs := c.was.functions(), c.is.functions()
	pairs := diffPairs(wasFuncs, isFuncs)
	counts := func(s *diffSide) map[int]int {
		n := map[int]int{}
		for line, changed := range s.changed {
			if changed && s.code[line] != "" && s.owner[line] >= 0 {
				n[s.owner[line]]++
			}
		}
		return n
	}
	removed, added := counts(&c.was), counts(&c.is)
	touched := map[int]*diffTouched{} // by the function in head, a removed one by -1 - its id
	add := func(s *Symbol, status string, code string) *diffTouched {
		t := &diffTouched{DiffFunction: DiffFunction{Status: status, Name: diffName(s), File: s.File, Line: s.Line, Guard: diffIsCheck(s)}, id: s.ID, symbol: s, code: code}
		d.touched = append(d.touched, t)
		return t
	}
	partner := map[int]int{} // old function -> new one
	for _, now := range isFuncs {
		if d.stop() {
			return
		}
		old := pairs[now]
		if old == nil {
			_, code := c.is.own(now)
			t := add(now, gitobj.Added, code)
			t.Added = added[now.ID]
			touched[now.ID] = t
			continue
		}
		partner[old.ID] = now.ID
		oldRaw, oldCode := c.was.own(old)
		raw, code := c.is.own(now)
		switch {
		case raw == oldRaw:
		case code == oldCode:
			d.res.CommentsOnly++
		default:
			t := add(now, gitobj.Modified, "")
			t.Added, t.Removed = added[now.ID], removed[old.ID]
			touched[now.ID] = t
		}
	}
	var inner map[int]bool
	if len(partner) < len(wasFuncs) {
		inner = innerFuncs(wasFuncs)
	}
	for _, old := range wasFuncs {
		if d.stop() {
			return
		}
		if _, ok := partner[old.ID]; !ok {
			_, code := c.was.own(old)
			t := add(old, DiffRemoved, code)
			t.id, t.Removed = -1, removed[old.ID]
			touched[-1-old.ID] = t
			if inner[old.ID] {
				t.inner = c.Path
			}
		}
	}
	c.pairRenamed(partner)
	c.was.there, c.is.there = c.is.declared(), c.was.declared()
	if !d.head.stopped { // else a check that was not looked up would be gone
		d.findGuards(c, partner, touched)
	}
	d.findPlaces(c)
}

// pairRenamed finds the functions that have another name, or another class, now: at least
// half of the lines of the shorter one are the same. For the list they stay a removed and
// an added one, but a check that got lost on the way is one of the new function.
func (c *diffChange) pairRenamed(partner map[int]int) {
	taken := map[int]bool{}
	for _, now := range partner {
		taken[now] = true
	}
	says := func(s *diffSide, line int) bool { return strings.ContainsFunc(s.code[line], diffLetter) }
	size := func(s *diffSide) map[int]int {
		lines := map[int]int{}
		for line, id := range s.owner {
			if id >= 0 && says(s, line) {
				lines[id]++
			}
		}
		return lines
	}
	// The unchanged lines of both sides are the same ones, in the same order.
	same := map[[2]int]int{}
	now := 0
	for line := 1; line < len(c.was.changed); line++ {
		if c.was.changed[line] {
			continue
		}
		for now++; now < len(c.is.changed) && c.is.changed[now]; now++ {
		}
		if now >= len(c.is.changed) {
			break
		}
		if from, to := c.was.owner[line], c.is.owner[now]; from >= 0 && to >= 0 && says(&c.was, line) {
			same[[2]int{from, to}]++
		}
	}
	was, is := size(&c.was), size(&c.is)
	for _, p := range slices.SortedFunc(maps.Keys(same), func(a, b [2]int) int { return cmp.Or(same[b]-same[a], a[0]-b[0], a[1]-b[1]) }) {
		if _, ok := partner[p[0]]; !ok && !taken[p[1]] && 2*same[p] >= min(was[p[0]], is[p[1]]) {
			partner[p[0]], taken[p[1]] = p[1], true
		}
	}
}

// diffPairs finds for each new function the old one: the same name in the same class,
// first with the same parameters, then in their order.
func diffPairs(old, now []*Symbol) map[*Symbol]*Symbol {
	pairs := map[*Symbol]*Symbol{}
	paired := map[*Symbol]bool{}
	for _, name := range []func(*Symbol) string{
		func(s *Symbol) string { return s.Owner + "\x00" + s.Name + "\x00" + strings.Join(s.Params, "\x00") },
		func(s *Symbol) string { return s.Owner + "\x00" + s.Name },
	} {
		left := map[string][]*Symbol{}
		for _, s := range old {
			if !paired[s] {
				left[name(s)] = append(left[name(s)], s)
			}
		}
		for _, s := range now {
			if same := left[name(s)]; pairs[s] == nil && len(same) > 0 {
				pairs[s], left[name(s)] = same[0], same[1:]
				paired[same[0]] = true
			}
		}
	}
	return pairs
}

// pairMoved joins a function that is gone and a new one with the same name and code.
func (d *diffRun) pairMoved() {
	key := func(t *diffTouched) [4]string {
		return [4]string{family(t.symbol.Lang), t.symbol.Owner, t.symbol.Name, t.code}
	}
	gone := map[[4]string][]*diffTouched{}
	for _, t := range d.touched {
		if t.Status == DiffRemoved && t.code != "" {
			gone[key(t)] = append(gone[key(t)], t)
		}
	}
	for _, t := range d.touched {
		if from := gone[key(t)]; t.Status == gitobj.Added && len(from) > 0 {
			gone[key(t)] = from[1:]
			t.Status, t.MovedFrom = DiffMoved, diffAt(from[0].File, from[0].Line)
			from[0].Status = ""
		}
	}
	d.touched = slices.DeleteFunc(d.touched, func(t *diffTouched) bool { return t.Status == "" })
}

func diffAt(file string, line int) string {
	return fmt.Sprintf("%s:%d", clip(file, maxNameBytes), line)
}

// countFunctions leaves out the tests and finds who still calls what was removed.
func (d *diffRun) countFunctions() {
	d.touched = slices.DeleteFunc(d.touched, func(t *diffTouched) bool {
		if t.symbol.Test {
			d.res.InTests++
		}
		return t.symbol.Test
	})
	gone := map[string][]*diffTouched{}
	for _, t := range d.touched {
		if t.Status == DiffRemoved {
			gone[t.symbol.Name] = append(gone[t.symbol.Name], t)
		}
	}
	if len(gone) == 0 {
		return
	}
	calls := d.head.ix.Calls
	for i := range calls {
		if d.stop() {
			return
		}
		c := &calls[i]
		if len(c.Targets) > 0 || c.Recv != "" && commonNames[c.Name] {
			continue
		}
		for _, t := range gone[c.Name] {
			if t.inner != "" && t.inner != c.File {
				continue
			}
			f := d.head.ix.File(c.File)
			if family(f.Lang) != family(t.symbol.Lang) || f.Test || c.Caller >= 0 && d.head.ix.Symbols[c.Caller].Test ||
				(c.Recv == "") != (t.symbol.Owner == "") && !diffNoReceiver[family(f.Lang)] {
				continue
			}
			t.callers = append(t.callers, c)
			if len(t.StillCalled) < maxDiffNames {
				t.StillCalled = append(t.StillCalled, diffAt(c.File, c.Line))
			}
		}
	}
}

// diffNoReceiver are the languages in which a method is called without a receiver.
var diffNoReceiver = words("java csharp c ruby")

// findGuards looks for checks that are gone or not what they were. A function that was
// removed with its check, or moved, is in the list of functions.
func (d *diffRun) findGuards(c *diffChange, partner map[int]int, touched map[int]*diffTouched) {
	// What the changed lines hold now, in their order. Each answers for one old line.
	type place struct{ line, hunk int }
	type said struct {
		scope, hunk int    // function in head, -1 for none; -1 for any hunk
		name, text  string // of a check with the text next to it; "" with the code of a line
	}
	left := map[said][]place{}
	oldCode := map[said]bool{}
	for n, h := range c.hunks {
		for line := h.NewStart; line < h.NewStart+h.NewLines; line++ {
			if c.is.code[line] == "" {
				continue
			}
			keys := [][2]string{{"", strings.TrimSpace(c.is.code[line])}}
			for _, g := range c.is.guardNames(line) {
				text, route := c.is.about(line)
				if keys = append(keys, [2]string{g, text}, [2]string{g, diffAnyText}); !route {
					keys = append(keys, [2]string{g, diffNoRoute})
				}
			}
			for _, k := range keys {
				for _, hunk := range [2]int{n, -1} {
					k := said{c.is.owner[line], hunk, k[0], k[1]}
					left[k] = append(left[k], place{line, n})
				}
			}
		}
	}
	type claim struct {
		line int
		name string
	}
	taken := map[claim]bool{}
	take := func(k said) (place, bool) {
		for len(left[k]) > 0 {
			p := left[k][0]
			left[k] = left[k][1:]
			if by := (claim{p.line, k.name}); !taken[by] {
				taken[by] = true
				return p, true
			}
		}
		return place{}, false
	}
	changedAt := map[int]int{} // new line -> place in the list
	add := func(g DiffGuard, scope int, side *diffSide, line int) {
		g.File = c.Path
		if scope >= 0 {
			g.Function = diffName(d.head.ix.Symbols[scope])
			if t := touched[scope]; t != nil {
				t.Guard = true
			}
		}
		d.places = append(d.places, diffLine{side, c.Path, line, g.Line, true})
		if scope >= 0 {
			d.gone[diffSpot{c.Path, line}] = d.head.classOf(scope)
		}
		if g.Change == DiffGuardChanged {
			changedAt[g.Line] = len(d.res.GuardChanges)
		}
		d.res.GuardChanges = append(d.res.GuardChanges, g)
	}
	type lost struct {
		g           DiffGuard
		scope, hunk int
		code, text  string
		route, same bool
		found       []string // names that another line still has
	}
	var all []lost
	for n, h := range c.hunks {
		for line := h.OldStart; line < h.OldStart+h.OldLines; line++ {
			if c.was.code[line] == "" || c.was.test(line) {
				continue
			}
			scope := -1
			if owner := c.was.owner[line]; owner >= 0 {
				now, ok := partner[owner]
				if !ok {
					if t := touched[-1-owner]; len(c.was.guardNames(line)) > 0 {
						t.Guard = true
					}
					continue
				}
				scope = now
			}
			text := strings.TrimSpace(c.was.code[line])
			oldCode[said{scope: scope, text: text}] = true
			names := c.was.guardNames(line)
			if len(names) == 0 {
				continue
			}
			l := lost{g: DiffGuard{Change: DiffGuardRemoved, Names: names, Line: max(h.NewStart+h.NewLines-1, 1), OldLine: line, Was: c.was.raw[line]}, scope: scope, hunk: n, code: text}
			if h.NewLines == 0 {
				l.g.Line = max(h.NewStart, 1)
			}
			l.text, l.route = c.was.about(line)
			all = append(all, l)
		}
	}
	// First the same line, then the same text next to the check, then what does not speak
	// against it: each in the same hunk before the others.
	for round := range 6 {
		for i := range all {
			l := &all[i]
			hunk := l.hunk
			if round%2 == 1 {
				hunk = -1
			}
			if round < 2 {
				if p, ok := take(said{l.scope, hunk, "", l.code}); ok {
					l.g.Change, l.g.Line, l.same = DiffGuardMoved, p.line, round == 0
					for _, w := range l.g.Names {
						taken[claim{p.line, w}] = true
					}
				}
			}
			if l.g.Change == DiffGuardMoved {
				continue
			}
			text := l.text
			switch {
			case round < 4:
			case text == "":
				text = diffAnyText
			case l.route:
				text = ""
			default:
				text = diffNoRoute
			}
			if round >= 2 {
				l.g.Names = slices.DeleteFunc(l.g.Names, func(w string) bool {
					p, ok := take(said{l.scope, hunk, w, text})
					if ok {
						l.found = append(l.found, w)
						l.g.Line, l.g.Now = p.line, c.is.raw[p.line]
					}
					return ok
				})
			}
		}
	}
	for _, l := range all {
		if l.same {
			continue // only its indentation is another one
		}
		if len(l.g.Names) == 0 {
			l.g.Change, l.g.Names = DiffGuardChanged, l.found
		}
		add(l.g, l.scope, &c.was, l.g.OldLine)
	}
	for _, h := range c.hunks {
		for line := h.NewStart; line < h.NewStart+h.NewLines; line++ {
			if c.is.code[line] == "" || c.is.test(line) || c.is.imports[line] != nil {
				continue
			}
			scope := c.is.owner[line]
			if names := reDiffOpens.FindAllString(c.is.code[line], maxDiffNames); len(names) > 0 && !oldCode[said{scope: scope, text: strings.TrimSpace(c.is.code[line])}] {
				if i, ok := changedAt[line]; ok {
					d.res.GuardChanges[i].Change = DiffGuardOpened
					continue
				}
				for i := range names {
					names[i] = clip(names[i], maxDiffWord)
				}
				add(DiffGuard{Change: DiffGuardOpened, Names: names, Line: line, Now: c.is.raw[line]}, scope, &c.is, line)
			}
		}
	}
}

// findNamed puts into the checks that are gone where else their names stand: on the class
// around the function, and on lines that the change adds, those of the nearest files first.
func (d *diffRun) findNamed() {
	type place struct {
		c    *diffChange
		line int
	}
	named := map[string][]place{} // the first lines of each file
	for _, g := range d.res.GuardChanges {
		for _, w := range g.Names {
			named[w] = nil
		}
	}
	if len(named) == 0 {
		return
	}
	for _, c := range d.files {
		seen := map[string]int{}
		for line, changed := range c.is.changed {
			if !changed || c.is.test(line) || c.is.imports[line] != nil {
				continue
			}
			for _, w := range c.is.words(line) {
				if places, ok := named[w]; ok && seen[w] < maxDiffNamed {
					seen[w]++
					named[w] = append(places, place{c, line})
				}
			}
		}
	}
	for i := range d.res.GuardChanges {
		g := &d.res.GuardChanges[i]
		if g.Change != DiffGuardRemoved {
			continue
		}
		var places []place
		for _, w := range g.Names {
			places = append(places, named[w]...)
		}
		slices.SortStableFunc(places, func(a, b place) int { return diffNear(g.File, b.c.Path) - diffNear(g.File, a.c.Path) })
		if class := d.gone[diffSpot{g.File, g.OldLine}]; class != nil {
			c := d.files[slices.IndexFunc(d.files, func(c *diffChange) bool { return c.Path == g.File })]
			for line := class.Line; line >= max(class.Decl, 1); line-- {
				if slices.ContainsFunc(c.is.words(line), func(w string) bool { return slices.Contains(g.Names, w) }) {
					places = slices.Insert(places, 0, place{c, line})
				}
			}
		}
		var shown []place
		for _, p := range places {
			if len(shown) < maxDiffNamed && !slices.Contains(shown, p) {
				shown = append(shown, p)
				g.Now += "\n" + diffAt(p.c.Path, p.line) + ": " + sourceintel.BoundSnippet(p.c.is.raw[p.line], sourceintel.DefaultMaxSnippetRunes)
			}
		}
	}
}

// words returns the names on a line, with those that Laravel and Rails have in a string.
func (s *diffSide) words(line int) []string {
	text := s.f.Masked[s.f.offset(line):min(int(s.f.offset(line+1)), len(s.f.Masked))]
	if reDiffNamed.MatchString(text) {
		text = s.code[line]
	}
	return strings.FieldsFunc(text, func(r rune) bool { return r < utf8.RuneSelf && !isWordByte(byte(r)) })
}

// diffNear returns how much two paths have in common.
func diffNear(a, b string) int {
	if a == b {
		return len(a) + 1
	}
	n := 0
	for i := 0; i < min(len(a), len(b)) && a[i] == b[i]; i++ {
		if a[i] == '/' {
			n = i + 1
		}
	}
	return n
}

// findPlaces lists the changed code outside of functions, and notes every changed line
// for the routes that it declares or stands before.
func (d *diffRun) findPlaces(c *diffChange) {
	outside := func(s *diffSide, start, n int) (lines []int, code []string) {
		for line := start; line < start+n; line++ {
			text := strings.TrimSpace(s.code[line])
			if s.owner[line] >= 0 || !strings.ContainsFunc(text, diffLetter) || s.test(line) {
				continue
			}
			if declares := s.imports[line] != nil || reDiffDeclares.MatchString(text); !declares || len(s.altered(line)) > 0 {
				lines, code = append(lines, line), append(code, text)
			}
		}
		return lines, code
	}
	for _, h := range c.hunks {
		at := max(h.NewStart, 1)
		for line := h.OldStart; line < h.OldStart+h.OldLines; line++ {
			if c.is.f != nil && c.was.code[line] != "" {
				d.places = append(d.places, diffLine{&c.was, c.Path, line, at, false})
			}
		}
		for line := h.NewStart; line < h.NewStart+h.NewLines; line++ {
			if c.is.code[line] != "" {
				d.places = append(d.places, diffLine{&c.is, c.Path, line, line, false})
			}
		}
		removed, was := outside(&c.was, h.OldStart, h.OldLines)
		added, now := outside(&c.is, h.NewStart, h.NewLines)
		if slices.Equal(was, now) {
			continue
		}
		p := DiffPlace{File: c.Path, Line: at, Added: len(added), Removed: len(removed)}
		side, line := &c.is, 0
		if len(added) > 0 {
			p.Line, line = added[0], added[0]
		} else {
			side, line = &c.was, removed[0]
		}
		if p.Snippet = side.raw[line]; !strings.ContainsFunc(side.masked(line), diffLetter) {
			p.Snippet = "" // the inside of a text, which can be a part of a key
		}
		d.res.Unmapped = append(d.res.Unmapped, p)
	}
}

func (s *diffSide) masked(line int) string {
	return s.f.Masked[s.f.offset(line):min(int(s.f.offset(line+1)), len(s.f.Masked))]
}

func diffLetter(r rune) bool { return r < 128 && isWordByte(byte(r)) }

func diffFirstWord(code string) string {
	code = strings.TrimSpace(code)
	return code[:cmp.Or(max(strings.IndexFunc(code, func(r rune) bool { return !diffLetter(r) }), 0), len(code))]
}

// findSinks takes the dangerous calls that start on a changed line, or go over one.
func (d *diffRun) findSinks() {
	moved := map[int]bool{}
	for _, t := range d.touched {
		if t.Status == DiffMoved {
			moved[t.id] = true
		}
	}
	for _, c := range d.files {
		if c.is.f == nil || c.is.f.Test {
			continue
		}
		for _, s := range c.is.f.Scan.Sinks {
			if s.Line < 1 || s.Line >= len(c.is.changed) {
				continue
			}
			owner := c.is.owner[s.Line]
			if owner >= 0 && (moved[owner] || c.is.ix.Symbols[owner].Test) {
				continue
			}
			for line := s.Line; line <= d.head.lastLine(c.is.f, s.Line); line++ {
				if c.is.changed[line] && c.is.code[line] != "" && c.is.owner[line] == owner {
					sink := DiffSink{Kind: s.Kind, Symbol: s.Symbol, File: c.Path, Line: s.Line, Snippet: s.Snippet}
					if owner >= 0 {
						sink.Function = diffName(c.is.ix.Symbols[owner])
					}
					d.res.Sinks = append(d.res.Sinks, sink)
					break
				}
			}
		}
	}
}
